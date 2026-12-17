package grpcx

import (
	"context"
	"errors"
	"fmt"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
)

// The reflection services, newest first.
const (
	reflectV1      = "grpc.reflection.v1.ServerReflection"
	reflectV1Alpha = "grpc.reflection.v1alpha.ServerReflection"
)

// ReflectionServices are the reflection services' names.
var ReflectionServices = []string{reflectV1, reflectV1Alpha}

// ServerReflectionRequest's fields: the message is small enough to write
// by hand, which spares yawast gRPC's own library.
const (
	reqFileByFilename       = 3
	reqFileContainingSymbol = 4
	reqListServices         = 7
	respFileDescriptor      = 4
	respListServices        = 6
	respError               = 7
)

func listServicesRequest() []byte {
	return protowire.AppendString(protowire.AppendTag(nil, reqListServices, protowire.BytesType), "*")
}

func symbolRequest(field protowire.Number, name string) []byte {
	return protowire.AppendString(protowire.AppendTag(nil, field, protowire.BytesType), name)
}

// reflectionReply is one ServerReflectionResponse, decoded.
type reflectionReply struct {
	services []string
	files    [][]byte
	errCode  int
	errMsg   string
}

func parseReflectionReply(b []byte) reflectionReply {
	var r reflectionReply
	forEachField(b, func(num protowire.Number, typ protowire.Type, v []byte) {
		if typ != protowire.BytesType {
			return
		}
		switch num {
		case respListServices:
			forEachField(v, func(n protowire.Number, t protowire.Type, svc []byte) {
				if n == 1 && t == protowire.BytesType {
					forEachField(svc, func(n protowire.Number, t protowire.Type, name []byte) {
						if n == 1 && t == protowire.BytesType {
							r.services = append(r.services, string(name))
						}
					})
				}
			})
		case respFileDescriptor:
			forEachField(v, func(n protowire.Number, t protowire.Type, fd []byte) {
				if n == 1 && t == protowire.BytesType {
					r.files = append(r.files, fd)
				}
			})
		case respError:
			forEachField(v, func(n protowire.Number, t protowire.Type, x []byte) {
				switch {
				case n == 1 && t == protowire.VarintType:
					c, _ := protowire.ConsumeVarint(x)
					r.errCode = int(c) //nolint:gosec // a status code
				case n == 2 && t == protowire.BytesType:
					r.errMsg = string(x)
				}
			})
		}
	})
	return r
}

// forEachField calls f with each field of an encoded message; varints come
// as their encoded bytes.
func forEachField(b []byte, f func(protowire.Number, protowire.Type, []byte)) {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return
		}
		b = b[n:]
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return
		}
		v := b[:m]
		if typ == protowire.BytesType {
			v, _ = protowire.ConsumeBytes(b[:m])
		}
		f(num, typ, v)
		b = b[m:]
	}
}

// Reflection is what a server's reflection service told.
type Reflection struct {
	Service  string // the reflection service that answered
	Services []string
	Files    []*descriptorpb.FileDescriptorProto
	Result   *Result // the list_services call
}

// ErrNoReflection says the server doesn't offer reflection.
var ErrNoReflection = errors.New("grpcx: no server reflection")

// Reflect lists the server's services by reflection, and fetches the
// descriptors of each (and the files they import).
func (c *Client) Reflect(ctx context.Context) (*Reflection, error) {
	var last *Result
	for _, svc := range ReflectionServices {
		r, err := c.Invoke(ctx, svc+"/ServerReflectionInfo", listServicesRequest())
		if err != nil {
			return nil, err
		}
		last = r
		if !r.OK() || len(r.Messages) == 0 {
			continue
		}
		ref := &Reflection{Service: svc, Result: r}
		ref.Services = parseReflectionReply(r.Messages[0]).services
		if len(ref.Services) == 0 {
			continue
		}
		have := map[string]bool{}
		var reqs [][]byte
		for _, s := range ref.Services {
			reqs = append(reqs, symbolRequest(reqFileContainingSymbol, s))
		}
		// Up to a few rounds, asking for imports the files named but the
		// server didn't send.
		for round := 0; round < 4 && len(reqs) > 0; round++ {
			fr, err := c.Invoke(ctx, svc+"/ServerReflectionInfo", reqs...)
			if err != nil || !fr.OK() {
				break
			}
			reqs = nil
			for _, m := range fr.Messages {
				for _, raw := range parseReflectionReply(m).files {
					fd := &descriptorpb.FileDescriptorProto{}
					if proto.Unmarshal(raw, fd) != nil || have[fd.GetName()] {
						continue
					}
					have[fd.GetName()] = true
					ref.Files = append(ref.Files, fd)
				}
			}
			for _, fd := range ref.Files {
				for _, dep := range fd.GetDependency() {
					if !have[dep] && !wellKnown(dep) {
						have[dep] = true // asked once
						reqs = append(reqs, symbolRequest(reqFileByFilename, dep))
					}
				}
			}
		}
		return ref, nil
	}
	if last != nil && last.GRPC {
		return nil, fmt.Errorf("%w (%s)", ErrNoReflection, CodeName(last.Status.Code))
	}
	return nil, ErrNoReflection
}

// wellKnown reports a file the protobuf library has (google/protobuf/*).
func wellKnown(name string) bool {
	return len(name) > 16 && name[:16] == "google/protobuf/"
}
