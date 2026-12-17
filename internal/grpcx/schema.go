package grpcx

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/bufbuild/protocompile"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	// The well-known types, which schemas import.
	_ "google.golang.org/protobuf/types/known/anypb"
	_ "google.golang.org/protobuf/types/known/durationpb"
	_ "google.golang.org/protobuf/types/known/emptypb"
	_ "google.golang.org/protobuf/types/known/fieldmaskpb"
	_ "google.golang.org/protobuf/types/known/structpb"
	_ "google.golang.org/protobuf/types/known/timestamppb"
	_ "google.golang.org/protobuf/types/known/wrapperspb"
)

// Method is one of a service's methods.
type Method struct {
	Service, Name string
	Full          string // /package.Service/Method
	Input, Output protoreflect.MessageDescriptor
	ClientStream  bool
	ServerStream  bool
	// NoSideEffects is the method's idempotency_level option.
	NoSideEffects bool
}

// Schema is what is known of a server's services.
type Schema struct {
	Methods []Method
	// Files resolves the schema's types (google.protobuf.Any's contents).
	Files *protoregistry.Files
}

// FromFiles builds a schema from file descriptors (in any order), the
// well-known types filled in from the protobuf library.
func FromFiles(fds []*descriptorpb.FileDescriptorProto) (*Schema, error) {
	files := new(protoregistry.Files)
	resolver := &fallback{files}
	pending := fds
	for len(pending) > 0 {
		var next []*descriptorpb.FileDescriptorProto
		var lastErr error
		for _, fd := range pending {
			if _, err := files.FindFileByPath(fd.GetName()); err == nil {
				continue
			}
			f, err := protodesc.NewFile(fd, resolver)
			if err != nil {
				lastErr = err
				next = append(next, fd)
				continue
			}
			if err := files.RegisterFile(f); err != nil {
				return nil, err
			}
		}
		if len(next) == len(pending) {
			return nil, fmt.Errorf("grpcx: schema incomplete: %w", lastErr)
		}
		pending = next
	}
	s := &Schema{Files: files}
	files.RangeFiles(func(f protoreflect.FileDescriptor) bool {
		for i := 0; i < f.Services().Len(); i++ {
			svc := f.Services().Get(i)
			for j := 0; j < svc.Methods().Len(); j++ {
				m := svc.Methods().Get(j)
				opts, _ := m.Options().(*descriptorpb.MethodOptions)
				s.Methods = append(s.Methods, Method{
					Service: string(svc.FullName()), Name: string(m.Name()),
					Full:  "/" + string(svc.FullName()) + "/" + string(m.Name()),
					Input: m.Input(), Output: m.Output(),
					ClientStream: m.IsStreamingClient(), ServerStream: m.IsStreamingServer(),
					NoSideEffects: opts.GetIdempotencyLevel() == descriptorpb.MethodOptions_NO_SIDE_EFFECTS,
				})
			}
		}
		return true
	})
	sort.Slice(s.Methods, func(i, j int) bool { return s.Methods[i].Full < s.Methods[j].Full })
	return s, nil
}

// fallback resolves files from the schema's registry, then the protobuf
// library's (the well-known types).
type fallback struct{ files *protoregistry.Files }

func (f *fallback) FindFileByPath(p string) (protoreflect.FileDescriptor, error) {
	if fd, err := f.files.FindFileByPath(p); err == nil {
		return fd, nil
	}
	return protoregistry.GlobalFiles.FindFileByPath(p)
}

func (f *fallback) FindDescriptorByName(n protoreflect.FullName) (protoreflect.Descriptor, error) {
	if d, err := f.files.FindDescriptorByName(n); err == nil {
		return d, nil
	}
	return protoregistry.GlobalFiles.FindDescriptorByName(n)
}

// ParseDescriptorSet reads a FileDescriptorSet (protoc --descriptor_set_out,
// buf build -o, a .protoset).
func ParseDescriptorSet(b []byte) ([]*descriptorpb.FileDescriptorProto, error) {
	set := &descriptorpb.FileDescriptorSet{}
	if err := proto.Unmarshal(b, set); err != nil {
		return nil, fmt.Errorf("grpcx: not a descriptor set: %w", err)
	}
	if len(set.GetFile()) == 0 {
		return nil, fmt.Errorf("grpcx: an empty descriptor set")
	}
	return set.GetFile(), nil
}

// CompileProtos compiles .proto files, resolving imports beside each file
// and from the well-known types.
func CompileProtos(ctx context.Context, paths []string) ([]*descriptorpb.FileDescriptorProto, error) {
	var dirs, names []string
	seen := map[string]bool{}
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		if _, err := os.Stat(abs); err != nil {
			return nil, err
		}
		d := filepath.Dir(abs)
		if !seen[d] {
			seen[d] = true
			dirs = append(dirs, d)
		}
		names = append(names, filepath.Base(abs))
	}
	c := protocompile.Compiler{Resolver: protocompile.WithStandardImports(&protocompile.SourceResolver{ImportPaths: dirs})}
	files, err := c.Compile(ctx, names...)
	if err != nil {
		return nil, fmt.Errorf("grpcx: %w", err)
	}
	var out []*descriptorpb.FileDescriptorProto
	have := map[string]bool{}
	var add func(f protoreflect.FileDescriptor)
	add = func(f protoreflect.FileDescriptor) {
		if have[f.Path()] {
			return
		}
		have[f.Path()] = true
		for i := 0; i < f.Imports().Len(); i++ {
			add(f.Imports().Get(i).FileDescriptor)
		}
		out = append(out, protodesc.ToFileDescriptorProto(f))
	}
	for _, f := range files {
		add(f)
	}
	return out, nil
}
