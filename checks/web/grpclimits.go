package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/grpcx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const (
	ruleGRPCMessageSize     = "http.grpc.message-size-raised"
	ruleGRPCDecompression   = "http.grpc.decompression-unlimited"
	ruleGRPCGatewayExposed  = "http.grpc.gateway-exposed"
	ruleGRPCGatewayAuthSkip = "http.grpc.gateway-auth-bypass"

	// grpcDefaultLimit is gRPC's default largest message (4 MiB); the probes
	// go just past it, and no further.
	grpcDefaultLimit = 4 << 20
	sizeProbe        = grpcDefaultLimit + 1<<20 // 5 MiB, sent as it is
	bombProbe        = 2 * grpcDefaultLimit     // 8 MiB of zeros, about 16 KiB compressed
)

// limitTarget is the call the limit probes make: a read-only method with
// its sample message, or the health service's Check, which most servers
// carry and which needs no schema.
func limitTarget(s *grpcServer) (string, []byte) {
	for _, m := range s.methods() {
		if m.Input != nil && !m.ClientStream && !m.ServerStream && grpcx.Classify(m) == grpcx.ReadOnly {
			b, _ := proto.Marshal(grpcx.Sample(m.Input))
			return m.Full, b
		}
	}
	return "/grpc.health.v1.Health/Check", nil
}

// grpcLimits (intrusive) sends one message just over gRPC's default limit
// of 4 MiB (padded with a field the server ignores): a server that takes it
// has raised its limit. Where it's refused, the same 8 MiB of zeros is sent
// gzip-compressed, about 16 KiB on the wire: a server that takes it checks
// the size before decompressing, so a small request can make it allocate
// any amount (a decompression bomb).
func grpcLimits(ctx context.Context, env *engine.Env, s *grpcServer) {
	if !env.Allows(engine.Intrusive) {
		return
	}
	method, msg := limitTarget(s)
	big, err := s.c.InvokeFramed(ctx, method, grpcx.Frame(grpcx.Padded(msg, sizeProbe)), nil)
	if err != nil || !big.GRPC || !big.Status.Known {
		return
	}
	if ranCodes[big.Status.Code] {
		ev := big.Exchange.Evidence()
		ev.Payload = fmt.Sprintf("a %d-byte message (gRPC's default limit is %d)", sizeProbe, grpcDefaultLimit)
		ev.Data = map[string]string{"method": method, "sent_bytes": strconv.Itoa(sizeProbe), "status": grpcx.CodeName(big.Status.Code)}
		grpcEmit(env, s, ruleGRPCMessageSize, finding.ConfidenceCertain, ev)
		return
	}
	if big.Status.Code != 8 { // RESOURCE_EXHAUSTED: the limit holds
		return
	}
	bomb := grpcx.FrameGzip(grpcx.Padded(msg, bombProbe))
	r, err := s.c.InvokeFramed(ctx, method, bomb, http.Header{"Grpc-Encoding": {"gzip"}, "Grpc-Accept-Encoding": {"gzip"}})
	if err != nil || !r.GRPC || !r.Status.Known || !ranCodes[r.Status.Code] {
		return // refused (RESOURCE_EXHAUSTED), or gzip not offered (UNIMPLEMENTED)
	}
	ev := r.Exchange.Evidence()
	ev.Payload = fmt.Sprintf("%d bytes of zeros, gzip-compressed to %d", bombProbe, len(bomb))
	ev.Data = map[string]string{"method": method, "decompressed_bytes": strconv.Itoa(bombProbe), "sent_bytes": strconv.Itoa(len(bomb)),
		"status": grpcx.CodeName(r.Status.Code), "uncompressed_refused": big.Status.Message}
	grpcEmit(env, s, ruleGRPCDecompression, finding.ConfidenceCertain, ev)
}

// grpcGateway looks for transcoding gateways that expose gRPC methods as
// JSON at their gRPC paths (POST /package.Service/Method): grpc-gateway's
// generate_unbound_methods, Envoy's auto_mapping, a pass-through route, or
// a Connect server's JSON. It tries the read-only methods the servers found
// told of, at the target's origin and each gRPC-Web server's, against a
// made-up method's answer. A method that answers there without credentials,
// when its gRPC call without them was refused, is reached around the
// server's authentication (grpc-gateway's in-process handlers skip gRPC's
// interceptors).
func grpcGateway(ctx context.Context, env *engine.Env, servers []*grpcServer) {
	bases := []*url.URL{{Scheme: env.Target.Scheme, Host: env.Target.Host}}
	for _, s := range servers {
		if s.c.Protocol == grpcx.Web || s.c.Base.Scheme == "https" {
			bases = append(bases, s.c.Base)
		}
	}
	seen := map[string]bool{}
	for _, base := range bases {
		if seen[base.String()] || ctx.Err() != nil {
			continue
		}
		seen[base.String()] = true
		probeGateway(ctx, env, base, servers)
	}
}

type jsonAnswer struct {
	status int
	json   bool
	code   string // the error's code, grpc-gateway's (a number) or Connect's (a name)
	ex     *httpx.Exchange
}

func postJSON(ctx context.Context, env *engine.Env, u *url.URL, body []byte) (jsonAnswer, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return jsonAnswer{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return jsonAnswer{}, err
	}
	a := jsonAnswer{status: ex.Response.StatusCode, ex: ex,
		json: strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "json") && json.Valid(ex.Body)}
	var e struct {
		Code any `json:"code"`
	}
	if a.json && json.Unmarshal(ex.Body, &e) == nil && e.Code != nil {
		a.code = fmt.Sprint(e.Code)
	}
	return a, nil
}

func probeGateway(ctx context.Context, env *engine.Env, base *url.URL, servers []*grpcServer) {
	at := func(full string) *url.URL {
		u := *base
		u.Path = strings.TrimSuffix(base.Path, "/") + full
		return &u
	}
	control, err := postJSON(ctx, env, at("/yawast.none.v1.Nothing/Nothing"), []byte("{}"))
	if err != nil {
		return
	}
	var exposed, bypass []string
	var first, firstBypass *httpx.Exchange
	tried := map[string]bool{}
	n := 0
	for _, s := range servers {
		for _, m := range s.methods() {
			if n >= 15 || tried[m.Full] || m.ClientStream || m.ServerStream || grpcx.Classify(m) != grpcx.ReadOnly ||
				grpcExcluded(env, m.Full) {
				continue
			}
			tried[m.Full], n = true, n+1
			body := []byte("{}")
			if m.Input != nil {
				if b, err := protojson.Marshal(grpcx.Sample(m.Input)); err == nil {
					body = b
				}
			}
			a, err := postJSON(ctx, env, at(m.Full), body)
			if err != nil || !a.json || (a.status == control.status && a.code == control.code) {
				continue
			}
			switch {
			case a.status != http.StatusOK && m.Output != nil:
				exposed = append(exposed, m.Full+" ("+strconv.Itoa(a.status)+")")
			case a.status != http.StatusOK:
				continue
			case m.Output != nil && (protojson.UnmarshalOptions{}).Unmarshal(a.ex.Body, dynamicpb.NewMessage(m.Output)) != nil:
				continue // JSON, but not this method's reply
			default:
				exposed = append(exposed, m.Full)
			}
			if first == nil {
				first = a.ex
			}
			// Answered as the scan; without any credentials too, when its
			// gRPC call without them was refused?
			if a.status == http.StatusOK {
				if st := s.statuses[m.Full]; st == "UNAUTHENTICATED" || st == "PERMISSION_DENIED" {
					if b, err := postJSON(httpx.Anonymous(ctx), env, at(m.Full), body); err == nil && b.status == http.StatusOK && b.json {
						bypass = append(bypass, m.Full+" (gRPC without credentials: "+st+")")
						if firstBypass == nil {
							firstBypass = b.ex
						}
					}
				}
			}
		}
	}
	emit := func(rule string, ex *httpx.Exchange, data map[string]string) {
		ev := ex.Evidence()
		ev.Data = data
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: base.String(), Method: "POST"}, Evidence: ev})
	}
	if len(bypass) > 0 {
		emit(ruleGRPCGatewayAuthSkip, firstBypass, map[string]string{"methods": listOf(bypass, 10)})
	}
	if len(exposed) > 0 {
		data := map[string]string{"methods": listOf(exposed, 10)}
		if gw := first.Response.Header.Get("Grpc-Metadata-Content-Type"); gw != "" {
			data["gateway"] = "grpc-gateway"
		}
		emit(ruleGRPCGatewayExposed, first, data)
	}
}
