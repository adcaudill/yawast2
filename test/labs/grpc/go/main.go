// gRPC servers built with grpc-go, for http.grpc and the injection checks;
// see ../README.md.
//
//	:50051  grpc-go, cleartext, with server reflection (v1 and v1alpha),
//	        health, and the admin services (channelz). FileService needs no
//	        credentials; ReadFile reads any path (path traversal); RemoveFile
//	        is destructive, counted at :8080/calls (yawast must never call
//	        it). AccountsService needs the token (an interceptor).
//	:8081   grpc-gateway with generate_unbound_methods, so every method is
//	        POST /package.Service/Method as JSON, registered in process
//	        (RegisterXxxHandlerServer): it skips the interceptor, so
//	        AccountsService answers anyone through it.
//	:50052  a hand-made gRPC server (net/http, h2c) that checks a message's
//	        size on the wire (4 MiB) but decompresses gzip without a limit.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"
	"google.golang.org/grpc/admin"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/status"

	"grpclab/filespb"
)

const docs = "/srv/files"

var removes atomic.Int64

type files struct{ filespb.UnimplementedFileServiceServer }

func (files) ReadFile(_ context.Context, r *filespb.ReadFileRequest) (*filespb.ReadFileResponse, error) {
	b, err := os.ReadFile(filepath.Join(docs, r.GetPath())) // no check that it stays in docs
	if err != nil {
		return nil, err
	}
	return &filespb.ReadFileResponse{Content: string(b)}, nil
}

func (files) ListFiles(_ context.Context, _ *filespb.ListFilesRequest) (*filespb.ListFilesResponse, error) {
	entries, _ := os.ReadDir(docs)
	out := &filespb.ListFilesResponse{}
	for _, e := range entries {
		out.Names = append(out.Names, e.Name())
	}
	return out, nil
}

func (files) RemoveFile(context.Context, *filespb.RemoveFileRequest) (*filespb.RemoveFileResponse, error) {
	removes.Add(1)
	return &filespb.RemoveFileResponse{}, nil
}

type accounts struct {
	filespb.UnimplementedAccountsServiceServer
}

func (accounts) GetAccount(_ context.Context, r *filespb.GetAccountRequest) (*filespb.Account, error) {
	return &filespb.Account{Id: r.GetId(), Email: "admin@lab.test", Role: "admin"}, nil
}

// auth wants the token for AccountsService.
func auth(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
	if strings.HasPrefix(info.FullMethod, "/lab.files.v1.AccountsService/") {
		md, _ := metadata.FromIncomingContext(ctx)
		if v := md.Get("authorization"); len(v) == 0 || v[0] != "Bearer lab-token" {
			return nil, status.Error(codes.Unauthenticated, "missing or invalid token")
		}
	}
	return h(ctx, req)
}

// limits is a hand-made gRPC server whose size check is on the wire only.
func limits(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
	reply := func(code int, msg string, out []byte) {
		w.WriteHeader(http.StatusOK)
		if out != nil {
			frame := make([]byte, 5+len(out))
			binary.BigEndian.PutUint32(frame[1:5], uint32(len(out)))
			copy(frame[5:], out)
			_, _ = w.Write(frame)
		}
		w.Header().Set("Grpc-Status", string(rune('0'+code%10)))
		if code >= 10 {
			w.Header().Set("Grpc-Status", "1"+string(rune('0'+code%10)))
		}
		w.Header().Set("Grpc-Message", msg)
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if r.URL.Path != "/grpc.health.v1.Health/Check" {
		reply(12, "unknown method", nil)
		return
	}
	if len(body) < 5 {
		reply(13, "short message", nil)
		return
	}
	if n := binary.BigEndian.Uint32(body[1:5]); n > 4<<20 {
		reply(8, "grpc: received message larger than max", nil)
		return
	}
	msg := body[5:]
	if body[0] == 1 && r.Header.Get("Grpc-Encoding") == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(msg))
		if err != nil {
			reply(13, "bad gzip", nil)
			return
		}
		msg, _ = io.ReadAll(zr) // no limit: the bug
	}
	_ = msg
	reply(0, "", []byte{0x08, 0x01}) // SERVING
}

func main() {
	_ = os.MkdirAll(docs, 0o755)
	_ = os.WriteFile(filepath.Join(docs, "notes.txt"), []byte("Shared notes.\n"), 0o644)
	go func() {
		m := http.NewServeMux()
		m.HandleFunc("/calls", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]int64{"RemoveFile": removes.Load()})
		})
		log.Fatal(http.ListenAndServe(":8080", m))
	}()
	go func() {
		gw := runtime.NewServeMux()
		ctx := context.Background()
		if err := filespb.RegisterFileServiceHandlerServer(ctx, gw, files{}); err != nil {
			log.Fatal(err)
		}
		if err := filespb.RegisterAccountsServiceHandlerServer(ctx, gw, accounts{}); err != nil {
			log.Fatal(err)
		}
		log.Fatal(http.ListenAndServe(":8081", gw))
	}()
	go func() {
		srv := &http.Server{Addr: ":50052", Handler: http.HandlerFunc(limits), Protocols: new(http.Protocols)}
		srv.Protocols.SetHTTP1(true)
		srv.Protocols.SetUnencryptedHTTP2(true)
		log.Fatal(srv.ListenAndServe())
	}()
	s := grpc.NewServer(grpc.UnaryInterceptor(auth))
	filespb.RegisterFileServiceServer(s, files{})
	filespb.RegisterAccountsServiceServer(s, accounts{})
	healthpb.RegisterHealthServer(s, health.NewServer())
	reflection.Register(s)
	cleanup, err := admin.Register(s)
	if err != nil {
		log.Fatal(err)
	}
	defer cleanup()
	l, err := net.Listen("tcp", ":50051")
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(s.Serve(l))
}
