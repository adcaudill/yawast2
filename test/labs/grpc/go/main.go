// A gRPC server built with grpc-go, for http.grpc and the injection checks;
// see ../README.md. Cleartext, with server reflection (v1 and v1alpha),
// health, and the admin services (channelz); no authentication; ReadFile
// reads any path (path traversal); RemoveFile is destructive, and counted at
// :8080/calls (yawast must never call it).
package main

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"

	"google.golang.org/grpc"
	"google.golang.org/grpc/admin"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"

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

func main() {
	_ = os.MkdirAll(docs, 0o755)
	_ = os.WriteFile(filepath.Join(docs, "notes.txt"), []byte("Shared notes.\n"), 0o644)
	go func() {
		http.HandleFunc("/calls", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]int64{"RemoveFile": removes.Load()})
		})
		log.Fatal(http.ListenAndServe(":8080", nil))
	}()
	s := grpc.NewServer()
	filespb.RegisterFileServiceServer(s, files{})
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
