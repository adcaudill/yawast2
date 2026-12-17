FROM golang:1.25 AS build
RUN apt-get update -qq && apt-get install -y -qq protobuf-compiler >/dev/null
RUN go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.10 && \
    go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1 && \
    go install github.com/grpc-ecosystem/grpc-gateway/v2/protoc-gen-grpc-gateway@v2.27.3
WORKDIR /src
COPY go.mod files.proto main.go ./
RUN mkdir filespb && protoc --go_out=. --go_opt=module=grpclab --go-grpc_out=. --go-grpc_opt=module=grpclab \
      --grpc-gateway_out=. --grpc-gateway_opt=module=grpclab,generate_unbound_methods=true files.proto && \
    go get google.golang.org/grpc@v1.75.1 github.com/grpc-ecosystem/grpc-gateway/v2@v2.27.3 && go mod tidy && CGO_ENABLED=0 go build -o /server .
FROM gcr.io/distroless/static-debian12
COPY --from=build /server /server
ENTRYPOINT ["/server"]
