FROM golang:1.25 AS build
RUN apt-get update -qq && apt-get install -y -qq protobuf-compiler >/dev/null
RUN go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.10 && \
    go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1
WORKDIR /src
COPY files.proto main.go ./
RUN mkdir filespb && protoc --go_out=. --go_opt=module=grpclab --go-grpc_out=. --go-grpc_opt=module=grpclab files.proto && \
    go mod init grpclab && go get google.golang.org/grpc@v1.75.0 && go mod tidy && CGO_ENABLED=0 go build -o /server .
FROM gcr.io/distroless/static-debian12
COPY --from=build /server /server
ENTRYPOINT ["/server"]
