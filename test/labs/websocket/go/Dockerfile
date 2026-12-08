FROM golang:1.23-alpine AS build
WORKDIR /src
COPY main.go .
COPY go.mod .
RUN go get github.com/gorilla/websocket@v1.5.3 && CGO_ENABLED=0 go build -o /app .
FROM alpine:3.20
COPY --from=build /app /app
CMD ["/app"]
