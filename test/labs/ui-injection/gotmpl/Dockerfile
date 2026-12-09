FROM golang:1.23-alpine AS build
WORKDIR /src
COPY main.go .
RUN go mod init lab >/dev/null 2>&1 && CGO_ENABLED=0 go build -o /app main.go

FROM alpine:3.20
COPY --from=build /app /app
CMD ["/app"]
