FROM golang:1.23-alpine AS build
WORKDIR /src
COPY main.go .
RUN go mod init lab && go get github.com/go-ldap/ldap/v3@v3.4.8 && CGO_ENABLED=0 go build -o /app .
FROM alpine:3.20
COPY --from=build /app /app
CMD ["/app"]
