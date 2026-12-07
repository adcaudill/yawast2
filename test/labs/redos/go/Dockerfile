FROM golang:1.24 AS build
WORKDIR /src
COPY main.go .
RUN go mod init lab && CGO_ENABLED=0 go build -o /lab .
FROM gcr.io/distroless/static
COPY --from=build /lab /lab
CMD ["/lab"]
