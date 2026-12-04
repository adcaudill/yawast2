VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/adcaudill/yawast2/internal/version.Version=$(VERSION)
XENON_URL ?= http://127.0.0.1:5000

.PHONY: build test race lint integration xenon clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/yawast ./cmd/yawast

test:
	go test ./...

race:
	go test -race ./...

lint:
	golangci-lint run

# Requires a running xenon instance; see `make xenon`.
integration:
	XENON_URL=$(XENON_URL) go test -tags integration -count=1 -v ./test/integration/

# Builds and starts xenon in Docker on port 5000.
xenon:
	@test -d .xenon || git clone --depth 1 https://github.com/adcaudill/xenon.git .xenon
	docker build -t xenon:local .xenon
	docker run -d --rm --name xenon -p 5000:5000 xenon:local

clean:
	rm -rf bin .xenon
