VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/adcaudill/yawast2/internal/version.Version=$(VERSION)
XENON_URL ?= http://127.0.0.1:5000

.PHONY: build test race lint integration integration-external xenon update-versions update-error-rules update-retire update-asn update-roots update-tls-data update-chrome-ua update-jwt-secrets update-data clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/yawast ./cmd/yawast

# The browser-driven sign-in tests (checks/auth) wait on TOTP codes and
# mail, two to three minutes under -race: the same limit as CI, with room.
test:
	go test -timeout 20m ./...

race:
	go test -race -timeout 40m ./...

lint:
	./scripts/lint.sh

# Scans xenon in-process over HTTP and HTTPS (also part of `make test`).
integration:
	go test -count=1 -timeout 40m -v ./test/integration/

# Scans an external xenon instance, e.g. one started with `make xenon`.
integration-external:
	XENON_URL=$(XENON_URL) go test -count=1 -v -run TestXenon ./test/integration/

# Builds and starts xenon in Docker (HTTP on 5000, HTTPS on 5443).
xenon:
	@test -d .xenon || git clone --depth 1 https://github.com/adcaudill/xenon.git .xenon
	docker build -t xenon:local .xenon
	docker run -d --rm --name xenon -p 5000:5000 -p 5443:5443 xenon:local

# Refresh embedded third-party data (also done weekly by CI; see THIRD_PARTY.md).
update-chrome-ua:
	./scripts/update-chrome-ua.sh

update-data: update-versions update-error-rules update-retire update-asn update-roots update-tls-data update-chrome-ua update-jwt-secrets

update-versions:
	./scripts/update-versions.sh

update-error-rules:
	./scripts/update-error-rules.sh

update-retire:
	./scripts/update-retire.sh

update-asn:
	./scripts/update-asn.sh

update-jwt-secrets:
	./scripts/update-jwt-secrets.sh

update-roots:
	./scripts/update-roots.sh

update-tls-data:
	./scripts/update-tls-data.sh

clean:
	rm -rf bin .xenon
