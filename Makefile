VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X github.com/iankvw/wol/internal/version.Version=$(VERSION) -X github.com/iankvw/wol/internal/version.Commit=$(COMMIT) -X github.com/iankvw/wol/internal/version.BuildTime=$(BUILD_TIME)

STATICCHECK_VER := v0.8.2
GOVULNCHECK_VER := v1.10.0

.PHONY: build test lint fuzz vuln docker-backend docker-relay compat clean

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/wol-backend ./cmd/backend
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/wol-relay ./cmd/relay

test:
	go test -race -count=1 -coverprofile=cover.out ./...

lint:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go run honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VER) ./...

fuzz:
	go test -fuzz=. -fuzztime=20s ./internal/magic/...
	go test -fuzz=. -fuzztime=20s ./internal/netguard/...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VER) ./...

docker-backend:
	docker build --target backend -t wol/backend:dev .

docker-relay:
	docker build --target relay -t wol/relay:dev .

compat:
	go test -race -count=1 ./test/compat/...

clean:
	rm -rf bin dist cover.out internal.cover
