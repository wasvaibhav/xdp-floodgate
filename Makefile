IMAGE ?= floodgate:dev

# Native Linux (needs clang, llvm, libbpf-dev, go).
build:
	go generate ./...
	go build -o bin/floodgate ./cmd/floodgate

# BPF_PROG_RUN tests need root; unit tests don't.
test:
	go generate ./...
	sudo -E go test ./...

# Anywhere with Docker (incl. Docker Desktop on macOS/Windows).
docker-build:
	docker build -t $(IMAGE) .

docker-test:
	docker build --target build -t $(IMAGE)-build .
	docker run --rm --privileged $(IMAGE)-build sh -c \
		'mount -t bpf bpf /sys/fs/bpf 2>/dev/null; go test ./...'

# Same checks CI runs. Needs golangci-lint v2 on PATH.
lint:
	go generate ./...
	test -z "$$(gofmt -l .)" || { gofmt -d .; exit 1; }
	go vet ./...
	golangci-lint run

vuln:
	go generate ./...
	go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...

# Coverage of the pure-Go packages (no root needed).
cover:
	go test -covermode=atomic -coverprofile=cover.out ./internal/limiter
	go tool cover -func=cover.out | tail -1

.PHONY: build test docker-build docker-test lint vuln cover
