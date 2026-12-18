BINARY := ovn-port-metrics-exporter
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X 'main.version=$(VERSION)'

.PHONY: build test race vet fmt lint clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) .
	CGO_ENABLED=0 go build -trimpath -o loaddebug ./cmd/loaddebug

test:
	go test -count=1 ./...

race:
	go test -race -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -s -w .

lint:
	golangci-lint run ./...

clean:
	rm -f $(BINARY) ore loaddebug coverage.* *.out *.metrics
