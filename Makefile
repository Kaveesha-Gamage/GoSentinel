APP_NAME := gosentinel
PKG := ./cmd/gosentinel
VERSION ?= 1.0.0
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X github.com/gosentinel/gosentinel/internal/cli.Version=$(VERSION) -X github.com/gosentinel/gosentinel/internal/cli.Commit=$(COMMIT) -X github.com/gosentinel/gosentinel/internal/cli.BuildDate=$(BUILD_DATE)

.PHONY: all fmt vet test race build build-all docker clean

all: fmt vet test build

fmt:
	gofmt -w .

vet:
	go vet ./...

test:
	go test -v ./...

race:
	go test -race -v ./...

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(APP_NAME) $(PKG)

build-all:
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(APP_NAME)-linux-amd64 $(PKG)
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(APP_NAME)-linux-arm64 $(PKG)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(APP_NAME)-darwin-amd64 $(PKG)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(APP_NAME)-darwin-arm64 $(PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(APP_NAME)-windows-amd64.exe $(PKG)

docker:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg BUILD_DATE=$(BUILD_DATE) -t $(APP_NAME):$(VERSION) .

clean:
	rm -rf bin dist $(APP_NAME) $(APP_NAME).exe coverage.out
