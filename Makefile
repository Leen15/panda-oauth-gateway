.PHONY: test fmt vet build up down logs

test:
	go test ./...

fmt:
	gofmt -w cmd internal

vet:
	go vet ./...

build:
	go build -o bin/panda-oauth-gateway ./cmd/gateway

up:
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f gateway
