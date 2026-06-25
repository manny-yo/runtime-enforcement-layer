.PHONY: build run test certs tidy docker

GOBIN ?= $(shell go env GOPATH 2>/dev/null)/bin

build:
	go build -o bin/remit-gateway ./cmd/remit-gateway

run:
	MODE=central LISTEN_ADDR=:8443 go run ./cmd/remit-gateway

test:
	go test ./...

tidy:
	go mod tidy

docker:
	docker build -f infra/docker/Dockerfile -t remit-gateway:latest .

certs:
	@mkdir -p infra/certs
	@openssl req -x509 -newkey rsa:4096 -keyout infra/certs/ca.key -out infra/certs/ca.crt -days 365 -nodes -subj "/CN=REMIT Dev CA" 2>/dev/null
	@openssl req -newkey rsa:4096 -keyout infra/certs/server.key -out infra/certs/server.csr -nodes -subj "/CN=remit-gateway" 2>/dev/null
	@openssl x509 -req -in infra/certs/server.csr -CA infra/certs/ca.crt -CAkey infra/certs/ca.key -CAcreateserial -out infra/certs/server.crt -days 365 2>/dev/null
	@openssl req -newkey rsa:4096 -keyout infra/certs/client.key -out infra/certs/client.csr -nodes -subj "/CN=agent-dev" 2>/dev/null
	@openssl x509 -req -in infra/certs/client.csr -CA infra/certs/ca.crt -CAkey infra/certs/ca.key -CAcreateserial -out infra/certs/client.crt -days 365 2>/dev/null
	@echo "Dev certs written to infra/certs/"
