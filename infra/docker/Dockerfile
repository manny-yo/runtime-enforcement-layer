FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /remit-gateway ./cmd/remit-gateway

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=builder /remit-gateway /usr/local/bin/remit-gateway
EXPOSE 8443 8080 8090
ENTRYPOINT ["/usr/local/bin/remit-gateway"]
