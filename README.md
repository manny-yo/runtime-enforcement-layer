# REMIT Capability Enforcement Gateway

High-performance Go runtime firewall for AI agents. Intercepts every tool/API call and enforces Passport constraints, OPA policies, and risk decisions **before** execution.

Works alongside [ScopeLock](../scopelock) as the runtime enforcement layer.

## Features

- **Dual API**: `POST /v1/enforce` (Action model) + `POST /v1/intercept` (ScopeLock compat)
- **Embedded OPA** policy evaluation using compiled Rego from ScopeLock control plane
- **Passport validation** with JWKS, expiry, denies, revocations
- **Three deployment modes**: central gateway, MCP proxy, Kubernetes sidecar
- **SDKs**: Go, Python, Node with mTLS and optional request signing
- **Audit**: Postgres `enforcement_events` + OpenTelemetry spans

## Quick start

```bash
# Generate dev mTLS certs
make certs

# Build
make build

# Run central gateway (requires ScopeLock postgres on :5433)
make run
```

## API

### POST /v1/enforce

```json
{
  "action": {
    "tool": "crm_api",
    "operation": "GET",
    "resource": "/v1/customers"
  },
  "organisation_id": "uuid",
  "session_id": "sess_..."
}
```

### POST /v1/intercept (ScopeLock compatible)

Drop-in replacement for `apps/enforcement` — point `ENFORCEMENT_SERVICE_URL` at this gateway.

## Deployment modes

| Mode | Env | Description |
|------|-----|-------------|
| `central` | `MODE=central` | SaaS API endpoint on `:8443` |
| `sidecar` | `MODE=sidecar` | Reverse proxy on `:8080` |
| `mcp` | `MODE=mcp` | MCP JSON-RPC proxy on `:8090` |

## Integration with ScopeLock

See [docs/INTEGRATION.md](docs/INTEGRATION.md).

## Project structure

```
cmd/remit-gateway/     # Main binary
internal/              # Gateway implementation
pkg/remit/             # Go SDK
sdks/python/           # Python SDK
sdks/node/             # Node SDK
policies/examples/     # Example Rego policies
infra/                 # Docker + Kubernetes
```
