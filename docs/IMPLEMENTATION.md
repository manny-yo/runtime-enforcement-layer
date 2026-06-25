# Capability Enforcement Gateway — Implementation Summary

The **Capability Enforcement Gateway** is implemented in `runtime_enforcement_layer`. This document summarizes what was built and how to use it.

## Core Gateway (Go)

Single binary at `cmd/remit-gateway` with three deployment modes:

| Mode | Config | Port |
|------|--------|------|
| Central gateway | `MODE=central` | `:8443` |
| Sidecar proxy | `MODE=sidecar` | `:8080` |
| MCP proxy | `MODE=mcp` | `:8090` |

**Dual API** (shared enforcement pipeline):

- `POST /v1/enforce` — Action model with extended decisions (`allow`, `deny`, `flag`, `require_approval`, `sandbox`)
- `POST /v1/intercept` — ScopeLock-compatible drop-in for existing SDKs/MCP

**Pipeline flow:** session gate → passport validation → tool registry → OPA policy evaluation → profile defense-in-depth → audit

## Key Packages

| Package | Path | Purpose |
|---------|------|---------|
| Store | `internal/store/store.go` | Postgres queries mirroring ScopeLock enforcement |
| Passport | `internal/passport/validator.go` | JWKS fetch, expiry/denies/revocation checks |
| Policy | `internal/policy/engine.go` | Embedded OPA with ScopeLock Rego package parsing |
| Audit | `internal/audit/audit.go` | `enforcement_events` writes + OpenTelemetry spans |
| Auth | `internal/auth/middleware.go` | mTLS, optional HMAC request signing |

## SDKs

- **Go:** `pkg/remit/client.go`
- **Python:** `sdks/python/remit_gateway/`
- **Node:** `sdks/node/index.js`

## Infrastructure

- `infra/docker/Dockerfile` + `infra/docker-compose.yml`
- K8s: `infra/k8s/deployment-central.yaml`, `deployment-sidecar.yaml`, `cert-manager.yaml`
- Example Rego: `policies/examples/`
- Integration guide: [INTEGRATION.md](./INTEGRATION.md)

## Quick Start

```bash
# Build & test (all passing)
make build
make test

# Run against ScopeLock postgres
export DATABASE_URL=postgresql://scopelock:scopelock@localhost:5433/scopelock
export CONTROL_PLANE_URL=http://localhost:3001
make run

# Point ScopeLock clients at gateway
# ENFORCEMENT_SERVICE_URL=http://localhost:8443
```

## ScopeLock Integration

Swap `ENFORCEMENT_SERVICE_URL` in the ScopeLock stack to use this gateway. Existing Python/Node SDKs and the MCP server work unchanged via `/v1/intercept`. The gateway is the first runtime consumer of `policy_versions.compiled_opa` from the control plane.

## Repository Layout

```
runtime_enforcement_layer/
├── cmd/remit-gateway/          # Main binary
├── internal/
│   ├── action/                 # Action struct + intercept→Action adapter
│   ├── api/                    # HTTP handlers
│   ├── passport/               # Passport validation
│   ├── policy/                 # OPA engine
│   ├── enforce/                # Pipeline orchestrator
│   ├── store/                  # Postgres layer
│   ├── audit/                  # Audit + OTel
│   ├── auth/                   # mTLS + signing
│   ├── proxy/                  # Sidecar mode
│   └── mcp/                    # MCP proxy mode
├── pkg/remit/                  # Go SDK
├── sdks/python/remit_gateway/  # Python SDK
├── sdks/node/                  # Node SDK
├── policies/examples/          # Example Rego policies
├── infra/                      # Docker + Kubernetes
└── docs/                       # Documentation
```

## API Contracts

### POST /v1/enforce

Request:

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

Response:

```json
{
  "decision": "allow",
  "executed": true,
  "reason": "...",
  "policy_version": "pv_123",
  "passport_version": "1.0",
  "risk_score": 0.1,
  "action_id": "act_...",
  "event_id": "uuid"
}
```

### POST /v1/intercept (ScopeLock compatible)

Input: `organisation_id`, `session_id`, `tool_name`, `parameters`, `passport_id`, `token_jwt`, `action_id`

Output:

```json
{
  "data": {
    "action_id": "act_...",
    "verdict": "allow|flag|block",
    "risk_score": 0.1,
    "reasoning": "...",
    "executed": true,
    "event_id": "uuid",
    "capability": "read_crm"
  }
}
```

### Decision mapping

| Internal decision | ScopeLock verdict | executed |
|-------------------|-------------------|----------|
| allow | allow | true |
| flag | flag | true |
| sandbox | flag | true |
| deny | block | false |
| require_approval | block | false |

## Security

| Layer | Implementation |
|-------|----------------|
| SDK ↔ Gateway | mTLS (`make certs` for dev; cert-manager for prod) |
| Gateway auth | Client cert CN validation |
| JWT | Capability token validation via JWKS |
| Request signing | Optional `X-Remit-Signature: HMAC-SHA256` |
| Default posture | Deny-by-default tool registry; optional `REQUIRE_PASSPORT=true` |

## Testing

```bash
make test
```

Unit tests cover action adapters, passport validation, OPA evaluation, decision mapping, and auth middleware. Integration tests against ScopeLock postgres are available when `DATABASE_URL`, `TEST_ORG_ID`, and `TEST_SESSION_ID` are set.
