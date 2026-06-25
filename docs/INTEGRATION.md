# ScopeLock Integration Guide

The REMIT Capability Enforcement Gateway is a drop-in runtime replacement for ScopeLock's Python enforcement service with OPA policy evaluation.

## Architecture

```
ScopeLock Control Plane (config)  →  PostgreSQL  ←  REMIT Gateway (runtime)
                                              ↑
Agent SDK / MCP  →  POST /v1/intercept or /v1/enforce
```

## Wiring steps

### 1. Start ScopeLock stack

```bash
cd ../scopelock/infra
docker compose up -d postgres control-plane
```

### 2. Start REMIT gateway

```bash
cd ../runtime_enforcement_layer
export DATABASE_URL=postgresql://scopelock:scopelock@localhost:5433/scopelock
export CONTROL_PLANE_URL=http://localhost:3001
make run
```

### 3. Point ScopeLock clients at the gateway

Update `ENFORCEMENT_SERVICE_URL` in:

- `scopelock/infra/docker-compose.yml` → `http://remit-gateway:8443`
- Agent runtime env vars
- MCP server: `ENFORCEMENT_SERVICE_URL=http://remit-gateway:8443`

Existing ScopeLock Python/Node SDKs work unchanged via `/v1/intercept`.

### 4. Use new Action API (optional)

```python
from remit_gateway import RemitClient, Action

client = RemitClient(
    gateway_url="http://localhost:8443",
    organisation_id="...",
    session_id="sess_...",
)
result = client.enforce(Action(tool="crm_api", operation="GET", resource="/v1/customers"))
result.execute(call_crm_api)
```

## Shared database tables

| Table | Gateway usage |
|-------|---------------|
| `sessions` | Session gate (active status) |
| `allowed_profiles` | Permitted/forbidden tools |
| `passports` | Passport manifest lookup |
| `tool_registry` | Deny-by-default tool catalog |
| `revocations` | Passport/token revocation |
| `policy_assignments` | Resolve policies per agent/session |
| `policy_versions.compiled_opa` | OPA evaluation |
| `enforcement_events` | Append-only audit log |

## Policy flow

1. Operator creates policy in ScopeLock console
2. Control plane compiles to Rego (`compiled_opa`)
3. Gateway loads compiled policies on refresh interval
4. Every action evaluated against OPA + session profile
5. Decision written to `enforcement_events` → visible in compliance UI

## mTLS (production)

```bash
make certs
export REQUIRE_MTLS=true
export TLS_CERT_FILE=infra/certs/server.crt
export TLS_KEY_FILE=infra/certs/server.key
export TLS_CLIENT_CA_FILE=infra/certs/ca.crt
make run
```

SDK clients must present client certificates signed by the same CA.

## Kubernetes sidecar

Apply manifests:

```bash
kubectl apply -f infra/k8s/cert-manager.yaml
kubectl apply -f infra/k8s/deployment-sidecar.yaml
```

Annotate agent pods with `remit.io/organisation-id` and `remit.io/session-id`.
