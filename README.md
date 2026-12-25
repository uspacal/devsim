# IAM_sim

A local, single-binary **App/SaaS IAM Simulator** written in Go (OIDC / OAuth 2.0 + Multi-Tenant RBAC/ABAC + Embedded Web UI), structured so its core packages can evolve directly into a production IAM service with PostgreSQL.

## Quick Start

```powershell
# Run directly with Go
go run ./cmd/iamsim

# Or build a standalone single binary (Web UI is embedded)
go build -o bin/iamsim.exe ./cmd/iamsim
.\bin\iamsim.exe
```

Open the local developer console at `http://127.0.0.1:8080/ui`.

## CLI Flags & Environment Variables

| Flag | Env Var | Default | Description |
|---|---|---|---|
| `-addr` | `IAMSIM_ADDR` | `127.0.0.1:8080` | HTTP listen address |
| `-issuer` | `IAMSIM_ISSUER` | `http://<addr>` | OIDC `iss` URL |
| `-scenarios-dir` | `IAMSIM_SCENARIOS_DIR` | `scenarios` | Directory of `.yaml`/`.yml`/`.json` scenario files |
| `-scenario` | `IAMSIM_SCENARIO` | `ticketsys-dev` | Initial scenario ID or file path |
| `-relay-url` | `IAMSIM_RELAY_URL` | `http://localhost:8081` | Relay API base URL for inbound mail & customer portal |
| `-sim` | — | `true` | Enable `/sim/*` simulator endpoints and dev persona login; set `-sim=false` for strict IAM mode |

## Key Endpoints

### OIDC / OAuth 2.0
- `GET /.well-known/openid-configuration` — OIDC discovery
- `GET /.well-known/jwks.json` — RS256 public keys (supports live rotation)
- `GET / POST /oauth/authorize` — Authorization Code + PKCE (`S256`) with dev persona switcher (in `-sim` mode) and standard bcrypt password login
- `POST /oauth/token` — `authorization_code`, `client_credentials`, and rotating `refresh_token` (with reuse detection)
- `GET / POST /oauth/userinfo` — Verified Bearer token user claims (`sub`, `name`, `preferred_username`, `email`, `roles`, `groups`)
- `GET / POST /oauth/logout` — RP-Initiated Logout (`end_session_endpoint`) with validated `post_logout_redirect_uri`
- `POST /oauth/introspect` — RFC 7662 introspection (JWTs & refresh tokens)
- `POST /oauth/revoke` — RFC 7009 revocation (JTI denylist & refresh token revocation)

### Multi-Tenant IAM, Directory & Mail APIs
- `GET /api/v1/users` — Bearer-authenticated tenant-scoped employee directory (`sub`, `preferred_username`, `name`, `email`) filtered by the caller's `tid` claim
- `POST /api/v1/mail/send` — Bearer-authenticated (`mail:send` scope) outbound mail receiver (`202 Accepted`), delivering emails to simulated mailboxes
- `POST /api/v1/authz/evaluate` — Deny-by-default RBAC + ABAC evaluation with full trace
- `POST /api/v1/tokens/inspect` — Decode and verify JWT or refresh token state
- `GET /api/v1/audit` — Filterable audit log (`tenant_id`, `category`, `outcome`, `actor_id`, `limit`)
- CRUD under `/api/v1/tenants`, `/api/v1/tenants/{tenantID}/{users,groups,roles,policies}`, and `/api/v1/clients`

### Simulator Controls (`-sim=true` only)
- `GET /sim/scenarios` — List available scenarios
- `POST /sim/scenarios/{id}/load` — Switch active scenario
- `POST /sim/scenarios/upload` — Seed from inline YAML/JSON payload
- `POST /sim/scenarios/save` — Save current live UI/API edits back to the active scenario file
- `POST /sim/reset` — Reload active scenario from disk and clear ephemeral tokens
- `POST /sim/keys/rotate` — Rotate active RSA signing key while retaining previous public keys in JWKS
- `POST /sim/quick-token` — Mint signed tokens directly for a seeded user/client

## Bundled Scenarios
- [scenarios/default.yaml](scenarios/default.yaml) — Single-org starter workspace (`acme`) with admin, developer, viewer, contractor personas, ABAC explicit-deny rules, PKCE SPA, confidential backend, and billing service account.
- [scenarios/multi-tenant-saas.yaml](scenarios/multi-tenant-saas.yaml) — Two isolated tenants (`acme` Enterprise and `globex` Starter) for cross-tenant isolation and plan-gating tests.
- [scenarios/ticket-system.yaml](scenarios/ticket-system.yaml) — Ready-to-use OIDC/PKCE scenario for the local Ticket System (Vite `:5173` SPA `ticket-web`, access token audience `ticket-api`, opaque actor `sub` IDs, `preferred_username`, and logout redirect URIs).

### Running for the Ticket System

```powershell
.\bin\iamsim.exe -scenario ticket-system
```

Matching environment variables for the ticket system:

```dotenv
# Go API
OIDC_ISSUER=http://localhost:8080
OIDC_AUDIENCE=ticket-api

# Vite Web SPA
VITE_OIDC_ISSUER=http://localhost:8080
VITE_OIDC_CLIENT_ID=ticket-web
VITE_OIDC_REDIRECT_URI=http://localhost:5173/auth/callback
VITE_OIDC_SCOPES=openid profile email
```

## Running Tests

```powershell
go vet ./...
go test -v ./...
```
