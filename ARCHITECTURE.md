# Architecture

`IAM_sim` is organized around two boundaries:

1. **Production IAM Core (`internal/domain`, `internal/store`, `internal/oidc`, `internal/authz`, `internal/audit`, `internal/api`)** — Implements standard OIDC/OAuth 2.0, multi-tenant RBAC/ABAC policy evaluation, bcrypt credential verification, refresh token rotation with reuse detection, and structured audit logging.
2. **Simulator Layer (`internal/sim`, `/sim/*` routes, persona login toggle)** — Strictly gated behind `ServerConfig.SimMode` (`-sim`). When `-sim=false`, `/sim/*` routes are not mounted and one-click persona login returns `403 Forbidden`.

## Package Map

| Package | Responsibility |
|---|---|
| `cmd/iamsim` | Single-binary entrypoint, CLI flags/env config, wiring, graceful shutdown |
| `internal/domain` | Core entities (`Tenant`, `User`, `Group`, `Role`, `Policy`, `OAuthClient`, `AuthCode`, `RefreshToken`, `AuditEvent`) and sentinel errors |
| `internal/store` | `Store`, `Repositories`, `WithTx`, and simulator-only `Resettable` interfaces |
| `internal/store/memory` | Thread-safe in-memory backend with deep-cloned copies and copy-on-write transactional rollback |
| `internal/store/storetest` | Shared contract test suite every storage backend (including a future `internal/store/postgres`) must pass |
| `internal/oidc` | RSA-2048 `KeyManager` + JWKS rotation, OIDC discovery, PKCE S256, token issuance/rotation/revocation/introspection |
| `internal/authz` | Deny-by-default multi-tenant RBAC + ABAC engine (`explicit deny > allow policy / role permission > default deny`) with per-policy and per-condition trace |
| `internal/audit` | Structured append-only audit logger |
| `internal/sim` | Declarative YAML/JSON scenario parser, directory scanner, and instant reset manager |
| `internal/ui` | Embedded (`embed.FS`) `html/template` + vanilla JS/CSS local developer console |
| `internal/api` | Go `net/http` `ServeMux` router, JSON/form handlers, CORS, and error mapping |

## Future PostgreSQL Migration Path

To graduate the simulator core into the production IAM system:

1. Add `internal/store/postgres` implementing `store.Store` (intentionally *not* implementing `store.Resettable`).
2. Run `storetest.Run(t, newPostgresStore)` against a disposable test database to verify behavioral parity with `internal/store/memory`.
3. Swap `memory.New()` for `postgres.New(pool)` in the production binary entrypoint, run with `SimMode: false`, and protect `/api/v1/*` management endpoints with authenticated admin scopes/policies.
4. Load persistent RSA signing keys from KMS/HSM/Secret Manager into `oidc.KeyManager`.

## Verified Commands

```powershell
go vet ./...
go test -v ./...
go build -o bin/iamsim.exe ./cmd/iamsim
```
