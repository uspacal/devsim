# Architectural Decisions

## 2026-12-24 — Core IAM Model, Go Single Binary, and Replaceable Storage
- **Status**: Approved (owner confirmation in initial project setup)
- **Decision**:
  1. Model `IAM_sim` as an **App/SaaS IAM** (OIDC / OAuth 2.0 + multi-tenant RBAC/ABAC) rather than cloud-ARN-only IAM.
  2. Build as a **single Go binary** with an embedded local Web UI (`html/template` + vanilla JS/CSS via `embed.FS`, no Node build step).
  3. Use **YAML/JSON declarative scenarios with in-memory storage** for zero-setup local simulation (no database or Docker dependency), behind clean `internal/store` repository interfaces and a reusable `storetest` contract suite so PostgreSQL can plug in later without modifying domain, OIDC, or policy code.
  4. Isolate all simulator conveniences (`/sim/*`, scenario reset, dev persona login bypass) behind `internal/sim` and `ServerConfig.SimMode` so they never leak into strict/production mode.
- **Consequences**:
  - Downstream apps can start integrating immediately with `go run ./cmd/iamsim` or the compiled binary.
  - Ephemeral state resets cleanly per test run via `/sim/reset`; persistence across restarts is intentionally deferred until PostgreSQL is introduced.
