package store

import (
	"context"
	"time"

	"iamsim/internal/domain"
)

// Repositories defines the persistence contract shared by all storage implementations
// (in-memory for local simulation today, PostgreSQL for production later).
// All methods accept context.Context and return domain sentinel errors.
type Repositories interface {
	// Tenants
	CreateTenant(ctx context.Context, t domain.Tenant) error
	GetTenant(ctx context.Context, id string) (domain.Tenant, error)
	ListTenants(ctx context.Context) ([]domain.Tenant, error)
	UpdateTenant(ctx context.Context, t domain.Tenant) error
	DeleteTenant(ctx context.Context, id string) error

	// Users (scoped to TenantID)
	CreateUser(ctx context.Context, u domain.User) error
	GetUser(ctx context.Context, tenantID, userID string) (domain.User, error)
	GetUserByEmail(ctx context.Context, tenantID, email string) (domain.User, error)
	ListUsers(ctx context.Context, tenantID string) ([]domain.User, error)
	UpdateUser(ctx context.Context, u domain.User) error
	DeleteUser(ctx context.Context, tenantID, userID string) error

	// Groups (scoped to TenantID)
	CreateGroup(ctx context.Context, g domain.Group) error
	GetGroup(ctx context.Context, tenantID, groupID string) (domain.Group, error)
	ListGroups(ctx context.Context, tenantID string) ([]domain.Group, error)
	UpdateGroup(ctx context.Context, g domain.Group) error
	DeleteGroup(ctx context.Context, tenantID, groupID string) error

	// Roles (scoped to TenantID)
	CreateRole(ctx context.Context, r domain.Role) error
	GetRole(ctx context.Context, tenantID, roleID string) (domain.Role, error)
	ListRoles(ctx context.Context, tenantID string) ([]domain.Role, error)
	UpdateRole(ctx context.Context, r domain.Role) error
	DeleteRole(ctx context.Context, tenantID, roleID string) error

	// Policies (scoped to TenantID)
	CreatePolicy(ctx context.Context, p domain.Policy) error
	GetPolicy(ctx context.Context, tenantID, policyID string) (domain.Policy, error)
	ListPolicies(ctx context.Context, tenantID string) ([]domain.Policy, error)
	UpdatePolicy(ctx context.Context, p domain.Policy) error
	DeletePolicy(ctx context.Context, tenantID, policyID string) error

	// OAuth Clients & Service Accounts
	CreateClient(ctx context.Context, c domain.OAuthClient) error
	GetClient(ctx context.Context, clientID string) (domain.OAuthClient, error)
	ListClients(ctx context.Context, tenantID string) ([]domain.OAuthClient, error)
	UpdateClient(ctx context.Context, c domain.OAuthClient) error
	DeleteClient(ctx context.Context, clientID string) error

	// OAuth / OIDC Ephemeral & Token State
	SaveAuthCode(ctx context.Context, code domain.AuthCode) error
	ConsumeAuthCode(ctx context.Context, code string) (domain.AuthCode, error)

	SaveRefreshToken(ctx context.Context, token domain.RefreshToken) error
	GetRefreshToken(ctx context.Context, tokenHash string) (domain.RefreshToken, error)
	RevokeRefreshToken(ctx context.Context, tokenHash string) error
	RevokeRefreshTokenFamily(ctx context.Context, familyID string) error

	RevokeJTI(ctx context.Context, jti string, expiresAt time.Time) error
	IsJTIRevoked(ctx context.Context, jti string) (bool, error)

	// Audit Events
	AppendAudit(ctx context.Context, ev domain.AuditEvent) error
	ListAudit(ctx context.Context, filter domain.AuditFilter) ([]domain.AuditEvent, error)
}

// Store is the top-level persistence port with explicit transaction support.
type Store interface {
	Repositories
	WithTx(ctx context.Context, fn func(ctx context.Context, tx Repositories) error) error
}

// Snapshot holds a full point-in-time dataset for declarative scenario seeding and reset.
type Snapshot struct {
	Tenants  []domain.Tenant
	Users    []domain.User
	Groups   []domain.Group
	Roles    []domain.Role
	Policies []domain.Policy
	Clients  []domain.OAuthClient
}

// Resettable is an optional simulator-only capability implemented by the in-memory store.
// Production backends (e.g., PostgreSQL) intentionally do NOT implement this interface.
type Resettable interface {
	ReplaceAll(ctx context.Context, snap Snapshot) error
}
