package domain

import "time"

// Effect is the outcome of a policy statement.
type Effect string

const (
	EffectAllow Effect = "allow"
	EffectDeny  Effect = "deny"
)

// Tenant represents an isolated organization or workspace boundary.
type Tenant struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Slug       string         `json:"slug"`
	Status     string         `json:"status"` // "active" | "suspended"
	Attributes map[string]any `json:"attributes,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
}

// User represents a human identity scoped to a tenant.
type User struct {
	ID                string         `json:"id"`
	TenantID          string         `json:"tenant_id"`
	Email             string         `json:"email"`
	DisplayName       string         `json:"display_name"`
	GivenName         string         `json:"given_name,omitempty"`
	FamilyName        string         `json:"family_name,omitempty"`
	PreferredUsername string         `json:"preferred_username,omitempty"`
	PasswordHash      string         `json:"-"`
	Status            string         `json:"status"` // "active" | "disabled"
	EmailVerified     bool           `json:"email_verified"`
	Roles             []string       `json:"roles"`
	Groups            []string       `json:"groups"`
	Attributes        map[string]any `json:"attributes,omitempty"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
}

// Group represents a tenant-scoped collection of users inheriting roles.
type Group struct {
	ID          string         `json:"id"`
	TenantID    string         `json:"tenant_id"`
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Roles       []string       `json:"roles"`
	Attributes  map[string]any `json:"attributes,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

// Role binds a set of permission patterns (e.g. "invoices:read", "projects:*") to principals.
type Role struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Permissions []string  `json:"permissions"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Condition is a single ABAC predicate evaluated against subject, resource, tenant, and request context.
type Condition struct {
	Attribute string `json:"attribute" yaml:"attribute"`
	Operator  string `json:"operator" yaml:"operator"` // eq, neq, in, not_in, contains, prefix, gt, gte, lt, lte, exists
	Value     any    `json:"value" yaml:"value"`
}

// Policy defines an explicit allow or deny rule with optional ABAC conditions.
// Explicit deny always overrides allow.
type Policy struct {
	ID          string      `json:"id"`
	TenantID    string      `json:"tenant_id"`
	Name        string      `json:"name"`
	Description string      `json:"description,omitempty"`
	Effect      Effect      `json:"effect"`
	Principals  []string    `json:"principals"` // e.g. "*", "user:u1", "role:admin", "group:eng", "client:svc-1"
	Actions     []string    `json:"actions"`    // glob patterns e.g. "invoices:read", "projects:*"
	Resources   []string    `json:"resources"`  // glob patterns e.g. "invoice:*", "project/alpha"
	Conditions  []Condition `json:"conditions,omitempty"`
	CreatedAt   time.Time   `json:"created_at"`
	UpdatedAt   time.Time   `json:"updated_at"`
}

// OAuthClient represents an interactive OAuth2/OIDC client or a machine-to-machine service account.
type OAuthClient struct {
	ID                     string         `json:"id"`
	TenantID               string         `json:"tenant_id,omitempty"` // empty allows multi-tenant login
	Name                   string         `json:"name"`
	Type                   string         `json:"type"` // "public" | "confidential" | "service_account"
	SecretHash             string         `json:"-"`
	Subject                string         `json:"subject,omitempty"` // optional custom sub for client_credentials; defaults to "client:<id>"
	RedirectURIs           []string       `json:"redirect_uris,omitempty"`
	PostLogoutRedirectURIs []string       `json:"post_logout_redirect_uris,omitempty"`
	Audiences              []string       `json:"audiences,omitempty"` // access token aud claim(s); defaults to client ID when empty
	GrantTypes             []string       `json:"grant_types"`
	AllowedScopes          []string       `json:"allowed_scopes"`
	Roles                  []string       `json:"roles,omitempty"`
	Attributes             map[string]any `json:"attributes,omitempty"`
	AccessTokenTTL         time.Duration  `json:"access_token_ttl,omitempty"`
	RefreshTokenTTL        time.Duration  `json:"refresh_token_ttl,omitempty"`
	CreatedAt              time.Time      `json:"created_at"`
	UpdatedAt              time.Time      `json:"updated_at"`
}

// AuthCode is a single-use OAuth2 authorization code bound to PKCE and redirect URI.
type AuthCode struct {
	Code                string
	ClientID            string
	TenantID            string
	UserID              string
	RedirectURI         string
	Scopes              []string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	CustomClaims        map[string]any
	ExpiresAt           time.Time
	Used                bool
}

// RefreshToken represents a persisted opaque refresh token (stored hashed).
type RefreshToken struct {
	TokenHash    string
	FamilyID     string
	ClientID     string
	TenantID     string
	UserID       string
	Scopes       []string
	CustomClaims map[string]any
	ExpiresAt    time.Time
	Revoked      bool
	CreatedAt    time.Time
}

// AuditEvent records security-relevant actions across authn, authz, admin, and simulator layers.
type AuditEvent struct {
	ID        string         `json:"id"`
	Timestamp time.Time      `json:"timestamp"`
	TenantID  string         `json:"tenant_id,omitempty"`
	Category  string         `json:"category"` // "authn" | "authz" | "admin" | "sim"
	Action    string         `json:"action"`
	ActorID   string         `json:"actor_id,omitempty"`
	ActorType string         `json:"actor_type,omitempty"` // "user" | "client" | "admin" | "system"
	Resource  string         `json:"resource,omitempty"`
	Outcome   string         `json:"outcome"` // "allow" | "deny" | "success" | "failure"
	Details   map[string]any `json:"details,omitempty"`
}

// AuditFilter narrows audit log queries.
type AuditFilter struct {
	TenantID string
	Category string
	Outcome  string
	ActorID  string
	Limit    int
}
