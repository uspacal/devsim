package memory

import (
	"context"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"iamsim/internal/domain"
	"iamsim/internal/store"
)

const defaultMaxAuditEvents = 5000

type scopedKey struct {
	tenantID string
	id       string
}

type state struct {
	tenants       map[string]domain.Tenant
	users         map[scopedKey]domain.User
	groups        map[scopedKey]domain.Group
	roles         map[scopedKey]domain.Role
	policies      map[scopedKey]domain.Policy
	clients       map[string]domain.OAuthClient
	authCodes     map[string]domain.AuthCode
	refreshTokens map[string]domain.RefreshToken
	revokedJTIs   map[string]time.Time
	audit         []domain.AuditEvent
}

func newState() *state {
	return &state{
		tenants:       make(map[string]domain.Tenant),
		users:         make(map[scopedKey]domain.User),
		groups:        make(map[scopedKey]domain.Group),
		roles:         make(map[scopedKey]domain.Role),
		policies:      make(map[scopedKey]domain.Policy),
		clients:       make(map[string]domain.OAuthClient),
		authCodes:     make(map[string]domain.AuthCode),
		refreshTokens: make(map[string]domain.RefreshToken),
		revokedJTIs:   make(map[string]time.Time),
	}
}

func (s *state) clone() *state {
	out := newState()
	for k, v := range s.tenants {
		out.tenants[k] = cloneTenant(v)
	}
	for k, v := range s.users {
		out.users[k] = cloneUser(v)
	}
	for k, v := range s.groups {
		out.groups[k] = cloneGroup(v)
	}
	for k, v := range s.roles {
		out.roles[k] = cloneRole(v)
	}
	for k, v := range s.policies {
		out.policies[k] = clonePolicy(v)
	}
	for k, v := range s.clients {
		out.clients[k] = cloneClient(v)
	}
	for k, v := range s.authCodes {
		out.authCodes[k] = cloneAuthCode(v)
	}
	for k, v := range s.refreshTokens {
		out.refreshTokens[k] = cloneRefreshToken(v)
	}
	maps.Copy(out.revokedJTIs, s.revokedJTIs)
	if len(s.audit) > 0 {
		out.audit = make([]domain.AuditEvent, len(s.audit))
		for i, ev := range s.audit {
			out.audit[i] = cloneAudit(ev)
		}
	}
	return out
}

// Store is a thread-safe in-memory implementation of store.Store and store.Resettable.
type Store struct {
	mu             sync.RWMutex
	st             *state
	maxAuditEvents int
}

var (
	_ store.Store      = (*Store)(nil)
	_ store.Resettable = (*Store)(nil)
)

// New returns an empty in-memory Store.
func New() *Store {
	return &Store{
		st:             newState(),
		maxAuditEvents: defaultMaxAuditEvents,
	}
}

// WithTx executes fn against an isolated copy of state and commits only if fn returns nil.
func (m *Store) WithTx(ctx context.Context, fn func(ctx context.Context, tx store.Repositories) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	tx := &txRepos{
		st:             m.st.clone(),
		maxAuditEvents: m.maxAuditEvents,
	}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	m.st = tx.st
	return nil
}

// ReplaceAll atomically replaces all entities and clears ephemeral OAuth/token state.
// Audit events are preserved unless cleared separately so reset actions remain observable.
func (m *Store) ReplaceAll(ctx context.Context, snap store.Snapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	next := newState()
	next.audit = m.st.audit
	tx := &txRepos{st: next, maxAuditEvents: m.maxAuditEvents}

	for _, t := range snap.Tenants {
		if err := tx.CreateTenant(ctx, t); err != nil {
			return err
		}
	}
	for _, r := range snap.Roles {
		if err := tx.CreateRole(ctx, r); err != nil {
			return err
		}
	}
	for _, g := range snap.Groups {
		if err := tx.CreateGroup(ctx, g); err != nil {
			return err
		}
	}
	for _, u := range snap.Users {
		if err := tx.CreateUser(ctx, u); err != nil {
			return err
		}
	}
	for _, p := range snap.Policies {
		if err := tx.CreatePolicy(ctx, p); err != nil {
			return err
		}
	}
	for _, c := range snap.Clients {
		if err := tx.CreateClient(ctx, c); err != nil {
			return err
		}
	}
	m.st = next
	return nil
}

// txRepos implements store.Repositories on an already-locked *state.
type txRepos struct {
	st             *state
	maxAuditEvents int
}

// --- Tenants ---

func (m *Store) CreateTenant(ctx context.Context, t domain.Tenant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st, maxAuditEvents: m.maxAuditEvents}).CreateTenant(ctx, t)
}

func (r *txRepos) CreateTenant(ctx context.Context, t domain.Tenant) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(t.ID) == "" {
		return domain.ErrInvalidInput
	}
	if _, exists := r.st.tenants[t.ID]; exists {
		return domain.ErrConflict
	}
	now := time.Now().UTC()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	if t.UpdatedAt.IsZero() {
		t.UpdatedAt = now
	}
	if t.Status == "" {
		t.Status = "active"
	}
	if t.Slug == "" {
		t.Slug = t.ID
	}
	r.st.tenants[t.ID] = cloneTenant(t)
	return nil
}

func (m *Store) GetTenant(ctx context.Context, id string) (domain.Tenant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).GetTenant(ctx, id)
}

func (r *txRepos) GetTenant(ctx context.Context, id string) (domain.Tenant, error) {
	if err := ctx.Err(); err != nil {
		return domain.Tenant{}, err
	}
	t, ok := r.st.tenants[id]
	if !ok {
		return domain.Tenant{}, domain.ErrNotFound
	}
	return cloneTenant(t), nil
}

func (m *Store) ListTenants(ctx context.Context) ([]domain.Tenant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).ListTenants(ctx)
}

func (r *txRepos) ListTenants(ctx context.Context) ([]domain.Tenant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make([]domain.Tenant, 0, len(r.st.tenants))
	for _, t := range r.st.tenants {
		out = append(out, cloneTenant(t))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Store) UpdateTenant(ctx context.Context, t domain.Tenant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).UpdateTenant(ctx, t)
}

func (r *txRepos) UpdateTenant(ctx context.Context, t domain.Tenant) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	existing, ok := r.st.tenants[t.ID]
	if !ok {
		return domain.ErrNotFound
	}
	t.CreatedAt = existing.CreatedAt
	if t.Status == "" {
		t.Status = existing.Status
	}
	if t.Slug == "" {
		t.Slug = existing.Slug
	}
	t.UpdatedAt = time.Now().UTC()
	r.st.tenants[t.ID] = cloneTenant(t)
	return nil
}

func (m *Store) DeleteTenant(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).DeleteTenant(ctx, id)
}

func (r *txRepos) DeleteTenant(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := r.st.tenants[id]; !ok {
		return domain.ErrNotFound
	}
	delete(r.st.tenants, id)
	for k := range r.st.users {
		if k.tenantID == id {
			delete(r.st.users, k)
		}
	}
	for k := range r.st.groups {
		if k.tenantID == id {
			delete(r.st.groups, k)
		}
	}
	for k := range r.st.roles {
		if k.tenantID == id {
			delete(r.st.roles, k)
		}
	}
	for k := range r.st.policies {
		if k.tenantID == id {
			delete(r.st.policies, k)
		}
	}
	return nil
}

// --- Users ---

func (m *Store) CreateUser(ctx context.Context, u domain.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).CreateUser(ctx, u)
}

func (r *txRepos) CreateUser(ctx context.Context, u domain.User) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(u.ID) == "" || strings.TrimSpace(u.TenantID) == "" || strings.TrimSpace(u.Email) == "" {
		return domain.ErrInvalidInput
	}
	if _, ok := r.st.tenants[u.TenantID]; !ok {
		return domain.ErrNotFound
	}
	key := scopedKey{tenantID: u.TenantID, id: u.ID}
	if _, exists := r.st.users[key]; exists {
		return domain.ErrConflict
	}
	for k, existing := range r.st.users {
		if k.tenantID == u.TenantID && strings.EqualFold(existing.Email, u.Email) {
			return domain.ErrConflict
		}
	}
	now := time.Now().UTC()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = now
	}
	if u.Status == "" {
		u.Status = "active"
	}
	r.st.users[key] = cloneUser(u)
	return nil
}

func (m *Store) GetUser(ctx context.Context, tenantID, userID string) (domain.User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).GetUser(ctx, tenantID, userID)
}

func (r *txRepos) GetUser(ctx context.Context, tenantID, userID string) (domain.User, error) {
	if err := ctx.Err(); err != nil {
		return domain.User{}, err
	}
	u, ok := r.st.users[scopedKey{tenantID: tenantID, id: userID}]
	if !ok {
		return domain.User{}, domain.ErrNotFound
	}
	return cloneUser(u), nil
}

func (m *Store) GetUserByEmail(ctx context.Context, tenantID, email string) (domain.User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).GetUserByEmail(ctx, tenantID, email)
}

func (r *txRepos) GetUserByEmail(ctx context.Context, tenantID, email string) (domain.User, error) {
	if err := ctx.Err(); err != nil {
		return domain.User{}, err
	}
	for k, u := range r.st.users {
		if k.tenantID == tenantID && strings.EqualFold(u.Email, email) {
			return cloneUser(u), nil
		}
	}
	return domain.User{}, domain.ErrNotFound
}

func (m *Store) ListUsers(ctx context.Context, tenantID string) ([]domain.User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).ListUsers(ctx, tenantID)
}

func (r *txRepos) ListUsers(ctx context.Context, tenantID string) ([]domain.User, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make([]domain.User, 0)
	for k, u := range r.st.users {
		if tenantID == "" || k.tenantID == tenantID {
			out = append(out, cloneUser(u))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *Store) UpdateUser(ctx context.Context, u domain.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).UpdateUser(ctx, u)
}

func (r *txRepos) UpdateUser(ctx context.Context, u domain.User) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := scopedKey{tenantID: u.TenantID, id: u.ID}
	existing, ok := r.st.users[key]
	if !ok {
		return domain.ErrNotFound
	}
	for k, other := range r.st.users {
		if k.tenantID == u.TenantID && k.id != u.ID && strings.EqualFold(other.Email, u.Email) {
			return domain.ErrConflict
		}
	}
	u.CreatedAt = existing.CreatedAt
	if u.PasswordHash == "" {
		u.PasswordHash = existing.PasswordHash
	}
	if u.Status == "" {
		u.Status = existing.Status
	}
	u.UpdatedAt = time.Now().UTC()
	r.st.users[key] = cloneUser(u)
	return nil
}

func (m *Store) DeleteUser(ctx context.Context, tenantID, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).DeleteUser(ctx, tenantID, userID)
}

func (r *txRepos) DeleteUser(ctx context.Context, tenantID, userID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := scopedKey{tenantID: tenantID, id: userID}
	if _, ok := r.st.users[key]; !ok {
		return domain.ErrNotFound
	}
	delete(r.st.users, key)
	return nil
}

// --- Groups ---

func (m *Store) CreateGroup(ctx context.Context, g domain.Group) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).CreateGroup(ctx, g)
}

func (r *txRepos) CreateGroup(ctx context.Context, g domain.Group) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(g.ID) == "" || strings.TrimSpace(g.TenantID) == "" {
		return domain.ErrInvalidInput
	}
	if _, ok := r.st.tenants[g.TenantID]; !ok {
		return domain.ErrNotFound
	}
	key := scopedKey{tenantID: g.TenantID, id: g.ID}
	if _, exists := r.st.groups[key]; exists {
		return domain.ErrConflict
	}
	now := time.Now().UTC()
	if g.CreatedAt.IsZero() {
		g.CreatedAt = now
	}
	if g.UpdatedAt.IsZero() {
		g.UpdatedAt = now
	}
	r.st.groups[key] = cloneGroup(g)
	return nil
}

func (m *Store) GetGroup(ctx context.Context, tenantID, groupID string) (domain.Group, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).GetGroup(ctx, tenantID, groupID)
}

func (r *txRepos) GetGroup(ctx context.Context, tenantID, groupID string) (domain.Group, error) {
	if err := ctx.Err(); err != nil {
		return domain.Group{}, err
	}
	g, ok := r.st.groups[scopedKey{tenantID: tenantID, id: groupID}]
	if !ok {
		return domain.Group{}, domain.ErrNotFound
	}
	return cloneGroup(g), nil
}

func (m *Store) ListGroups(ctx context.Context, tenantID string) ([]domain.Group, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).ListGroups(ctx, tenantID)
}

func (r *txRepos) ListGroups(ctx context.Context, tenantID string) ([]domain.Group, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make([]domain.Group, 0)
	for k, g := range r.st.groups {
		if tenantID == "" || k.tenantID == tenantID {
			out = append(out, cloneGroup(g))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *Store) UpdateGroup(ctx context.Context, g domain.Group) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).UpdateGroup(ctx, g)
}

func (r *txRepos) UpdateGroup(ctx context.Context, g domain.Group) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := scopedKey{tenantID: g.TenantID, id: g.ID}
	existing, ok := r.st.groups[key]
	if !ok {
		return domain.ErrNotFound
	}
	g.CreatedAt = existing.CreatedAt
	g.UpdatedAt = time.Now().UTC()
	r.st.groups[key] = cloneGroup(g)
	return nil
}

func (m *Store) DeleteGroup(ctx context.Context, tenantID, groupID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).DeleteGroup(ctx, tenantID, groupID)
}

func (r *txRepos) DeleteGroup(ctx context.Context, tenantID, groupID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := scopedKey{tenantID: tenantID, id: groupID}
	if _, ok := r.st.groups[key]; !ok {
		return domain.ErrNotFound
	}
	delete(r.st.groups, key)
	return nil
}

// --- Roles ---

func (m *Store) CreateRole(ctx context.Context, role domain.Role) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).CreateRole(ctx, role)
}

func (r *txRepos) CreateRole(ctx context.Context, role domain.Role) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(role.ID) == "" || strings.TrimSpace(role.TenantID) == "" {
		return domain.ErrInvalidInput
	}
	if _, ok := r.st.tenants[role.TenantID]; !ok {
		return domain.ErrNotFound
	}
	key := scopedKey{tenantID: role.TenantID, id: role.ID}
	if _, exists := r.st.roles[key]; exists {
		return domain.ErrConflict
	}
	now := time.Now().UTC()
	if role.CreatedAt.IsZero() {
		role.CreatedAt = now
	}
	if role.UpdatedAt.IsZero() {
		role.UpdatedAt = now
	}
	r.st.roles[key] = cloneRole(role)
	return nil
}

func (m *Store) GetRole(ctx context.Context, tenantID, roleID string) (domain.Role, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).GetRole(ctx, tenantID, roleID)
}

func (r *txRepos) GetRole(ctx context.Context, tenantID, roleID string) (domain.Role, error) {
	if err := ctx.Err(); err != nil {
		return domain.Role{}, err
	}
	role, ok := r.st.roles[scopedKey{tenantID: tenantID, id: roleID}]
	if !ok {
		return domain.Role{}, domain.ErrNotFound
	}
	return cloneRole(role), nil
}

func (m *Store) ListRoles(ctx context.Context, tenantID string) ([]domain.Role, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).ListRoles(ctx, tenantID)
}

func (r *txRepos) ListRoles(ctx context.Context, tenantID string) ([]domain.Role, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make([]domain.Role, 0)
	for k, role := range r.st.roles {
		if tenantID == "" || k.tenantID == tenantID {
			out = append(out, cloneRole(role))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *Store) UpdateRole(ctx context.Context, role domain.Role) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).UpdateRole(ctx, role)
}

func (r *txRepos) UpdateRole(ctx context.Context, role domain.Role) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := scopedKey{tenantID: role.TenantID, id: role.ID}
	existing, ok := r.st.roles[key]
	if !ok {
		return domain.ErrNotFound
	}
	role.CreatedAt = existing.CreatedAt
	role.UpdatedAt = time.Now().UTC()
	r.st.roles[key] = cloneRole(role)
	return nil
}

func (m *Store) DeleteRole(ctx context.Context, tenantID, roleID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).DeleteRole(ctx, tenantID, roleID)
}

func (r *txRepos) DeleteRole(ctx context.Context, tenantID, roleID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := scopedKey{tenantID: tenantID, id: roleID}
	if _, ok := r.st.roles[key]; !ok {
		return domain.ErrNotFound
	}
	delete(r.st.roles, key)
	return nil
}

// --- Policies ---

func (m *Store) CreatePolicy(ctx context.Context, p domain.Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).CreatePolicy(ctx, p)
}

func (r *txRepos) CreatePolicy(ctx context.Context, p domain.Policy) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.TenantID) == "" {
		return domain.ErrInvalidInput
	}
	if p.Effect != domain.EffectAllow && p.Effect != domain.EffectDeny {
		return domain.ErrInvalidInput
	}
	if _, ok := r.st.tenants[p.TenantID]; !ok {
		return domain.ErrNotFound
	}
	key := scopedKey{tenantID: p.TenantID, id: p.ID}
	if _, exists := r.st.policies[key]; exists {
		return domain.ErrConflict
	}
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = now
	}
	r.st.policies[key] = clonePolicy(p)
	return nil
}

func (m *Store) GetPolicy(ctx context.Context, tenantID, policyID string) (domain.Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).GetPolicy(ctx, tenantID, policyID)
}

func (r *txRepos) GetPolicy(ctx context.Context, tenantID, policyID string) (domain.Policy, error) {
	if err := ctx.Err(); err != nil {
		return domain.Policy{}, err
	}
	p, ok := r.st.policies[scopedKey{tenantID: tenantID, id: policyID}]
	if !ok {
		return domain.Policy{}, domain.ErrNotFound
	}
	return clonePolicy(p), nil
}

func (m *Store) ListPolicies(ctx context.Context, tenantID string) ([]domain.Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).ListPolicies(ctx, tenantID)
}

func (r *txRepos) ListPolicies(ctx context.Context, tenantID string) ([]domain.Policy, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make([]domain.Policy, 0)
	for k, p := range r.st.policies {
		if tenantID == "" || k.tenantID == tenantID {
			out = append(out, clonePolicy(p))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *Store) UpdatePolicy(ctx context.Context, p domain.Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).UpdatePolicy(ctx, p)
}

func (r *txRepos) UpdatePolicy(ctx context.Context, p domain.Policy) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.Effect != domain.EffectAllow && p.Effect != domain.EffectDeny {
		return domain.ErrInvalidInput
	}
	key := scopedKey{tenantID: p.TenantID, id: p.ID}
	existing, ok := r.st.policies[key]
	if !ok {
		return domain.ErrNotFound
	}
	p.CreatedAt = existing.CreatedAt
	p.UpdatedAt = time.Now().UTC()
	r.st.policies[key] = clonePolicy(p)
	return nil
}

func (m *Store) DeletePolicy(ctx context.Context, tenantID, policyID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).DeletePolicy(ctx, tenantID, policyID)
}

func (r *txRepos) DeletePolicy(ctx context.Context, tenantID, policyID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := scopedKey{tenantID: tenantID, id: policyID}
	if _, ok := r.st.policies[key]; !ok {
		return domain.ErrNotFound
	}
	delete(r.st.policies, key)
	return nil
}

// --- OAuth Clients ---

func (m *Store) CreateClient(ctx context.Context, c domain.OAuthClient) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).CreateClient(ctx, c)
}

func (r *txRepos) CreateClient(ctx context.Context, c domain.OAuthClient) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(c.ID) == "" {
		return domain.ErrInvalidInput
	}
	if c.TenantID != "" {
		if _, ok := r.st.tenants[c.TenantID]; !ok {
			return domain.ErrNotFound
		}
	}
	if _, exists := r.st.clients[c.ID]; exists {
		return domain.ErrConflict
	}
	now := time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = now
	}
	if c.Type == "" {
		c.Type = "public"
	}
	r.st.clients[c.ID] = cloneClient(c)
	return nil
}

func (m *Store) GetClient(ctx context.Context, clientID string) (domain.OAuthClient, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).GetClient(ctx, clientID)
}

func (r *txRepos) GetClient(ctx context.Context, clientID string) (domain.OAuthClient, error) {
	if err := ctx.Err(); err != nil {
		return domain.OAuthClient{}, err
	}
	c, ok := r.st.clients[clientID]
	if !ok {
		return domain.OAuthClient{}, domain.ErrNotFound
	}
	return cloneClient(c), nil
}

func (m *Store) ListClients(ctx context.Context, tenantID string) ([]domain.OAuthClient, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).ListClients(ctx, tenantID)
}

func (r *txRepos) ListClients(ctx context.Context, tenantID string) ([]domain.OAuthClient, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make([]domain.OAuthClient, 0, len(r.st.clients))
	for _, c := range r.st.clients {
		if tenantID == "" || c.TenantID == "" || c.TenantID == tenantID {
			out = append(out, cloneClient(c))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Store) UpdateClient(ctx context.Context, c domain.OAuthClient) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).UpdateClient(ctx, c)
}

func (r *txRepos) UpdateClient(ctx context.Context, c domain.OAuthClient) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	existing, ok := r.st.clients[c.ID]
	if !ok {
		return domain.ErrNotFound
	}
	c.CreatedAt = existing.CreatedAt
	if c.SecretHash == "" {
		c.SecretHash = existing.SecretHash
	}
	if c.Type == "" {
		c.Type = existing.Type
	}
	c.UpdatedAt = time.Now().UTC()
	r.st.clients[c.ID] = cloneClient(c)
	return nil
}

func (m *Store) DeleteClient(ctx context.Context, clientID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).DeleteClient(ctx, clientID)
}

func (r *txRepos) DeleteClient(ctx context.Context, clientID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := r.st.clients[clientID]; !ok {
		return domain.ErrNotFound
	}
	delete(r.st.clients, clientID)
	return nil
}

// --- OAuth / Token State ---

func (m *Store) SaveAuthCode(ctx context.Context, code domain.AuthCode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).SaveAuthCode(ctx, code)
}

func (r *txRepos) SaveAuthCode(ctx context.Context, code domain.AuthCode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if code.Code == "" {
		return domain.ErrInvalidInput
	}
	r.st.authCodes[code.Code] = cloneAuthCode(code)
	return nil
}

func (m *Store) ConsumeAuthCode(ctx context.Context, code string) (domain.AuthCode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).ConsumeAuthCode(ctx, code)
}

func (r *txRepos) ConsumeAuthCode(ctx context.Context, code string) (domain.AuthCode, error) {
	if err := ctx.Err(); err != nil {
		return domain.AuthCode{}, err
	}
	ac, ok := r.st.authCodes[code]
	if !ok {
		return domain.AuthCode{}, domain.ErrNotFound
	}
	if ac.Used {
		return domain.AuthCode{}, domain.ErrRevoked
	}
	if time.Now().UTC().After(ac.ExpiresAt) {
		delete(r.st.authCodes, code)
		return domain.AuthCode{}, domain.ErrExpired
	}
	ac.Used = true
	r.st.authCodes[code] = ac
	return cloneAuthCode(ac), nil
}

func (m *Store) SaveRefreshToken(ctx context.Context, token domain.RefreshToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).SaveRefreshToken(ctx, token)
}

func (r *txRepos) SaveRefreshToken(ctx context.Context, token domain.RefreshToken) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if token.TokenHash == "" {
		return domain.ErrInvalidInput
	}
	if token.CreatedAt.IsZero() {
		token.CreatedAt = time.Now().UTC()
	}
	r.st.refreshTokens[token.TokenHash] = cloneRefreshToken(token)
	return nil
}

func (m *Store) GetRefreshToken(ctx context.Context, tokenHash string) (domain.RefreshToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).GetRefreshToken(ctx, tokenHash)
}

func (r *txRepos) GetRefreshToken(ctx context.Context, tokenHash string) (domain.RefreshToken, error) {
	if err := ctx.Err(); err != nil {
		return domain.RefreshToken{}, err
	}
	rt, ok := r.st.refreshTokens[tokenHash]
	if !ok {
		return domain.RefreshToken{}, domain.ErrNotFound
	}
	return cloneRefreshToken(rt), nil
}

func (m *Store) RevokeRefreshToken(ctx context.Context, tokenHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).RevokeRefreshToken(ctx, tokenHash)
}

func (r *txRepos) RevokeRefreshToken(ctx context.Context, tokenHash string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rt, ok := r.st.refreshTokens[tokenHash]
	if !ok {
		return domain.ErrNotFound
	}
	rt.Revoked = true
	r.st.refreshTokens[tokenHash] = rt
	return nil
}

func (m *Store) RevokeRefreshTokenFamily(ctx context.Context, familyID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).RevokeRefreshTokenFamily(ctx, familyID)
}

func (r *txRepos) RevokeRefreshTokenFamily(ctx context.Context, familyID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for k, rt := range r.st.refreshTokens {
		if rt.FamilyID == familyID {
			rt.Revoked = true
			r.st.refreshTokens[k] = rt
		}
	}
	return nil
}

func (m *Store) RevokeJTI(ctx context.Context, jti string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st}).RevokeJTI(ctx, jti, expiresAt)
}

func (r *txRepos) RevokeJTI(ctx context.Context, jti string, expiresAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if jti == "" {
		return domain.ErrInvalidInput
	}
	r.st.revokedJTIs[jti] = expiresAt
	return nil
}

func (m *Store) IsJTIRevoked(ctx context.Context, jti string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).IsJTIRevoked(ctx, jti)
}

func (r *txRepos) IsJTIRevoked(ctx context.Context, jti string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	_, ok := r.st.revokedJTIs[jti]
	return ok, nil
}

// --- Audit ---

func (m *Store) AppendAudit(ctx context.Context, ev domain.AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return (&txRepos{st: m.st, maxAuditEvents: m.maxAuditEvents}).AppendAudit(ctx, ev)
}

func (r *txRepos) AppendAudit(ctx context.Context, ev domain.AuditEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	r.st.audit = append(r.st.audit, cloneAudit(ev))
	limit := r.maxAuditEvents
	if limit <= 0 {
		limit = defaultMaxAuditEvents
	}
	if len(r.st.audit) > limit {
		r.st.audit = r.st.audit[len(r.st.audit)-limit:]
	}
	return nil
}

func (m *Store) ListAudit(ctx context.Context, filter domain.AuditFilter) ([]domain.AuditEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return (&txRepos{st: m.st}).ListAudit(ctx, filter)
}

func (r *txRepos) ListAudit(ctx context.Context, filter domain.AuditFilter) ([]domain.AuditEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := make([]domain.AuditEvent, 0, min(limit, len(r.st.audit)))
	// Return newest-first.
	for i := len(r.st.audit) - 1; i >= 0 && len(out) < limit; i-- {
		ev := r.st.audit[i]
		if filter.TenantID != "" && ev.TenantID != filter.TenantID {
			continue
		}
		if filter.Category != "" && ev.Category != filter.Category {
			continue
		}
		if filter.Outcome != "" && ev.Outcome != filter.Outcome {
			continue
		}
		if filter.ActorID != "" && ev.ActorID != filter.ActorID {
			continue
		}
		out = append(out, cloneAudit(ev))
	}
	return out, nil
}

// --- Deep Clone Helpers ---

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		switch tv := v.(type) {
		case map[string]any:
			out[k] = cloneMap(tv)
		case []any:
			cp := make([]any, len(tv))
			copy(cp, tv)
			out[k] = cp
		case []string:
			out[k] = slices.Clone(tv)
		default:
			out[k] = v
		}
	}
	return out
}

func cloneTenant(t domain.Tenant) domain.Tenant {
	t.Attributes = cloneMap(t.Attributes)
	return t
}

func cloneUser(u domain.User) domain.User {
	u.Roles = slices.Clone(u.Roles)
	u.Groups = slices.Clone(u.Groups)
	u.Attributes = cloneMap(u.Attributes)
	return u
}

func cloneGroup(g domain.Group) domain.Group {
	g.Roles = slices.Clone(g.Roles)
	g.Attributes = cloneMap(g.Attributes)
	return g
}

func cloneRole(r domain.Role) domain.Role {
	r.Permissions = slices.Clone(r.Permissions)
	return r
}

func clonePolicy(p domain.Policy) domain.Policy {
	p.Principals = slices.Clone(p.Principals)
	p.Actions = slices.Clone(p.Actions)
	p.Resources = slices.Clone(p.Resources)
	if p.Conditions != nil {
		p.Conditions = slices.Clone(p.Conditions)
	}
	return p
}

func cloneClient(c domain.OAuthClient) domain.OAuthClient {
	c.RedirectURIs = slices.Clone(c.RedirectURIs)
	c.PostLogoutRedirectURIs = slices.Clone(c.PostLogoutRedirectURIs)
	c.Audiences = slices.Clone(c.Audiences)
	c.GrantTypes = slices.Clone(c.GrantTypes)
	c.AllowedScopes = slices.Clone(c.AllowedScopes)
	c.Roles = slices.Clone(c.Roles)
	c.Attributes = cloneMap(c.Attributes)
	return c
}

func cloneAuthCode(ac domain.AuthCode) domain.AuthCode {
	ac.Scopes = slices.Clone(ac.Scopes)
	ac.CustomClaims = cloneMap(ac.CustomClaims)
	return ac
}

func cloneRefreshToken(rt domain.RefreshToken) domain.RefreshToken {
	rt.Scopes = slices.Clone(rt.Scopes)
	rt.CustomClaims = cloneMap(rt.CustomClaims)
	return rt
}

func cloneAudit(ev domain.AuditEvent) domain.AuditEvent {
	ev.Details = cloneMap(ev.Details)
	return ev
}
