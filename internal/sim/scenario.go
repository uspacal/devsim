package sim

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"

	"iamsim/internal/audit"
	"iamsim/internal/domain"
	"iamsim/internal/store"
)

// ScenarioConfig is the declarative YAML/JSON schema for seeding IAM_sim.
type ScenarioConfig struct {
	Name        string       `yaml:"name,omitempty" json:"name"`
	Description string       `yaml:"description,omitempty" json:"description"`
	Tenants     []TenantSeed `yaml:"tenants,omitempty" json:"tenants"`
	Clients     []ClientSeed `yaml:"clients,omitempty" json:"clients"`
}

type TenantSeed struct {
	ID         string         `yaml:"id" json:"id"`
	Name       string         `yaml:"name,omitempty" json:"name"`
	Slug       string         `yaml:"slug,omitempty" json:"slug"`
	Status     string         `yaml:"status,omitempty" json:"status"`
	Attributes map[string]any `yaml:"attributes,omitempty" json:"attributes"`
	Roles      []RoleSeed     `yaml:"roles,omitempty" json:"roles"`
	Groups     []GroupSeed    `yaml:"groups,omitempty" json:"groups"`
	Users      []UserSeed     `yaml:"users,omitempty" json:"users"`
	Policies   []PolicySeed   `yaml:"policies,omitempty" json:"policies"`
}

type RoleSeed struct {
	ID          string   `yaml:"id" json:"id"`
	Name        string   `yaml:"name,omitempty" json:"name"`
	Description string   `yaml:"description,omitempty" json:"description"`
	Permissions []string `yaml:"permissions,omitempty" json:"permissions"`
}

type GroupSeed struct {
	ID          string         `yaml:"id" json:"id"`
	Name        string         `yaml:"name,omitempty" json:"name"`
	Description string         `yaml:"description,omitempty" json:"description"`
	Roles       []string       `yaml:"roles,omitempty" json:"roles"`
	Attributes  map[string]any `yaml:"attributes,omitempty" json:"attributes"`
}

type UserSeed struct {
	ID                string         `yaml:"id" json:"id"`
	Email             string         `yaml:"email" json:"email"`
	DisplayName       string         `yaml:"display_name,omitempty" json:"display_name"`
	GivenName         string         `yaml:"given_name,omitempty" json:"given_name,omitempty"`
	FamilyName        string         `yaml:"family_name,omitempty" json:"family_name,omitempty"`
	PreferredUsername string         `yaml:"preferred_username,omitempty" json:"preferred_username"`
	Password          string         `yaml:"password,omitempty" json:"password"`
	PasswordHash      string         `yaml:"password_hash,omitempty" json:"password_hash,omitempty"`
	Status            string         `yaml:"status,omitempty" json:"status"`
	EmailVerified     *bool          `yaml:"email_verified,omitempty" json:"email_verified"`
	Roles             []string       `yaml:"roles,omitempty" json:"roles"`
	Groups            []string       `yaml:"groups,omitempty" json:"groups"`
	Attributes        map[string]any `yaml:"attributes,omitempty" json:"attributes"`
}

type PolicySeed struct {
	ID          string             `yaml:"id" json:"id"`
	Name        string             `yaml:"name,omitempty" json:"name"`
	Description string             `yaml:"description,omitempty" json:"description"`
	Effect      string             `yaml:"effect" json:"effect"`
	Principals  []string           `yaml:"principals,omitempty" json:"principals"`
	Actions     []string           `yaml:"actions,omitempty" json:"actions"`
	Resources   []string           `yaml:"resources,omitempty" json:"resources"`
	Conditions  []domain.Condition `yaml:"conditions,omitempty" json:"conditions"`
}

type ClientSeed struct {
	ID                     string         `yaml:"id" json:"id"`
	TenantID               string         `yaml:"tenant_id,omitempty" json:"tenant_id"`
	Name                   string         `yaml:"name,omitempty" json:"name"`
	Type                   string         `yaml:"type,omitempty" json:"type"`
	Secret                 string         `yaml:"secret,omitempty" json:"secret"`
	SecretHash             string         `yaml:"secret_hash,omitempty" json:"secret_hash,omitempty"`
	Subject                string         `yaml:"subject,omitempty" json:"subject,omitempty"`
	RedirectURIs           []string       `yaml:"redirect_uris,omitempty" json:"redirect_uris"`
	PostLogoutRedirectURIs []string       `yaml:"post_logout_redirect_uris,omitempty" json:"post_logout_redirect_uris"`
	Audiences              []string       `yaml:"audiences,omitempty" json:"audiences"`
	GrantTypes             []string       `yaml:"grant_types,omitempty" json:"grant_types"`
	AllowedScopes          []string       `yaml:"allowed_scopes,omitempty" json:"allowed_scopes"`
	Roles                  []string       `yaml:"roles,omitempty" json:"roles"`
	Attributes             map[string]any `yaml:"attributes,omitempty" json:"attributes"`
	AccessTokenTTLSec      int            `yaml:"access_token_ttl_seconds,omitempty" json:"access_token_ttl_seconds"`
	RefreshTokenTTLSec     int            `yaml:"refresh_token_ttl_seconds,omitempty" json:"refresh_token_ttl_seconds"`
}

// ScenarioSummary describes an available scenario file for UI/API listing.
type ScenarioSummary struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	File        string `json:"file"`
	Active      bool   `json:"active"`
}

// Manager coordinates simulator-only scenario loading, switching, and instant state resets.
// Keeping this isolated in package sim guarantees production builds can omit it completely.
type Manager struct {
	mu           sync.RWMutex
	resettable   store.Resettable
	audit        *audit.Logger
	scenariosDir string
	activeFile   string
	activeName   string
	activeDesc   string
	lastLoadedAt time.Time
}

func NewManager(r store.Resettable, aud *audit.Logger, scenariosDir string) *Manager {
	return &Manager{
		resettable:   r,
		audit:        aud,
		scenariosDir: scenariosDir,
	}
}

// ParseBytes parses a YAML or JSON scenario payload and converts it into a validated Store Snapshot.
func ParseBytes(raw []byte) (ScenarioConfig, store.Snapshot, error) {
	var cfg ScenarioConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return ScenarioConfig{}, store.Snapshot{}, fmt.Errorf("parse scenario: %w", err)
	}
	snap, err := buildSnapshot(cfg)
	if err != nil {
		return ScenarioConfig{}, store.Snapshot{}, err
	}
	return cfg, snap, nil
}

func buildSnapshot(cfg ScenarioConfig) (store.Snapshot, error) {
	now := time.Now().UTC()
	var snap store.Snapshot

	for _, ts := range cfg.Tenants {
		if strings.TrimSpace(ts.ID) == "" {
			return store.Snapshot{}, errors.New("tenant id is required")
		}
		status := ts.Status
		if status == "" {
			status = "active"
		}
		slug := ts.Slug
		if slug == "" {
			slug = ts.ID
		}
		name := ts.Name
		if name == "" {
			name = ts.ID
		}
		snap.Tenants = append(snap.Tenants, domain.Tenant{
			ID:         ts.ID,
			Name:       name,
			Slug:       slug,
			Status:     status,
			Attributes: ts.Attributes,
			CreatedAt:  now,
			UpdatedAt:  now,
		})

		for _, rs := range ts.Roles {
			rName := rs.Name
			if rName == "" {
				rName = rs.ID
			}
			snap.Roles = append(snap.Roles, domain.Role{
				ID:          rs.ID,
				TenantID:    ts.ID,
				Name:        rName,
				Description: rs.Description,
				Permissions: rs.Permissions,
				CreatedAt:   now,
				UpdatedAt:   now,
			})
		}

		for _, gs := range ts.Groups {
			gName := gs.Name
			if gName == "" {
				gName = gs.ID
			}
			snap.Groups = append(snap.Groups, domain.Group{
				ID:          gs.ID,
				TenantID:    ts.ID,
				Name:        gName,
				Description: gs.Description,
				Roles:       gs.Roles,
				Attributes:  gs.Attributes,
				CreatedAt:   now,
				UpdatedAt:   now,
			})
		}

		for _, us := range ts.Users {
			var pwHash string
			if us.Password != "" {
				// MinCost keeps local scenario seeding/reset fast while still exercising real bcrypt checks.
				h, err := bcrypt.GenerateFromPassword([]byte(us.Password), bcrypt.MinCost)
				if err != nil {
					return store.Snapshot{}, fmt.Errorf("hash user %s password: %w", us.ID, err)
				}
				pwHash = string(h)
			} else if us.PasswordHash != "" {
				pwHash = us.PasswordHash
			}
			verified := true
			if us.EmailVerified != nil {
				verified = *us.EmailVerified
			}
			uStatus := us.Status
			if uStatus == "" {
				uStatus = "active"
			}
			dName := us.DisplayName
			if dName == "" {
				dName = us.Email
			}
			snap.Users = append(snap.Users, domain.User{
				ID:                us.ID,
				TenantID:          ts.ID,
				Email:             us.Email,
				DisplayName:       dName,
				GivenName:         us.GivenName,
				FamilyName:        us.FamilyName,
				PreferredUsername: us.PreferredUsername,
				PasswordHash:      pwHash,
				Status:            uStatus,
				EmailVerified:     verified,
				Roles:             us.Roles,
				Groups:            us.Groups,
				Attributes:        us.Attributes,
				CreatedAt:         now,
				UpdatedAt:         now,
			})
		}

		for _, ps := range ts.Policies {
			eff := domain.Effect(strings.ToLower(strings.TrimSpace(ps.Effect)))
			if eff != domain.EffectAllow && eff != domain.EffectDeny {
				return store.Snapshot{}, fmt.Errorf("policy %s has invalid effect %q", ps.ID, ps.Effect)
			}
			pName := ps.Name
			if pName == "" {
				pName = ps.ID
			}
			snap.Policies = append(snap.Policies, domain.Policy{
				ID:          ps.ID,
				TenantID:    ts.ID,
				Name:        pName,
				Description: ps.Description,
				Effect:      eff,
				Principals:  ps.Principals,
				Actions:     ps.Actions,
				Resources:   ps.Resources,
				Conditions:  ps.Conditions,
				CreatedAt:   now,
				UpdatedAt:   now,
			})
		}
	}

	for _, cs := range cfg.Clients {
		if strings.TrimSpace(cs.ID) == "" {
			return store.Snapshot{}, errors.New("client id is required")
		}
		var secHash string
		if cs.Secret != "" {
			h, err := bcrypt.GenerateFromPassword([]byte(cs.Secret), bcrypt.MinCost)
			if err != nil {
				return store.Snapshot{}, fmt.Errorf("hash client %s secret: %w", cs.ID, err)
			}
			secHash = string(h)
		} else if cs.SecretHash != "" {
			secHash = cs.SecretHash
		}
		cName := cs.Name
		if cName == "" {
			cName = cs.ID
		}
		cType := cs.Type
		if cType == "" {
			if secHash != "" {
				cType = "confidential"
			} else {
				cType = "public"
			}
		}
		snap.Clients = append(snap.Clients, domain.OAuthClient{
			ID:                     cs.ID,
			TenantID:               cs.TenantID,
			Name:                   cName,
			Type:                   cType,
			SecretHash:             secHash,
			Subject:                cs.Subject,
			RedirectURIs:           cs.RedirectURIs,
			PostLogoutRedirectURIs: cs.PostLogoutRedirectURIs,
			Audiences:              cs.Audiences,
			GrantTypes:             cs.GrantTypes,
			AllowedScopes:          cs.AllowedScopes,
			Roles:                  cs.Roles,
			Attributes:             cs.Attributes,
			AccessTokenTTL:         time.Duration(cs.AccessTokenTTLSec) * time.Second,
			RefreshTokenTTL:        time.Duration(cs.RefreshTokenTTLSec) * time.Second,
			CreatedAt:              now,
			UpdatedAt:              now,
		})
	}

	return snap, nil
}

// LoadFile reads a YAML/JSON file from disk and applies it atomically to the store.
func (m *Manager) LoadFile(ctx context.Context, path string) (ScenarioSummary, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ScenarioSummary{}, fmt.Errorf("read scenario %s: %w", path, err)
	}
	cfg, snap, err := ParseBytes(raw)
	if err != nil {
		return ScenarioSummary{}, err
	}
	if err := m.resettable.ReplaceAll(ctx, snap); err != nil {
		return ScenarioSummary{}, err
	}

	id := scenarioIDFromPath(path)
	name := cfg.Name
	if name == "" {
		name = id
	}

	m.mu.Lock()
	m.activeFile = path
	m.activeName = name
	m.activeDesc = cfg.Description
	m.lastLoadedAt = time.Now().UTC()
	m.mu.Unlock()

	m.audit.Record(ctx, domain.AuditEvent{
		Category:  "sim",
		Action:    "sim.scenario_loaded",
		ActorID:   "simulator",
		ActorType: "system",
		Resource:  id,
		Outcome:   "success",
		Details: map[string]any{
			"name":     name,
			"tenants":  len(snap.Tenants),
			"users":    len(snap.Users),
			"policies": len(snap.Policies),
			"clients":  len(snap.Clients),
		},
	})

	return ScenarioSummary{
		ID:          id,
		Name:        name,
		Description: cfg.Description,
		File:        filepath.Base(path),
		Active:      true,
	}, nil
}

// LoadRaw applies an inline YAML or JSON scenario payload directly (useful in tests & API seeding).
func (m *Manager) LoadRaw(ctx context.Context, raw []byte) (ScenarioSummary, error) {
	cfg, snap, err := ParseBytes(raw)
	if err != nil {
		return ScenarioSummary{}, err
	}
	if err := m.resettable.ReplaceAll(ctx, snap); err != nil {
		return ScenarioSummary{}, err
	}

	name := cfg.Name
	if name == "" {
		name = "inline"
	}

	m.mu.Lock()
	m.activeName = name
	m.activeDesc = cfg.Description
	m.lastLoadedAt = time.Now().UTC()
	m.mu.Unlock()

	m.audit.Record(ctx, domain.AuditEvent{
		Category:  "sim",
		Action:    "sim.scenario_loaded_inline",
		ActorID:   "simulator",
		ActorType: "system",
		Resource:  name,
		Outcome:   "success",
	})

	return ScenarioSummary{
		ID:          name,
		Name:        name,
		Description: cfg.Description,
		Active:      true,
	}, nil
}

// LoadByID loads a scenario by its filename stem inside scenariosDir.
// Rejects path traversal so only files directly inside scenariosDir can be loaded.
func (m *Manager) LoadByID(ctx context.Context, id string) (ScenarioSummary, error) {
	if strings.ContainsAny(id, `/\`) || strings.Contains(id, "..") || strings.TrimSpace(id) == "" {
		return ScenarioSummary{}, domain.ErrInvalidInput
	}
	candidates := []string{
		filepath.Join(m.scenariosDir, id+".yaml"),
		filepath.Join(m.scenariosDir, id+".yml"),
		filepath.Join(m.scenariosDir, id+".json"),
		filepath.Join(m.scenariosDir, id),
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return m.LoadFile(ctx, p)
		}
	}
	return ScenarioSummary{}, domain.ErrNotFound
}

// Reset reloads the currently active scenario file from disk.
func (m *Manager) Reset(ctx context.Context) (ScenarioSummary, error) {
	m.mu.RLock()
	activeFile := m.activeFile
	m.mu.RUnlock()
	if activeFile == "" {
		return ScenarioSummary{}, errors.New("no active scenario file to reset")
	}
	return m.LoadFile(ctx, activeFile)
}

// SaveActive writes the current live store state back to the active scenario YAML file.
func (m *Manager) SaveActive(ctx context.Context, st store.Store) (ScenarioSummary, error) {
	m.mu.RLock()
	activeFile := m.activeFile
	activeName := m.activeName
	activeDesc := m.activeDesc
	m.mu.RUnlock()
	if activeFile == "" {
		return ScenarioSummary{}, errors.New("no active scenario file to save")
	}

	tenants, err := st.ListTenants(ctx)
	if err != nil {
		return ScenarioSummary{}, err
	}
	clients, err := st.ListClients(ctx, "")
	if err != nil {
		return ScenarioSummary{}, err
	}

	cfg := ScenarioConfig{
		Name:        activeName,
		Description: activeDesc,
	}

	for _, t := range tenants {
		ts := TenantSeed{
			ID:         t.ID,
			Name:       t.Name,
			Slug:       t.Slug,
			Attributes: t.Attributes,
		}
		if t.Status != "" && t.Status != "active" {
			ts.Status = t.Status
		}

		roles, err := st.ListRoles(ctx, t.ID)
		if err != nil {
			return ScenarioSummary{}, err
		}
		for _, r := range roles {
			ts.Roles = append(ts.Roles, RoleSeed{
				ID:          r.ID,
				Name:        r.Name,
				Description: r.Description,
				Permissions: r.Permissions,
			})
		}

		groups, err := st.ListGroups(ctx, t.ID)
		if err != nil {
			return ScenarioSummary{}, err
		}
		for _, g := range groups {
			ts.Groups = append(ts.Groups, GroupSeed{
				ID:          g.ID,
				Name:        g.Name,
				Description: g.Description,
				Roles:       g.Roles,
				Attributes:  g.Attributes,
			})
		}

		users, err := st.ListUsers(ctx, t.ID)
		if err != nil {
			return ScenarioSummary{}, err
		}
		for _, u := range users {
			us := UserSeed{
				ID:                u.ID,
				Email:             u.Email,
				DisplayName:       u.DisplayName,
				GivenName:         u.GivenName,
				FamilyName:        u.FamilyName,
				PreferredUsername: u.PreferredUsername,
				PasswordHash:      u.PasswordHash,
				Roles:             u.Roles,
				Groups:            u.Groups,
				Attributes:        u.Attributes,
			}
			if u.Status != "" && u.Status != "active" {
				us.Status = u.Status
			}
			if !u.EmailVerified {
				v := false
				us.EmailVerified = &v
			}
			ts.Users = append(ts.Users, us)
		}

		policies, err := st.ListPolicies(ctx, t.ID)
		if err != nil {
			return ScenarioSummary{}, err
		}
		for _, p := range policies {
			ts.Policies = append(ts.Policies, PolicySeed{
				ID:          p.ID,
				Name:        p.Name,
				Description: p.Description,
				Effect:      string(p.Effect),
				Principals:  p.Principals,
				Actions:     p.Actions,
				Resources:   p.Resources,
				Conditions:  p.Conditions,
			})
		}

		cfg.Tenants = append(cfg.Tenants, ts)
	}

	for _, c := range clients {
		cs := ClientSeed{
			ID:                     c.ID,
			TenantID:               c.TenantID,
			Name:                   c.Name,
			Type:                   c.Type,
			SecretHash:             c.SecretHash,
			Subject:                c.Subject,
			RedirectURIs:           c.RedirectURIs,
			PostLogoutRedirectURIs: c.PostLogoutRedirectURIs,
			Audiences:              c.Audiences,
			GrantTypes:             c.GrantTypes,
			AllowedScopes:          c.AllowedScopes,
			Roles:                  c.Roles,
			Attributes:             c.Attributes,
		}
		if c.AccessTokenTTL > 0 {
			cs.AccessTokenTTLSec = int(c.AccessTokenTTL.Seconds())
		}
		if c.RefreshTokenTTL > 0 {
			cs.RefreshTokenTTLSec = int(c.RefreshTokenTTL.Seconds())
		}
		cfg.Clients = append(cfg.Clients, cs)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return ScenarioSummary{}, fmt.Errorf("encode scenario yaml: %w", err)
	}
	if err := enc.Close(); err != nil {
		return ScenarioSummary{}, fmt.Errorf("finalize scenario yaml: %w", err)
	}
	if err := os.WriteFile(activeFile, buf.Bytes(), 0o644); err != nil {
		return ScenarioSummary{}, fmt.Errorf("write scenario %s: %w", activeFile, err)
	}

	id := scenarioIDFromPath(activeFile)
	m.audit.Record(ctx, domain.AuditEvent{
		Category:  "sim",
		Action:    "sim.scenario_saved",
		ActorID:   "simulator",
		ActorType: "system",
		Resource:  id,
		Outcome:   "success",
		Details: map[string]any{
			"file":    filepath.Base(activeFile),
			"tenants": len(cfg.Tenants),
			"clients": len(cfg.Clients),
		},
	})

	return ScenarioSummary{
		ID:          id,
		Name:        activeName,
		Description: activeDesc,
		File:        filepath.Base(activeFile),
		Active:      true,
	}, nil
}

// Active returns metadata about the currently loaded scenario.
func (m *Manager) Active() map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return map[string]any{
		"id":             scenarioIDFromPath(m.activeFile),
		"name":           m.activeName,
		"description":    m.activeDesc,
		"file":           filepath.Base(m.activeFile),
		"last_loaded_at": m.lastLoadedAt,
	}
}

// ListScenarios scans scenariosDir for .yaml, .yml, and .json scenario definitions.
func (m *Manager) ListScenarios() ([]ScenarioSummary, error) {
	m.mu.RLock()
	activeFile := m.activeFile
	m.mu.RUnlock()

	if m.scenariosDir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(m.scenariosDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var out []ScenarioSummary
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" && ext != ".json" {
			continue
		}
		full := filepath.Join(m.scenariosDir, entry.Name())
		raw, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		var meta struct {
			Name        string `yaml:"name"`
			Description string `yaml:"description"`
		}
		_ = yaml.Unmarshal(raw, &meta)
		id := scenarioIDFromPath(full)
		name := meta.Name
		if name == "" {
			name = id
		}
		absFull, _ := filepath.Abs(full)
		absActive, _ := filepath.Abs(activeFile)
		out = append(out, ScenarioSummary{
			ID:          id,
			Name:        name,
			Description: meta.Description,
			File:        entry.Name(),
			Active:      activeFile != "" && absFull == absActive,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func scenarioIDFromPath(p string) string {
	if p == "" {
		return ""
	}
	base := filepath.Base(p)
	return strings.TrimSuffix(base, filepath.Ext(base))
}
