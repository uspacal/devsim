package sim_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"iamsim/internal/audit"
	"iamsim/internal/domain"
	"iamsim/internal/sim"
	"iamsim/internal/store/memory"
)

func TestScenarioLoadSwitchAndReset(t *testing.T) {
	s := memory.New()
	aud := audit.New(s)
	dir := filepath.Join("..", "..", "scenarios")
	mgr := sim.NewManager(s, aud, dir)

	ctx := context.Background()
	list, err := mgr.ListScenarios()
	if err != nil {
		t.Fatalf("ListScenarios: %v", err)
	}
	if len(list) < 2 {
		t.Fatalf("expected at least 2 bundled scenarios, got %d", len(list))
	}

	sum, err := mgr.LoadByID(ctx, "default")
	if err != nil {
		t.Fatalf("LoadByID default: %v", err)
	}
	if !sum.Active {
		t.Fatalf("expected loaded scenario to be active")
	}

	// Mutate store, then reset and confirm clean restore.
	if err := s.CreateTenant(ctx, domain.Tenant{ID: "ephemeral", Name: "Temp"}); err != nil {
		t.Fatalf("CreateTenant ephemeral: %v", err)
	}
	if _, err := mgr.Reset(ctx); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if _, err := s.GetTenant(ctx, "ephemeral"); err != domain.ErrNotFound {
		t.Fatalf("expected ephemeral tenant wiped on reset, got err=%v", err)
	}

	// Switch to multi-tenant scenario.
	if _, err := mgr.LoadByID(ctx, "multi-tenant-saas"); err != nil {
		t.Fatalf("LoadByID multi-tenant-saas: %v", err)
	}
	tenants, err := s.ListTenants(ctx)
	if err != nil || len(tenants) != 2 {
		t.Fatalf("expected 2 tenants in multi-tenant-saas, got %d (err=%v)", len(tenants), err)
	}

	// Reject path traversal.
	if _, err := mgr.LoadByID(ctx, "../go.mod"); err != domain.ErrInvalidInput {
		t.Fatalf("expected ErrInvalidInput on traversal, got %v", err)
	}
}

func TestScenarioSaveActiveRoundTrip(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "custom.yaml")
	initial := `name: Custom Dev
tenants:
  - id: tnt_1
    name: custom
    slug: custom-dev
    users:
      - id: usr_1
        email: john@td.de
        display_name: John Smith
        preferred_username: john.smith
clients:
  - id: web-1
    tenant_id: tnt_1
    name: Web 1
    type: public
    grant_types:
      - authorization_code
    allowed_scopes:
      - openid
`
	if err := os.WriteFile(path, []byte(initial), 0o644); err != nil {
		t.Fatalf("write temp scenario: %v", err)
	}

	s1 := memory.New()
	mgr1 := sim.NewManager(s1, audit.New(s1), tmpDir)
	if _, err := mgr1.LoadFile(ctx, path); err != nil {
		t.Fatalf("LoadFile: %v", err)
	}

	// Mutate via store (simulating UI edits).
	if err := s1.CreateRole(ctx, domain.Role{
		ID:          "rol_1",
		TenantID:    "tnt_1",
		Name:        "Admin",
		Permissions: []string{"tickets:*"},
	}); err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	pwHash, _ := bcrypt.GenerateFromPassword([]byte("s3cret"), bcrypt.MinCost)
	if err := s1.UpdateUser(ctx, domain.User{
		ID:                "usr_1",
		TenantID:          "tnt_1",
		Email:             "john@td.de",
		DisplayName:       "John Edited",
		PreferredUsername: "john.smith",
		PasswordHash:      string(pwHash),
		Status:            "active",
		EmailVerified:     true,
		Roles:             []string{"rol_1"},
	}); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}

	if _, err := mgr1.SaveActive(ctx, s1); err != nil {
		t.Fatalf("SaveActive: %v", err)
	}

	// Reload into a brand-new store to prove full persistence round-trip.
	s2 := memory.New()
	mgr2 := sim.NewManager(s2, audit.New(s2), tmpDir)
	if _, err := mgr2.LoadFile(ctx, path); err != nil {
		t.Fatalf("reload saved file: %v", err)
	}
	u, err := s2.GetUser(ctx, "tnt_1", "usr_1")
	if err != nil {
		t.Fatalf("GetUser after reload: %v", err)
	}
	if u.DisplayName != "John Edited" || u.PreferredUsername != "john.smith" || len(u.Roles) != 1 || u.Roles[0] != "rol_1" {
		t.Fatalf("unexpected reloaded user: %+v", u)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("s3cret")); err != nil {
		t.Fatalf("expected password hash preserved across save/reload: %v", err)
	}
	r, err := s2.GetRole(ctx, "tnt_1", "rol_1")
	if err != nil || len(r.Permissions) != 1 || r.Permissions[0] != "tickets:*" {
		t.Fatalf("unexpected reloaded role: %+v err=%v", r, err)
	}
}
