package authz_test

import (
	"context"
	"path/filepath"
	"testing"

	"iamsim/internal/audit"
	"iamsim/internal/authz"
	"iamsim/internal/sim"
	"iamsim/internal/store/memory"
)

func setupDefaultScenario(t *testing.T) (*authz.Engine, *memory.Store) {
	t.Helper()
	s := memory.New()
	aud := audit.New(s)
	mgr := sim.NewManager(s, aud, filepath.Join("..", "..", "scenarios"))
	if _, err := mgr.LoadByID(context.Background(), "default"); err != nil {
		t.Fatalf("LoadByID default: %v", err)
	}
	return authz.NewEngine(s, aud), s
}

func TestRBACAndGroupInheritance(t *testing.T) {
	eng, _ := setupDefaultScenario(t)
	ctx := context.Background()

	// Bob has no direct roles, inherits developer via engineering group.
	res, err := eng.Evaluate(ctx, authz.EvalRequest{
		TenantID:  "acme",
		SubjectID: "usr_bob",
		Action:    "projects:create",
		Resource:  "project:alpha",
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !res.Allowed {
		t.Fatalf("expected Bob allowed via engineering group, got %+v", res)
	}

	// Carol (viewer) cannot write projects -> default deny.
	res, err = eng.Evaluate(ctx, authz.EvalRequest{
		TenantID:  "acme",
		SubjectID: "usr_carol",
		Action:    "projects:delete",
		Resource:  "project:alpha",
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if res.Allowed {
		t.Fatalf("expected Carol denied, got %+v", res)
	}
}

func TestExplicitDenyOverridesRoleAllow(t *testing.T) {
	eng, _ := setupDefaultScenario(t)
	ctx := context.Background()

	// Dave holds developer role (deployments:*), but contractor deny policy blocks env:prod/*.
	resProd, err := eng.Evaluate(ctx, authz.EvalRequest{
		TenantID:  "acme",
		SubjectID: "usr_dave",
		Action:    "deployments:create",
		Resource:  "env:prod/api",
	})
	if err != nil {
		t.Fatalf("Evaluate prod: %v", err)
	}
	if resProd.Allowed {
		t.Fatalf("expected Dave denied in prod by explicit deny policy, got %+v", resProd)
	}

	// Dave IS allowed in staging.
	resStaging, err := eng.Evaluate(ctx, authz.EvalRequest{
		TenantID:  "acme",
		SubjectID: "usr_dave",
		Action:    "deployments:create",
		Resource:  "env:staging/api",
	})
	if err != nil {
		t.Fatalf("Evaluate staging: %v", err)
	}
	if !resStaging.Allowed {
		t.Fatalf("expected Dave allowed in staging, got %+v", resStaging)
	}
}

func TestABACResourceOwnerAndContextMFA(t *testing.T) {
	eng, _ := setupDefaultScenario(t)
	ctx := context.Background()

	// Carol can write a document she owns via dynamic ${subject.id} comparison.
	resOwn, err := eng.Evaluate(ctx, authz.EvalRequest{
		TenantID:           "acme",
		SubjectID:          "usr_carol",
		Action:             "documents:write",
		Resource:           "document:doc-42",
		ResourceAttributes: map[string]any{"owner_id": "usr_carol"},
	})
	if err != nil || !resOwn.Allowed {
		t.Fatalf("expected owner allowed, got %+v (err=%v)", resOwn, err)
	}

	// Carol cannot write Bob's document.
	resOther, err := eng.Evaluate(ctx, authz.EvalRequest{
		TenantID:           "acme",
		SubjectID:          "usr_carol",
		Action:             "documents:write",
		Resource:           "document:doc-42",
		ResourceAttributes: map[string]any{"owner_id": "usr_bob"},
	})
	if err != nil || resOther.Allowed {
		t.Fatalf("expected non-owner denied, got %+v (err=%v)", resOther, err)
	}

	// Even Alice (admin with "*") is blocked from exporting secrets without MFA context.
	resNoMFA, err := eng.Evaluate(ctx, authz.EvalRequest{
		TenantID:  "acme",
		SubjectID: "usr_alice",
		Action:    "secrets:export",
		Resource:  "secret:db-root",
		Context:   map[string]any{"mfa": false},
	})
	if err != nil || resNoMFA.Allowed {
		t.Fatalf("expected secrets:export denied without MFA, got %+v (err=%v)", resNoMFA, err)
	}

	resMFA, err := eng.Evaluate(ctx, authz.EvalRequest{
		TenantID:  "acme",
		SubjectID: "usr_alice",
		Action:    "secrets:export",
		Resource:  "secret:db-root",
		Context:   map[string]any{"mfa": true},
	})
	if err != nil || !resMFA.Allowed {
		t.Fatalf("expected secrets:export allowed with MFA, got %+v (err=%v)", resMFA, err)
	}
}

func TestCrossTenantIsolationAndServiceAccount(t *testing.T) {
	s := memory.New()
	aud := audit.New(s)
	mgr := sim.NewManager(s, aud, filepath.Join("..", "..", "scenarios"))
	if _, err := mgr.LoadByID(context.Background(), "multi-tenant-saas"); err != nil {
		t.Fatalf("load multi-tenant-saas: %v", err)
	}
	eng := authz.NewEngine(s, aud)
	ctx := context.Background()

	// Acme owner cannot access Globex tenant.
	resCross, err := eng.Evaluate(ctx, authz.EvalRequest{
		TenantID:  "globex",
		SubjectID: "usr_acme_owner",
		Action:    "workspace:read",
		Resource:  "workspace:g1",
	})
	if err != nil || resCross.Allowed {
		t.Fatalf("expected cross-tenant user denied, got %+v (err=%v)", resCross, err)
	}

	// Globex service account allowed in Globex, denied in Acme.
	resSvcOK, err := eng.Evaluate(ctx, authz.EvalRequest{
		TenantID:    "globex",
		SubjectID:   "svc-globex-sync",
		SubjectType: "client",
		Action:      "workspace:read",
		Resource:    "workspace:g1",
	})
	if err != nil || !resSvcOK.Allowed {
		t.Fatalf("expected globex service account allowed in globex, got %+v (err=%v)", resSvcOK, err)
	}

	resSvcCross, err := eng.Evaluate(ctx, authz.EvalRequest{
		TenantID:    "acme",
		SubjectID:   "svc-globex-sync",
		SubjectType: "client",
		Action:      "workspace:read",
		Resource:    "workspace:a1",
	})
	if err != nil || resSvcCross.Allowed {
		t.Fatalf("expected globex service account denied in acme, got %+v (err=%v)", resSvcCross, err)
	}
}
