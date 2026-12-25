package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"iamsim/internal/domain"
	"iamsim/internal/store"
)

// Run executes the shared Store contract test suite against any Store implementation
// (in-memory now, PostgreSQL later) to verify behavioral parity.
func Run(t *testing.T, newStore func(t *testing.T) store.Store) {
	t.Run("TenantUserIsolationAndCRUD", func(t *testing.T) {
		s := newStore(t)
		ctx := context.Background()

		if err := s.CreateTenant(ctx, domain.Tenant{ID: "acme", Name: "Acme Corp"}); err != nil {
			t.Fatalf("CreateTenant acme: %v", err)
		}
		if err := s.CreateTenant(ctx, domain.Tenant{ID: "globex", Name: "Globex"}); err != nil {
			t.Fatalf("CreateTenant globex: %v", err)
		}
		if err := s.CreateTenant(ctx, domain.Tenant{ID: "acme", Name: "Duplicate"}); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("expected ErrConflict for duplicate tenant, got %v", err)
		}

		// Same email is allowed in different tenants, rejected in the same tenant.
		if err := s.CreateUser(ctx, domain.User{ID: "u1", TenantID: "acme", Email: "alice@example.com", DisplayName: "Alice"}); err != nil {
			t.Fatalf("CreateUser acme: %v", err)
		}
		if err := s.CreateUser(ctx, domain.User{ID: "u1", TenantID: "globex", Email: "alice@example.com", DisplayName: "Alice Globex"}); err != nil {
			t.Fatalf("CreateUser globex: %v", err)
		}
		if err := s.CreateUser(ctx, domain.User{ID: "u2", TenantID: "acme", Email: "ALICE@example.com"}); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("expected ErrConflict for duplicate email in same tenant, got %v", err)
		}

		got, err := s.GetUserByEmail(ctx, "globex", "alice@example.com")
		if err != nil || got.DisplayName != "Alice Globex" {
			t.Fatalf("GetUserByEmail mismatch: %+v, err=%v", got, err)
		}

		acmeUsers, err := s.ListUsers(ctx, "acme")
		if err != nil || len(acmeUsers) != 1 {
			t.Fatalf("expected 1 acme user, got %d (err=%v)", len(acmeUsers), err)
		}
	})

	t.Run("WithTxRollbackAndCommit", func(t *testing.T) {
		s := newStore(t)
		ctx := context.Background()

		errBoom := errors.New("boom")
		err := s.WithTx(ctx, func(ctx context.Context, tx store.Repositories) error {
			if err := tx.CreateTenant(ctx, domain.Tenant{ID: "rolled-back", Name: "Rolled Back"}); err != nil {
				return err
			}
			return errBoom
		})
		if !errors.Is(err, errBoom) {
			t.Fatalf("expected errBoom, got %v", err)
		}
		if _, err := s.GetTenant(ctx, "rolled-back"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected rolled-back tenant to not exist, got %v", err)
		}

		if err := s.WithTx(ctx, func(ctx context.Context, tx store.Repositories) error {
			return tx.CreateTenant(ctx, domain.Tenant{ID: "committed", Name: "Committed"})
		}); err != nil {
			t.Fatalf("commit failed: %v", err)
		}
		if _, err := s.GetTenant(ctx, "committed"); err != nil {
			t.Fatalf("expected committed tenant to exist, got %v", err)
		}
	})

	t.Run("AuthCodeSingleUseAndExpiry", func(t *testing.T) {
		s := newStore(t)
		ctx := context.Background()

		if err := s.SaveAuthCode(ctx, domain.AuthCode{
			Code:      "code-1",
			ClientID:  "app",
			TenantID:  "acme",
			UserID:    "u1",
			ExpiresAt: time.Now().UTC().Add(time.Minute),
		}); err != nil {
			t.Fatalf("SaveAuthCode: %v", err)
		}
		if _, err := s.ConsumeAuthCode(ctx, "code-1"); err != nil {
			t.Fatalf("first ConsumeAuthCode failed: %v", err)
		}
		if _, err := s.ConsumeAuthCode(ctx, "code-1"); !errors.Is(err, domain.ErrRevoked) {
			t.Fatalf("second ConsumeAuthCode expected ErrRevoked, got %v", err)
		}

		if err := s.SaveAuthCode(ctx, domain.AuthCode{
			Code:      "code-expired",
			ExpiresAt: time.Now().UTC().Add(-time.Second),
		}); err != nil {
			t.Fatalf("SaveAuthCode expired: %v", err)
		}
		if _, err := s.ConsumeAuthCode(ctx, "code-expired"); !errors.Is(err, domain.ErrExpired) {
			t.Fatalf("expired ConsumeAuthCode expected ErrExpired, got %v", err)
		}
	})

	t.Run("RefreshTokenFamilyRevocationAndAudit", func(t *testing.T) {
		s := newStore(t)
		ctx := context.Background()

		_ = s.SaveRefreshToken(ctx, domain.RefreshToken{TokenHash: "h1", FamilyID: "fam1", ExpiresAt: time.Now().UTC().Add(time.Hour)})
		_ = s.SaveRefreshToken(ctx, domain.RefreshToken{TokenHash: "h2", FamilyID: "fam1", ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if err := s.RevokeRefreshTokenFamily(ctx, "fam1"); err != nil {
			t.Fatalf("RevokeRefreshTokenFamily: %v", err)
		}
		rt, err := s.GetRefreshToken(ctx, "h2")
		if err != nil || !rt.Revoked {
			t.Fatalf("expected h2 revoked, got %+v err=%v", rt, err)
		}

		_ = s.AppendAudit(ctx, domain.AuditEvent{ID: "e1", TenantID: "acme", Category: "authz", Outcome: "allow"})
		_ = s.AppendAudit(ctx, domain.AuditEvent{ID: "e2", TenantID: "acme", Category: "authz", Outcome: "deny"})
		events, err := s.ListAudit(ctx, domain.AuditFilter{TenantID: "acme", Outcome: "deny"})
		if err != nil || len(events) != 1 || events[0].ID != "e2" {
			t.Fatalf("unexpected audit events: %+v err=%v", events, err)
		}
	})
}
