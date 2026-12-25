package memory_test

import (
	"context"
	"testing"

	"iamsim/internal/domain"
	"iamsim/internal/store"
	"iamsim/internal/store/memory"
	"iamsim/internal/store/storetest"
)

func TestMemoryStoreContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store {
		return memory.New()
	})
}

func TestMemoryStoreReplaceAll(t *testing.T) {
	s := memory.New()
	ctx := context.Background()

	if err := s.CreateTenant(ctx, domain.Tenant{ID: "old", Name: "Old"}); err != nil {
		t.Fatal(err)
	}
	err := s.ReplaceAll(ctx, store.Snapshot{
		Tenants: []domain.Tenant{{ID: "new", Name: "New"}},
		Users:   []domain.User{{ID: "u1", TenantID: "new", Email: "u1@new.test", DisplayName: "U1"}},
	})
	if err != nil {
		t.Fatalf("ReplaceAll: %v", err)
	}

	tenants, err := s.ListTenants(ctx)
	if err != nil || len(tenants) != 1 || tenants[0].ID != "new" {
		t.Fatalf("expected only tenant 'new', got %+v (err=%v)", tenants, err)
	}
}
