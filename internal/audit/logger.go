package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"iamsim/internal/domain"
	"iamsim/internal/store"
)

// Logger appends structured audit events to the configured Store.
type Logger struct {
	store store.Store
}

func New(s store.Store) *Logger {
	return &Logger{store: s}
}

// Record stores an audit event, filling in ID and Timestamp if omitted.
func (l *Logger) Record(ctx context.Context, ev domain.AuditEvent) {
	if l == nil || l.store == nil {
		return
	}
	if ev.ID == "" {
		ev.ID = newID()
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	_ = l.store.AppendAudit(ctx, ev)
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "aud_" + hex.EncodeToString(b[:])
}
