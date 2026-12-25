package domain

import "errors"

// Sentinel errors returned by domain services and storage backends.
// Every Store implementation (in-memory now, PostgreSQL later) must map
// storage-specific errors to these sentinels.
var (
	ErrNotFound     = errors.New("not found")
	ErrConflict     = errors.New("already exists")
	ErrInvalidInput = errors.New("invalid input")
	ErrUnauthorized = errors.New("unauthorized")
	ErrForbidden    = errors.New("forbidden")
	ErrExpired      = errors.New("expired")
	ErrRevoked      = errors.New("revoked")
)
