package oidc_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"path/filepath"
	"testing"

	"iamsim/internal/audit"
	"iamsim/internal/oidc"
	"iamsim/internal/sim"
	"iamsim/internal/store/memory"
)

func setupOIDC(t *testing.T) (*oidc.Service, *memory.Store) {
	t.Helper()
	s := memory.New()
	aud := audit.New(s)
	mgr := sim.NewManager(s, aud, filepath.Join("..", "..", "scenarios"))
	if _, err := mgr.LoadByID(context.Background(), "default"); err != nil {
		t.Fatalf("load default scenario: %v", err)
	}
	km, err := oidc.NewKeyManager()
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	return oidc.NewService("http://localhost:8080", s, km, aud), s
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestAuthCodePKCERefreshRotationAndRevocation(t *testing.T) {
	svc, _ := setupOIDC(t)
	ctx := context.Background()

	verifier := "super-secret-local-pkce-verifier-0123456789"
	params, err := svc.ValidateAuthorize(ctx, oidc.AuthorizeParams{
		ClientID:            "demo-spa",
		RedirectURI:         "http://localhost:8080/ui/callback",
		ResponseType:        "code",
		Scope:               "openid profile email offline_access",
		State:               "state-123",
		Nonce:               "nonce-456",
		CodeChallenge:       pkceS256(verifier),
		CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatalf("ValidateAuthorize: %v", err)
	}

	// Authenticate with real password hash.
	user, err := svc.AuthenticatePassword(ctx, "acme", "bob@acme.test", "dev-password")
	if err != nil {
		t.Fatalf("AuthenticatePassword: %v", err)
	}

	code, err := svc.IssueAuthCode(ctx, params, "acme", user.ID, nil, "password")
	if err != nil {
		t.Fatalf("IssueAuthCode: %v", err)
	}

	// Wrong PKCE verifier must fail (note: code is consumed on first attempt).
	// Test wrong verifier on a fresh code first.
	badCode, _ := svc.IssueAuthCode(ctx, params, "acme", user.ID, nil, "password")
	if _, err := svc.ExchangeToken(ctx, oidc.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "demo-spa",
		Code:         badCode,
		RedirectURI:  params.RedirectURI,
		CodeVerifier: "wrong-verifier",
	}); err == nil {
		t.Fatalf("expected PKCE mismatch failure")
	}

	// Valid exchange succeeds.
	tok, err := svc.ExchangeToken(ctx, oidc.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "demo-spa",
		Code:         code,
		RedirectURI:  params.RedirectURI,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("ExchangeToken: %v", err)
	}
	if tok.AccessToken == "" || tok.IDToken == "" || tok.RefreshToken == "" {
		t.Fatalf("expected access, id, and refresh tokens, got %+v", tok)
	}

	// Verify UserInfo and Introspect.
	info, err := svc.UserInfo(ctx, tok.AccessToken)
	if err != nil || info["email"] != "bob@acme.test" {
		t.Fatalf("UserInfo mismatch: %+v err=%v", info, err)
	}
	intro := svc.Introspect(ctx, tok.AccessToken)
	if active, _ := intro["active"].(bool); !active {
		t.Fatalf("expected access token active in introspection, got %+v", intro)
	}

	// Refresh rotates token.
	tok2, err := svc.ExchangeToken(ctx, oidc.TokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "demo-spa",
		RefreshToken: tok.RefreshToken,
	})
	if err != nil {
		t.Fatalf("refresh rotation failed: %v", err)
	}
	if tok2.RefreshToken == "" || tok2.RefreshToken == tok.RefreshToken {
		t.Fatalf("expected rotated refresh token")
	}

	// Reusing the old refresh token triggers family revocation!
	if _, err := svc.ExchangeToken(ctx, oidc.TokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "demo-spa",
		RefreshToken: tok.RefreshToken,
	}); err == nil {
		t.Fatalf("expected reuse of rotated refresh token to fail")
	}
	// Now even tok2.RefreshToken must be revoked!
	if _, err := svc.ExchangeToken(ctx, oidc.TokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "demo-spa",
		RefreshToken: tok2.RefreshToken,
	}); err == nil {
		t.Fatalf("expected entire refresh token family revoked after reuse")
	}

	// Revoking access token marks it inactive in introspection & UserInfo.
	if err := svc.Revoke(ctx, tok.AccessToken); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if active, _ := svc.Introspect(ctx, tok.AccessToken)["active"].(bool); active {
		t.Fatalf("expected revoked access token inactive")
	}
	if _, err := svc.UserInfo(ctx, tok.AccessToken); err == nil {
		t.Fatalf("expected revoked access token rejected by UserInfo")
	}
}

func TestClientCredentialsAndKeyRotation(t *testing.T) {
	svc, _ := setupOIDC(t)
	ctx := context.Background()

	// Bad secret fails.
	if _, err := svc.ExchangeToken(ctx, oidc.TokenRequest{
		GrantType:    "client_credentials",
		ClientID:     "svc-billing",
		ClientSecret: "wrong-secret",
	}); err == nil {
		t.Fatalf("expected invalid secret failure")
	}

	// Valid service account succeeds.
	tok, err := svc.ExchangeToken(ctx, oidc.TokenRequest{
		GrantType:    "client_credentials",
		ClientID:     "svc-billing",
		ClientSecret: "dev-billing-secret",
		Scope:        "invoices:read",
	})
	if err != nil {
		t.Fatalf("client_credentials failed: %v", err)
	}

	// Rotate signing key; old token must still verify via JWKS history.
	if _, err := svc.Keys().Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if len(svc.Keys().JWKS().Keys) != 2 {
		t.Fatalf("expected 2 keys in JWKS after rotation")
	}
	rep := svc.InspectToken(ctx, tok.AccessToken)
	if !rep.Valid {
		t.Fatalf("expected token signed before rotation to remain valid, got %+v", rep)
	}
}
