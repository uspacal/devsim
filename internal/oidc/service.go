package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"iamsim/internal/audit"
	"iamsim/internal/domain"
	"iamsim/internal/store"
)

const (
	defaultAccessTokenTTL  = 15 * time.Minute
	defaultRefreshTokenTTL = 24 * time.Hour
	defaultAuthCodeTTL     = 5 * time.Minute
)

// OAuthError represents a standard RFC 6749 error response.
type OAuthError struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
	HTTPStatus  int    `json:"-"`
}

func (e *OAuthError) Error() string {
	return e.Code + ": " + e.Description
}

// AuthorizeParams captures validated /oauth/authorize query parameters.
type AuthorizeParams struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	Scope               string
	Scopes              []string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	TenantHint          string
	Client              domain.OAuthClient
}

// TokenRequest captures /oauth/token parameters across supported grant types.
type TokenRequest struct {
	GrantType    string
	ClientID     string
	ClientSecret string
	Code         string
	RedirectURI  string
	CodeVerifier string
	RefreshToken string
	Scope        string
}

// TokenResponse is the RFC 6749 + OIDC token endpoint payload.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// InspectReport gives detailed JWT / opaque token diagnostics for the Inspector UI & API.
type InspectReport struct {
	Valid     bool           `json:"valid"`
	TokenType string         `json:"token_type"`
	Revoked   bool           `json:"revoked"`
	Expired   bool           `json:"expired"`
	Error     string         `json:"error,omitempty"`
	Header    map[string]any `json:"header,omitempty"`
	Claims    map[string]any `json:"claims,omitempty"`
}

// Service implements standard OIDC / OAuth 2.0 flows backed by store.Store.
type Service struct {
	issuer string
	store  store.Store
	keys   *KeyManager
	audit  *audit.Logger
}

func NewService(issuer string, s store.Store, km *KeyManager, aud *audit.Logger) *Service {
	return &Service{
		issuer: strings.TrimRight(issuer, "/"),
		store:  s,
		keys:   km,
		audit:  aud,
	}
}

func (s *Service) Issuer() string {
	return s.issuer
}

func (s *Service) Keys() *KeyManager {
	return s.keys
}

// DiscoveryDocument returns the standard /.well-known/openid-configuration payload.
func (s *Service) DiscoveryDocument() map[string]any {
	return map[string]any{
		"issuer":                                s.issuer,
		"authorization_endpoint":                s.issuer + "/oauth/authorize",
		"token_endpoint":                        s.issuer + "/oauth/token",
		"userinfo_endpoint":                     s.issuer + "/oauth/userinfo",
		"end_session_endpoint":                  s.issuer + "/oauth/logout",
		"jwks_uri":                              s.issuer + "/.well-known/jwks.json",
		"introspection_endpoint":                s.issuer + "/oauth/introspect",
		"revocation_endpoint":                   s.issuer + "/oauth/revoke",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"grant_types_supported":                 []string{"authorization_code", "client_credentials", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"scopes_supported":                      []string{"openid", "profile", "email", "offline_access"},
		"claims_supported":                      []string{"sub", "iss", "aud", "exp", "iat", "jti", "tid", "email", "email_verified", "name", "given_name", "family_name", "preferred_username", "roles", "groups"},
	}
}

// ValidateAuthorize validates client_id, redirect_uri, response_type, scopes, and PKCE.
func (s *Service) ValidateAuthorize(ctx context.Context, p AuthorizeParams) (AuthorizeParams, error) {
	if p.ClientID == "" {
		return p, &OAuthError{Code: "invalid_request", Description: "client_id is required", HTTPStatus: 400}
	}
	client, err := s.store.GetClient(ctx, p.ClientID)
	if err != nil {
		return p, &OAuthError{Code: "unauthorized_client", Description: "unknown client_id", HTTPStatus: 400}
	}
	if !slices.Contains(client.GrantTypes, "authorization_code") {
		return p, &OAuthError{Code: "unauthorized_client", Description: "client is not permitted to use authorization_code grant", HTTPStatus: 400}
	}
	if p.RedirectURI == "" || !slices.Contains(client.RedirectURIs, p.RedirectURI) {
		return p, &OAuthError{Code: "invalid_request", Description: "redirect_uri is missing or not registered for client", HTTPStatus: 400}
	}
	if p.ResponseType != "code" {
		return p, &OAuthError{Code: "unsupported_response_type", Description: "only response_type=code is supported", HTTPStatus: 400}
	}

	// Enforce PKCE S256 for public clients, and reject unsupported methods for all clients.
	if client.Type == "public" && p.CodeChallenge == "" {
		return p, &OAuthError{Code: "invalid_request", Description: "PKCE code_challenge is required for public clients", HTTPStatus: 400}
	}
	if p.CodeChallenge != "" {
		if p.CodeChallengeMethod == "" {
			p.CodeChallengeMethod = "S256"
		}
		if p.CodeChallengeMethod != "S256" {
			return p, &OAuthError{Code: "invalid_request", Description: "only code_challenge_method=S256 is supported", HTTPStatus: 400}
		}
	}

	scopes := parseScopes(p.Scope)
	if len(scopes) == 0 {
		scopes = []string{"openid"}
	}
	if err := validateScopes(scopes, client.AllowedScopes); err != nil {
		return p, err
	}

	p.Scopes = scopes
	p.Scope = strings.Join(scopes, " ")
	p.Client = client
	return p, nil
}

// AuthenticatePassword verifies a user's email and bcrypt password within a tenant.
func (s *Service) AuthenticatePassword(ctx context.Context, tenantID, email, password string) (domain.User, error) {
	u, err := s.store.GetUserByEmail(ctx, tenantID, email)
	if err != nil {
		s.audit.Record(ctx, domain.AuditEvent{
			TenantID:  tenantID,
			Category:  "authn",
			Action:    "user.password_login",
			ActorID:   email,
			ActorType: "user",
			Outcome:   "failure",
			Details:   map[string]any{"reason": "user_not_found"},
		})
		return domain.User{}, domain.ErrUnauthorized
	}
	if u.Status != "active" || u.PasswordHash == "" {
		return domain.User{}, domain.ErrUnauthorized
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		s.audit.Record(ctx, domain.AuditEvent{
			TenantID:  tenantID,
			Category:  "authn",
			Action:    "user.password_login",
			ActorID:   u.ID,
			ActorType: "user",
			Outcome:   "failure",
			Details:   map[string]any{"reason": "invalid_password"},
		})
		return domain.User{}, domain.ErrUnauthorized
	}
	s.audit.Record(ctx, domain.AuditEvent{
		TenantID:  tenantID,
		Category:  "authn",
		Action:    "user.password_login",
		ActorID:   u.ID,
		ActorType: "user",
		Outcome:   "success",
	})
	return u, nil
}

// IssueAuthCode creates a short-lived single-use authorization code for an authenticated user.
func (s *Service) IssueAuthCode(
	ctx context.Context,
	p AuthorizeParams,
	tenantID, userID string,
	customClaims map[string]any,
	loginMethod string,
) (string, error) {
	if p.Client.TenantID != "" && p.Client.TenantID != tenantID {
		return "", &OAuthError{Code: "access_denied", Description: "user tenant does not match client tenant", HTTPStatus: 403}
	}
	u, err := s.store.GetUser(ctx, tenantID, userID)
	if err != nil || u.Status != "active" {
		return "", &OAuthError{Code: "access_denied", Description: "user not found or inactive", HTTPStatus: 403}
	}
	t, err := s.store.GetTenant(ctx, tenantID)
	if err != nil || t.Status != "active" {
		return "", &OAuthError{Code: "access_denied", Description: "tenant not found or inactive", HTTPStatus: 403}
	}

	code := randomToken("code_", 24)
	ac := domain.AuthCode{
		Code:                code,
		ClientID:            p.ClientID,
		TenantID:            tenantID,
		UserID:              userID,
		RedirectURI:         p.RedirectURI,
		Scopes:              p.Scopes,
		Nonce:               p.Nonce,
		CodeChallenge:       p.CodeChallenge,
		CodeChallengeMethod: p.CodeChallengeMethod,
		CustomClaims:        customClaims,
		ExpiresAt:           time.Now().UTC().Add(defaultAuthCodeTTL),
	}
	if err := s.store.SaveAuthCode(ctx, ac); err != nil {
		return "", err
	}

	s.audit.Record(ctx, domain.AuditEvent{
		TenantID:  tenantID,
		Category:  "authn",
		Action:    "oauth.code_issued",
		ActorID:   userID,
		ActorType: "user",
		Resource:  p.ClientID,
		Outcome:   "success",
		Details: map[string]any{
			"scopes":       p.Scopes,
			"login_method": loginMethod,
		},
	})
	return code, nil
}

// ExchangeToken handles authorization_code, client_credentials, and refresh_token grants.
func (s *Service) ExchangeToken(ctx context.Context, req TokenRequest) (TokenResponse, error) {
	switch req.GrantType {
	case "authorization_code":
		return s.exchangeAuthCode(ctx, req)
	case "client_credentials":
		return s.exchangeClientCredentials(ctx, req)
	case "refresh_token":
		return s.exchangeRefreshToken(ctx, req)
	default:
		return TokenResponse{}, &OAuthError{Code: "unsupported_grant_type", Description: "supported grant types: authorization_code, client_credentials, refresh_token", HTTPStatus: 400}
	}
}

func (s *Service) authenticateClient(ctx context.Context, clientID, secret string, requireSecretForConfidential bool) (domain.OAuthClient, error) {
	if clientID == "" {
		return domain.OAuthClient{}, &OAuthError{Code: "invalid_client", Description: "client_id is required", HTTPStatus: 401}
	}
	client, err := s.store.GetClient(ctx, clientID)
	if err != nil {
		return domain.OAuthClient{}, &OAuthError{Code: "invalid_client", Description: "unknown client", HTTPStatus: 401}
	}
	if client.Type != "public" && requireSecretForConfidential {
		if secret == "" || client.SecretHash == "" {
			return domain.OAuthClient{}, &OAuthError{Code: "invalid_client", Description: "client authentication required", HTTPStatus: 401}
		}
		if err := bcrypt.CompareHashAndPassword([]byte(client.SecretHash), []byte(secret)); err != nil {
			return domain.OAuthClient{}, &OAuthError{Code: "invalid_client", Description: "invalid client_secret", HTTPStatus: 401}
		}
	}
	return client, nil
}

func (s *Service) exchangeAuthCode(ctx context.Context, req TokenRequest) (TokenResponse, error) {
	client, err := s.authenticateClient(ctx, req.ClientID, req.ClientSecret, true)
	if err != nil {
		return TokenResponse{}, err
	}
	if req.Code == "" {
		return TokenResponse{}, &OAuthError{Code: "invalid_request", Description: "code is required", HTTPStatus: 400}
	}
	ac, err := s.store.ConsumeAuthCode(ctx, req.Code)
	if err != nil {
		return TokenResponse{}, &OAuthError{Code: "invalid_grant", Description: "authorization code is invalid, used, or expired", HTTPStatus: 400}
	}
	if ac.ClientID != client.ID || ac.RedirectURI != req.RedirectURI {
		return TokenResponse{}, &OAuthError{Code: "invalid_grant", Description: "client_id or redirect_uri mismatch", HTTPStatus: 400}
	}
	if ac.CodeChallenge != "" {
		if !verifyPKCES256(req.CodeVerifier, ac.CodeChallenge) {
			return TokenResponse{}, &OAuthError{Code: "invalid_grant", Description: "PKCE code_verifier verification failed", HTTPStatus: 400}
		}
	}

	u, err := s.store.GetUser(ctx, ac.TenantID, ac.UserID)
	if err != nil || u.Status != "active" {
		return TokenResponse{}, &OAuthError{Code: "invalid_grant", Description: "user not found or inactive", HTTPStatus: 400}
	}

	return s.mintUserTokens(ctx, client, u, ac.Scopes, ac.Nonce, ac.CustomClaims, "")
}

func (s *Service) exchangeClientCredentials(ctx context.Context, req TokenRequest) (TokenResponse, error) {
	client, err := s.authenticateClient(ctx, req.ClientID, req.ClientSecret, true)
	if err != nil {
		return TokenResponse{}, err
	}
	if client.Type == "public" {
		return TokenResponse{}, &OAuthError{Code: "unauthorized_client", Description: "public clients cannot use client_credentials", HTTPStatus: 401}
	}
	if !slices.Contains(client.GrantTypes, "client_credentials") {
		return TokenResponse{}, &OAuthError{Code: "unauthorized_client", Description: "client is not allowed to use client_credentials", HTTPStatus: 400}
	}

	scopes := parseScopes(req.Scope)
	if len(scopes) == 0 {
		scopes = slices.Clone(client.AllowedScopes)
	}
	if err := validateScopes(scopes, client.AllowedScopes); err != nil {
		return TokenResponse{}, err
	}

	ttl := client.AccessTokenTTL
	if ttl <= 0 {
		ttl = defaultAccessTokenTTL
	}
	now := time.Now().UTC()
	jti := randomToken("jti_", 16)
	sub := strings.TrimSpace(client.Subject)
	if sub == "" {
		sub = "client:" + client.ID
	}
	claims := jwt.MapClaims{
		"iss":        s.issuer,
		"sub":        sub,
		"aud":        resolveAccessAudience(client),
		"client_id":  client.ID,
		"tid":        client.TenantID,
		"token_use":  "access",
		"grant_type": "client_credentials",
		"scope":      strings.Join(scopes, " "),
		"roles":      client.Roles,
		"iat":        now.Unix(),
		"exp":        now.Add(ttl).Unix(),
		"jti":        jti,
	}
	signed, err := s.signJWT(claims)
	if err != nil {
		return TokenResponse{}, err
	}

	s.audit.Record(ctx, domain.AuditEvent{
		TenantID:  client.TenantID,
		Category:  "authn",
		Action:    "oauth.token_issued",
		ActorID:   client.ID,
		ActorType: "client",
		Resource:  "token",
		Outcome:   "success",
		Details: map[string]any{
			"grant_type": "client_credentials",
			"scopes":     scopes,
			"jti":        jti,
		},
	})

	return TokenResponse{
		AccessToken: signed,
		TokenType:   "Bearer",
		ExpiresIn:   int64(ttl.Seconds()),
		Scope:       strings.Join(scopes, " "),
	}, nil
}

func (s *Service) exchangeRefreshToken(ctx context.Context, req TokenRequest) (TokenResponse, error) {
	if req.RefreshToken == "" {
		return TokenResponse{}, &OAuthError{Code: "invalid_request", Description: "refresh_token is required", HTTPStatus: 400}
	}
	tokenHash := hashOpaque(req.RefreshToken)
	rt, err := s.store.GetRefreshToken(ctx, tokenHash)
	if err != nil {
		return TokenResponse{}, &OAuthError{Code: "invalid_grant", Description: "unknown refresh token", HTTPStatus: 400}
	}
	if rt.Revoked {
		// Refresh token reuse detected -> revoke entire token family!
		_ = s.store.RevokeRefreshTokenFamily(ctx, rt.FamilyID)
		s.audit.Record(ctx, domain.AuditEvent{
			TenantID:  rt.TenantID,
			Category:  "authn",
			Action:    "oauth.refresh_reuse_detected",
			ActorID:   rt.UserID,
			ActorType: "user",
			Resource:  rt.ClientID,
			Outcome:   "deny",
			Details:   map[string]any{"family_id": rt.FamilyID},
		})
		return TokenResponse{}, &OAuthError{Code: "invalid_grant", Description: "refresh token reuse detected; session family revoked", HTTPStatus: 400}
	}
	if time.Now().UTC().After(rt.ExpiresAt) {
		return TokenResponse{}, &OAuthError{Code: "invalid_grant", Description: "refresh token expired", HTTPStatus: 400}
	}

	clientID := req.ClientID
	if clientID == "" {
		clientID = rt.ClientID
	}
	client, err := s.authenticateClient(ctx, clientID, req.ClientSecret, true)
	if err != nil {
		return TokenResponse{}, err
	}
	if client.ID != rt.ClientID {
		return TokenResponse{}, &OAuthError{Code: "invalid_grant", Description: "refresh token does not belong to client", HTTPStatus: 400}
	}

	u, err := s.store.GetUser(ctx, rt.TenantID, rt.UserID)
	if err != nil || u.Status != "active" {
		return TokenResponse{}, &OAuthError{Code: "invalid_grant", Description: "user not found or inactive", HTTPStatus: 400}
	}

	// Rotate: revoke old refresh token before issuing replacement in the same family.
	if err := s.store.RevokeRefreshToken(ctx, tokenHash); err != nil {
		return TokenResponse{}, err
	}

	scopes := rt.Scopes
	if req.Scope != "" {
		requested := parseScopes(req.Scope)
		for _, sc := range requested {
			if !slices.Contains(rt.Scopes, sc) {
				return TokenResponse{}, &OAuthError{Code: "invalid_scope", Description: "requested scope exceeds original grant", HTTPStatus: 400}
			}
		}
		scopes = requested
	}

	return s.mintUserTokens(ctx, client, u, scopes, "", rt.CustomClaims, rt.FamilyID)
}

// MintTokensForUser issues signed user tokens directly without an interactive redirect.
// Callers must restrict this to simulator/dev mode.
func (s *Service) MintTokensForUser(
	ctx context.Context,
	clientID, tenantID, userID string,
	scope string,
	customClaims map[string]any,
) (TokenResponse, error) {
	client, err := s.store.GetClient(ctx, clientID)
	if err != nil {
		return TokenResponse{}, &OAuthError{Code: "invalid_client", Description: "unknown client", HTTPStatus: 400}
	}
	if client.TenantID != "" && client.TenantID != tenantID {
		return TokenResponse{}, &OAuthError{Code: "access_denied", Description: "client is scoped to a different tenant", HTTPStatus: 403}
	}
	u, err := s.store.GetUser(ctx, tenantID, userID)
	if err != nil || u.Status != "active" {
		return TokenResponse{}, &OAuthError{Code: "invalid_grant", Description: "user not found or inactive", HTTPStatus: 400}
	}
	scopes := parseScopes(scope)
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	if err := validateScopes(scopes, client.AllowedScopes); err != nil {
		return TokenResponse{}, err
	}
	return s.mintUserTokens(ctx, client, u, scopes, "", customClaims, "")
}

func (s *Service) mintUserTokens(
	ctx context.Context,
	client domain.OAuthClient,
	u domain.User,
	scopes []string,
	nonce string,
	customClaims map[string]any,
	familyID string,
) (TokenResponse, error) {
	roles, groups := s.resolveUserRolesAndGroups(ctx, u)
	accessTTL := client.AccessTokenTTL
	if accessTTL <= 0 {
		accessTTL = defaultAccessTokenTTL
	}
	now := time.Now().UTC()
	jti := randomToken("jti_", 16)

	prefUsername := ResolvePreferredUsername(u)
	givenName, familyName := ResolveNameParts(u)
	accessClaims := jwt.MapClaims{
		"iss":                s.issuer,
		"sub":                u.ID,
		"aud":                resolveAccessAudience(client),
		"client_id":          client.ID,
		"tid":                u.TenantID,
		"token_use":          "access",
		"scope":              strings.Join(scopes, " "),
		"email":              u.Email,
		"name":               u.DisplayName,
		"given_name":         givenName,
		"family_name":        familyName,
		"preferred_username": prefUsername,
		"roles":              roles,
		"groups":             groups,
		"iat":                now.Unix(),
		"exp":                now.Add(accessTTL).Unix(),
		"jti":                jti,
	}
	for k, v := range customClaims {
		if !isReservedClaim(k) {
			accessClaims[k] = v
		}
	}
	accessToken, err := s.signJWT(accessClaims)
	if err != nil {
		return TokenResponse{}, err
	}

	resp := TokenResponse{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   int64(accessTTL.Seconds()),
		Scope:       strings.Join(scopes, " "),
	}

	if slices.Contains(scopes, "openid") {
		idClaims := jwt.MapClaims{
			"iss":                s.issuer,
			"sub":                u.ID,
			"aud":                client.ID,
			"tid":                u.TenantID,
			"email":              u.Email,
			"email_verified":     u.EmailVerified,
			"name":               u.DisplayName,
			"given_name":         givenName,
			"family_name":        familyName,
			"preferred_username": prefUsername,
			"roles":              roles,
			"groups":             groups,
			"iat":                now.Unix(),
			"exp":                now.Add(accessTTL).Unix(),
		}
		if nonce != "" {
			idClaims["nonce"] = nonce
		}
		for k, v := range customClaims {
			if !isReservedClaim(k) {
				idClaims[k] = v
			}
		}
		idToken, err := s.signJWT(idClaims)
		if err != nil {
			return TokenResponse{}, err
		}
		resp.IDToken = idToken
	}

	if slices.Contains(client.GrantTypes, "refresh_token") && (slices.Contains(scopes, "offline_access") || familyID != "") {
		if familyID == "" {
			familyID = randomToken("fam_", 12)
		}
		refreshTTL := client.RefreshTokenTTL
		if refreshTTL <= 0 {
			refreshTTL = defaultRefreshTokenTTL
		}
		rawRT := randomToken("rt_", 32)
		err := s.store.SaveRefreshToken(ctx, domain.RefreshToken{
			TokenHash:    hashOpaque(rawRT),
			FamilyID:     familyID,
			ClientID:     client.ID,
			TenantID:     u.TenantID,
			UserID:       u.ID,
			Scopes:       scopes,
			CustomClaims: customClaims,
			ExpiresAt:    now.Add(refreshTTL),
			CreatedAt:    now,
		})
		if err != nil {
			return TokenResponse{}, err
		}
		resp.RefreshToken = rawRT
	}

	s.audit.Record(ctx, domain.AuditEvent{
		TenantID:  u.TenantID,
		Category:  "authn",
		Action:    "oauth.token_issued",
		ActorID:   u.ID,
		ActorType: "user",
		Resource:  client.ID,
		Outcome:   "success",
		Details: map[string]any{
			"scopes":         scopes,
			"jti":            jti,
			"refresh_issued": resp.RefreshToken != "",
		},
	})
	return resp, nil
}

// UserInfo verifies the bearer access token and returns standard OIDC UserInfo claims.
func (s *Service) UserInfo(ctx context.Context, rawToken string) (map[string]any, error) {
	claims, err := s.VerifyAccessToken(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	sub, _ := claims["sub"].(string)
	tid, _ := claims["tid"].(string)
	u, err := s.store.GetUser(ctx, tid, sub)
	if err != nil {
		return nil, domain.ErrUnauthorized
	}
	roles, groups := s.resolveUserRolesAndGroups(ctx, u)
	givenName, familyName := ResolveNameParts(u)
	return map[string]any{
		"sub":                u.ID,
		"tid":                u.TenantID,
		"email":              u.Email,
		"email_verified":     u.EmailVerified,
		"name":               u.DisplayName,
		"given_name":         givenName,
		"family_name":        familyName,
		"preferred_username": ResolvePreferredUsername(u),
		"roles":              roles,
		"groups":             groups,
		"attributes":         u.Attributes,
	}, nil
}

// ValidatePostLogoutRedirect verifies that postLogoutRedirectURI is registered on the client
// (or matches a registered PostLogoutRedirectURI across clients when no client hint is provided)
// and records an audit logout event.
func (s *Service) ValidatePostLogoutRedirect(ctx context.Context, idTokenHint, clientID, postLogoutRedirectURI string) (string, error) {
	var actorID, tenantID string
	if idTokenHint != "" {
		if claims, err := s.parseClaimsUnverified(idTokenHint); err == nil {
			actorID, _ = claims["sub"].(string)
			tenantID, _ = claims["tid"].(string)
			if clientID == "" {
				if aud, ok := claims["aud"].(string); ok {
					clientID = aud
				}
			}
		}
	}

	s.audit.Record(ctx, domain.AuditEvent{
		TenantID:  tenantID,
		Category:  "authn",
		Action:    "oauth.logout",
		ActorID:   actorID,
		ActorType: "user",
		Resource:  clientID,
		Outcome:   "success",
		Details: map[string]any{
			"post_logout_redirect_uri": postLogoutRedirectURI,
		},
	})

	if postLogoutRedirectURI == "" {
		return "", nil
	}

	if clientID != "" {
		client, err := s.store.GetClient(ctx, clientID)
		if err != nil {
			return "", &OAuthError{Code: "invalid_client", Description: "unknown client_id", HTTPStatus: 400}
		}
		if slices.Contains(client.PostLogoutRedirectURIs, postLogoutRedirectURI) {
			return postLogoutRedirectURI, nil
		}
		return "", &OAuthError{Code: "invalid_request", Description: "post_logout_redirect_uri is not registered for client", HTTPStatus: 400}
	}

	clients, err := s.store.ListClients(ctx, "")
	if err != nil {
		return "", err
	}
	for _, c := range clients {
		if slices.Contains(c.PostLogoutRedirectURIs, postLogoutRedirectURI) {
			return postLogoutRedirectURI, nil
		}
	}
	return "", &OAuthError{Code: "invalid_request", Description: "post_logout_redirect_uri is not registered", HTTPStatus: 400}
}

// Introspect implements RFC 7662 token introspection for both JWT access tokens and opaque refresh tokens.
func (s *Service) Introspect(ctx context.Context, rawToken string) map[string]any {
	if rawToken == "" {
		return map[string]any{"active": false}
	}
	if strings.Count(rawToken, ".") == 2 {
		claims, err := s.VerifyAccessToken(ctx, rawToken)
		if err != nil {
			return map[string]any{"active": false}
		}
		out := map[string]any{"active": true}
		for k, v := range claims {
			out[k] = v
		}
		return out
	}

	rt, err := s.store.GetRefreshToken(ctx, hashOpaque(rawToken))
	if err != nil || rt.Revoked || time.Now().UTC().After(rt.ExpiresAt) {
		return map[string]any{"active": false}
	}
	return map[string]any{
		"active":     true,
		"token_type": "refresh_token",
		"sub":        rt.UserID,
		"tid":        rt.TenantID,
		"client_id":  rt.ClientID,
		"scope":      strings.Join(rt.Scopes, " "),
		"exp":        rt.ExpiresAt.Unix(),
		"iat":        rt.CreatedAt.Unix(),
	}
}

// Revoke implements RFC 7009 revocation for both opaque refresh tokens and JWT access tokens.
func (s *Service) Revoke(ctx context.Context, rawToken string) error {
	if rawToken == "" {
		return nil
	}
	if strings.Count(rawToken, ".") == 2 {
		claims, err := s.parseClaimsUnverified(rawToken)
		if err == nil {
			if jti, _ := claims["jti"].(string); jti != "" {
				exp := time.Now().UTC().Add(time.Hour)
				if f, ok := claims["exp"].(float64); ok {
					exp = time.Unix(int64(f), 0).UTC()
				}
				_ = s.store.RevokeJTI(ctx, jti, exp)
				s.audit.Record(ctx, domain.AuditEvent{
					TenantID:  fmt.Sprint(claims["tid"]),
					Category:  "authn",
					Action:    "oauth.token_revoked",
					ActorID:   fmt.Sprint(claims["sub"]),
					ActorType: "user",
					Resource:  jti,
					Outcome:   "success",
				})
			}
		}
		return nil
	}

	hash := hashOpaque(rawToken)
	if rt, err := s.store.GetRefreshToken(ctx, hash); err == nil {
		_ = s.store.RevokeRefreshToken(ctx, hash)
		s.audit.Record(ctx, domain.AuditEvent{
			TenantID:  rt.TenantID,
			Category:  "authn",
			Action:    "oauth.refresh_token_revoked",
			ActorID:   rt.UserID,
			ActorType: "user",
			Resource:  rt.ClientID,
			Outcome:   "success",
		})
	}
	return nil
}

// VerifyAccessToken validates signature, issuer, expiry, and revocation.
func (s *Service) VerifyAccessToken(ctx context.Context, rawToken string) (jwt.MapClaims, error) {
	parsed, err := jwt.Parse(rawToken, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		kid, _ := t.Header["kid"].(string)
		pub, ok := s.keys.PublicKey(kid)
		if !ok {
			return nil, errors.New("unknown signing key id")
		}
		return pub, nil
	}, jwt.WithIssuer(s.issuer), jwt.WithValidMethods([]string{"RS256"}))
	if err != nil || !parsed.Valid {
		return nil, domain.ErrUnauthorized
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return nil, domain.ErrUnauthorized
	}
	if jti, _ := claims["jti"].(string); jti != "" {
		revoked, err := s.store.IsJTIRevoked(ctx, jti)
		if err == nil && revoked {
			return nil, domain.ErrRevoked
		}
	}
	return claims, nil
}

// InspectToken returns a complete diagnostic breakdown for the Web UI token debugger.
func (s *Service) InspectToken(ctx context.Context, rawToken string) InspectReport {
	rawToken = strings.TrimSpace(strings.TrimPrefix(rawToken, "Bearer "))
	if rawToken == "" {
		return InspectReport{Valid: false, Error: "token is empty"}
	}
	if strings.Count(rawToken, ".") != 2 {
		// Check opaque refresh token.
		rt, err := s.store.GetRefreshToken(ctx, hashOpaque(rawToken))
		if err != nil {
			return InspectReport{Valid: false, TokenType: "unknown", Error: "not a JWT and not a known refresh token"}
		}
		expired := time.Now().UTC().After(rt.ExpiresAt)
		return InspectReport{
			Valid:     !rt.Revoked && !expired,
			TokenType: "refresh_token",
			Revoked:   rt.Revoked,
			Expired:   expired,
			Claims: map[string]any{
				"sub":       rt.UserID,
				"tid":       rt.TenantID,
				"client_id": rt.ClientID,
				"family_id": rt.FamilyID,
				"scope":     strings.Join(rt.Scopes, " "),
				"exp":       rt.ExpiresAt.Unix(),
			},
		}
	}

	parser := jwt.NewParser()
	unverified, _, parseErr := parser.ParseUnverified(rawToken, jwt.MapClaims{})
	rep := InspectReport{TokenType: "jwt"}
	if parseErr == nil {
		rep.Header = unverified.Header
		if mc, ok := unverified.Claims.(jwt.MapClaims); ok {
			rep.Claims = map[string]any(mc)
			if expVal, ok := mc["exp"].(float64); ok && time.Now().UTC().Unix() > int64(expVal) {
				rep.Expired = true
			}
			if jti, _ := mc["jti"].(string); jti != "" {
				if rev, err := s.store.IsJTIRevoked(ctx, jti); err == nil && rev {
					rep.Revoked = true
				}
			}
		}
	}

	if _, err := s.VerifyAccessToken(ctx, rawToken); err != nil {
		rep.Valid = false
		rep.Error = err.Error()
		return rep
	}
	rep.Valid = true
	return rep
}

func (s *Service) signJWT(claims jwt.MapClaims) (string, error) {
	sk := s.keys.Active()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = sk.KID
	return tok.SignedString(sk.PrivateKey)
}

func (s *Service) parseClaimsUnverified(raw string) (jwt.MapClaims, error) {
	tok, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	if err != nil {
		return nil, err
	}
	mc, ok := tok.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("invalid claims")
	}
	return mc, nil
}

func (s *Service) resolveUserRolesAndGroups(ctx context.Context, u domain.User) ([]string, []string) {
	roleSet := make(map[string]struct{})
	for _, r := range u.Roles {
		roleSet[r] = struct{}{}
	}
	groups := slices.Clone(u.Groups)
	slices.Sort(groups)
	for _, gID := range groups {
		if g, err := s.store.GetGroup(ctx, u.TenantID, gID); err == nil {
			for _, r := range g.Roles {
				roleSet[r] = struct{}{}
			}
		}
	}
	roles := make([]string, 0, len(roleSet))
	for r := range roleSet {
		roles = append(roles, r)
	}
	slices.Sort(roles)
	return roles, groups
}

func verifyPKCES256(verifier, challenge string) bool {
	if verifier == "" || challenge == "" {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return computed == challenge
}

func parseScopes(raw string) []string {
	parts := strings.Fields(raw)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func validateScopes(requested, allowed []string) error {
	if len(allowed) == 0 {
		return nil
	}
	for _, sc := range requested {
		if !slices.Contains(allowed, sc) {
			return &OAuthError{Code: "invalid_scope", Description: fmt.Sprintf("scope %q is not allowed for this client", sc), HTTPStatus: 400}
		}
	}
	return nil
}

func resolveAccessAudience(c domain.OAuthClient) any {
	if len(c.Audiences) == 1 {
		return c.Audiences[0]
	}
	if len(c.Audiences) > 1 {
		return c.Audiences
	}
	return c.ID
}

// ResolvePreferredUsername returns the user's explicit preferred_username,
// falling back to the email local-part when empty.
func ResolvePreferredUsername(u domain.User) string {
	if strings.TrimSpace(u.PreferredUsername) != "" {
		return u.PreferredUsername
	}
	if idx := strings.IndexByte(u.Email, '@'); idx > 0 {
		return u.Email[:idx]
	}
	return u.Email
}

// ResolveNameParts returns standard OIDC given_name and family_name values,
// falling back to splitting DisplayName when explicit fields are omitted.
func ResolveNameParts(u domain.User) (string, string) {
	given := strings.TrimSpace(u.GivenName)
	family := strings.TrimSpace(u.FamilyName)
	if given != "" && family != "" {
		return given, family
	}
	parts := strings.Fields(strings.TrimSpace(u.DisplayName))
	if given == "" && len(parts) > 0 {
		given = parts[0]
	}
	if family == "" && len(parts) > 1 {
		family = strings.Join(parts[1:], " ")
	}
	return given, family
}

func isReservedClaim(k string) bool {
	switch k {
	case "iss", "sub", "aud", "exp", "iat", "nbf", "jti", "tid", "client_id", "token_use":
		return true
	default:
		return false
	}
}

func randomToken(prefix string, numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

func hashOpaque(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
