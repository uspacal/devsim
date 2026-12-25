package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"iamsim/internal/audit"
	"iamsim/internal/authz"
	"iamsim/internal/domain"
	"iamsim/internal/mail"
	"iamsim/internal/oidc"
	"iamsim/internal/sim"
	"iamsim/internal/store"
	"iamsim/internal/ui"
)

// ServerConfig controls HTTP server behavior and simulator isolation.
type ServerConfig struct {
	SimMode            bool
	RelayURL           string
	PortalClientID     string
	PortalClientSecret string
}

// Server exposes OIDC/OAuth 2.0, IAM Admin/Authz REST API, embedded Web UI,
// and (when SimMode is true) simulator-only reset/scenario/mail/portal endpoints.
type Server struct {
	cfg        ServerConfig
	store      store.Store
	oidc       *oidc.Service
	authz      *authz.Engine
	audit      *audit.Logger
	sim        *sim.Manager
	mail       *mail.Service
	renderer   *ui.Renderer
	httpClient *http.Client
	mux        *http.ServeMux
}

func NewServer(
	cfg ServerConfig,
	s store.Store,
	oidcSvc *oidc.Service,
	authzEng *authz.Engine,
	aud *audit.Logger,
	simMgr *sim.Manager,
) (*Server, error) {
	rend, err := ui.NewRenderer()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.RelayURL) == "" {
		cfg.RelayURL = "http://localhost:8081"
	}
	cfg.RelayURL = strings.TrimRight(strings.TrimSpace(cfg.RelayURL), "/")
	if strings.TrimSpace(cfg.PortalClientID) == "" {
		cfg.PortalClientID = "sim-portal"
	}
	if strings.TrimSpace(cfg.PortalClientSecret) == "" {
		cfg.PortalClientSecret = "sim-portal-secret"
	}
	srv := &Server{
		cfg:        cfg,
		store:      s,
		oidc:       oidcSvc,
		authz:      authzEng,
		audit:      aud,
		sim:        simMgr,
		mail:       mail.NewService(),
		renderer:   rend,
		httpClient: &http.Client{Timeout: 8 * time.Second},
		mux:        http.NewServeMux(),
	}
	srv.registerRoutes()
	return srv, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Permissive local CORS so downstream SPAs on localhost:3000 / 5173 can integrate directly.
	origin := r.Header.Get("Origin")
	if origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Add("Vary", "Origin")
		w.Header().Add("Vary", "Access-Control-Request-Headers")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		reqHeaders := r.Header.Get("Access-Control-Request-Headers")
		if reqHeaders == "" {
			reqHeaders = "Authorization, Content-Type, Accept"
		}
		w.Header().Set("Access-Control-Allow-Headers", reqHeaders)
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	}
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	// UI
	s.mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ui", http.StatusFound)
	})
	s.mux.HandleFunc("GET /ui", s.handleConsole)
	s.mux.HandleFunc("GET /ui/callback", s.handleCallback)
	s.mux.Handle("GET /ui/static/", s.renderer.StaticHandler())

	// OIDC / OAuth 2.0
	s.mux.HandleFunc("GET /.well-known/openid-configuration", s.handleDiscovery)
	s.mux.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)
	s.mux.HandleFunc("GET /oauth/authorize", s.handleAuthorizeGet)
	s.mux.HandleFunc("POST /oauth/authorize", s.handleAuthorizePost)
	s.mux.HandleFunc("POST /oauth/token", s.handleToken)
	s.mux.HandleFunc("GET /oauth/userinfo", s.handleUserInfo)
	s.mux.HandleFunc("POST /oauth/userinfo", s.handleUserInfo)
	s.mux.HandleFunc("POST /oauth/introspect", s.handleIntrospect)
	s.mux.HandleFunc("POST /oauth/revoke", s.handleRevoke)
	s.mux.HandleFunc("GET /oauth/logout", s.handleLogout)
	s.mux.HandleFunc("POST /oauth/logout", s.handleLogout)

	// Core IAM REST API
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/users", s.handleListDirectoryUsers)
	s.mux.HandleFunc("POST /api/v1/mail/send", s.handleMailSendOutbound)
	s.mux.HandleFunc("POST /api/v1/authz/evaluate", s.handleAuthzEvaluate)
	s.mux.HandleFunc("POST /api/v1/tokens/inspect", s.handleTokenInspect)
	s.mux.HandleFunc("GET /api/v1/audit", s.handleListAudit)

	// Tenants
	s.mux.HandleFunc("GET /api/v1/tenants", s.handleListTenants)
	s.mux.HandleFunc("POST /api/v1/tenants", s.handleCreateTenant)
	s.mux.HandleFunc("GET /api/v1/tenants/{tenantID}", s.handleGetTenant)
	s.mux.HandleFunc("PUT /api/v1/tenants/{tenantID}", s.handleUpdateTenant)
	s.mux.HandleFunc("DELETE /api/v1/tenants/{tenantID}", s.handleDeleteTenant)

	// Users
	s.mux.HandleFunc("GET /api/v1/tenants/{tenantID}/users", s.handleListUsers)
	s.mux.HandleFunc("POST /api/v1/tenants/{tenantID}/users", s.handleCreateUser)
	s.mux.HandleFunc("GET /api/v1/tenants/{tenantID}/users/{userID}", s.handleGetUser)
	s.mux.HandleFunc("PUT /api/v1/tenants/{tenantID}/users/{userID}", s.handleUpdateUser)
	s.mux.HandleFunc("DELETE /api/v1/tenants/{tenantID}/users/{userID}", s.handleDeleteUser)

	// Groups
	s.mux.HandleFunc("GET /api/v1/tenants/{tenantID}/groups", s.handleListGroups)
	s.mux.HandleFunc("POST /api/v1/tenants/{tenantID}/groups", s.handleCreateGroup)
	s.mux.HandleFunc("GET /api/v1/tenants/{tenantID}/groups/{groupID}", s.handleGetGroup)
	s.mux.HandleFunc("PUT /api/v1/tenants/{tenantID}/groups/{groupID}", s.handleUpdateGroup)
	s.mux.HandleFunc("DELETE /api/v1/tenants/{tenantID}/groups/{groupID}", s.handleDeleteGroup)

	// Roles
	s.mux.HandleFunc("GET /api/v1/tenants/{tenantID}/roles", s.handleListRoles)
	s.mux.HandleFunc("POST /api/v1/tenants/{tenantID}/roles", s.handleCreateRole)
	s.mux.HandleFunc("GET /api/v1/tenants/{tenantID}/roles/{roleID}", s.handleGetRole)
	s.mux.HandleFunc("PUT /api/v1/tenants/{tenantID}/roles/{roleID}", s.handleUpdateRole)
	s.mux.HandleFunc("DELETE /api/v1/tenants/{tenantID}/roles/{roleID}", s.handleDeleteRole)

	// Policies
	s.mux.HandleFunc("GET /api/v1/tenants/{tenantID}/policies", s.handleListPolicies)
	s.mux.HandleFunc("POST /api/v1/tenants/{tenantID}/policies", s.handleCreatePolicy)
	s.mux.HandleFunc("GET /api/v1/tenants/{tenantID}/policies/{policyID}", s.handleGetPolicy)
	s.mux.HandleFunc("PUT /api/v1/tenants/{tenantID}/policies/{policyID}", s.handleUpdatePolicy)
	s.mux.HandleFunc("DELETE /api/v1/tenants/{tenantID}/policies/{policyID}", s.handleDeletePolicy)

	// OAuth Clients
	s.mux.HandleFunc("GET /api/v1/clients", s.handleListClients)
	s.mux.HandleFunc("POST /api/v1/clients", s.handleCreateClient)
	s.mux.HandleFunc("GET /api/v1/clients/{clientID}", s.handleGetClient)
	s.mux.HandleFunc("PUT /api/v1/clients/{clientID}", s.handleUpdateClient)
	s.mux.HandleFunc("DELETE /api/v1/clients/{clientID}", s.handleDeleteClient)

	// Simulator-only endpoints (strictly excluded when SimMode is false)
	if s.cfg.SimMode && s.sim != nil {
		s.mux.HandleFunc("GET /sim/scenarios", s.handleSimListScenarios)
		s.mux.HandleFunc("POST /sim/scenarios/{id}/load", s.handleSimLoadScenario)
		s.mux.HandleFunc("POST /sim/scenarios/upload", s.handleSimUploadScenario)
		s.mux.HandleFunc("POST /sim/scenarios/save", s.handleSimSaveScenario)
		s.mux.HandleFunc("POST /sim/reset", s.handleSimReset)
		s.mux.HandleFunc("POST /sim/keys/rotate", s.handleSimRotateKey)
		s.mux.HandleFunc("POST /sim/quick-token", s.handleSimQuickToken)

		// Relay status, Mail Simulator, and Customer Portal Simulator
		s.mux.HandleFunc("GET /sim/relay/status", s.handleSimRelayStatus)
		s.mux.HandleFunc("GET /sim/mail/mailboxes", s.handleSimListMailboxes)
		s.mux.HandleFunc("POST /sim/mail/mailboxes", s.handleSimAddMailbox)
		s.mux.HandleFunc("DELETE /sim/mail/mailboxes/{address}", s.handleSimDeleteMailbox)
		s.mux.HandleFunc("GET /sim/mail/messages", s.handleSimListMessages)
		s.mux.HandleFunc("POST /sim/mail/messages/{id}/read", s.handleSimMarkMessageRead)
		s.mux.HandleFunc("DELETE /sim/mail/messages/{id}", s.handleSimDeleteMessage)
		s.mux.HandleFunc("POST /sim/mail/send-inbound", s.handleSimSendInboundMail)
		s.mux.HandleFunc("GET /sim/portal/tickets", s.handleSimListPortalTickets)
		s.mux.HandleFunc("POST /sim/portal/tickets", s.handleSimSubmitPortalTicket)
	}
}

// --- UI Handlers ---

func (s *Server) handleConsole(w http.ResponseWriter, r *http.Request) {
	_ = s.renderer.RenderConsole(w, map[string]any{
		"SimMode":  s.cfg.SimMode,
		"Issuer":   s.oidc.Issuer(),
		"RelayURL": s.cfg.RelayURL,
	})
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	_ = s.renderer.RenderCallback(w, nil)
}

// --- OIDC / OAuth 2.0 Handlers ---

func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.oidc.DiscoveryDocument())
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.oidc.Keys().JWKS())
}

func (s *Server) handleAuthorizeGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	params, err := s.oidc.ValidateAuthorize(r.Context(), oidc.AuthorizeParams{
		ClientID:            q.Get("client_id"),
		RedirectURI:         q.Get("redirect_uri"),
		ResponseType:        q.Get("response_type"),
		Scope:               q.Get("scope"),
		State:               q.Get("state"),
		Nonce:               q.Get("nonce"),
		CodeChallenge:       q.Get("code_challenge"),
		CodeChallengeMethod: q.Get("code_challenge_method"),
		TenantHint:          q.Get("tenant_hint"),
	})
	if err != nil {
		writeOAuthError(w, err)
		return
	}
	s.renderAuthorizePage(w, r, params, "")
}

func (s *Server) handleAuthorizePost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	params, err := s.oidc.ValidateAuthorize(r.Context(), oidc.AuthorizeParams{
		ClientID:            r.FormValue("client_id"),
		RedirectURI:         r.FormValue("redirect_uri"),
		ResponseType:        r.FormValue("response_type"),
		Scope:               r.FormValue("scope"),
		State:               r.FormValue("state"),
		Nonce:               r.FormValue("nonce"),
		CodeChallenge:       r.FormValue("code_challenge"),
		CodeChallengeMethod: r.FormValue("code_challenge_method"),
		TenantHint:          r.FormValue("tenant_id"),
	})
	if err != nil {
		writeOAuthError(w, err)
		return
	}

	mode := r.FormValue("mode")
	tenantID := r.FormValue("tenant_id")
	var userID string

	switch mode {
	case "persona":
		// Simulator persona shortcut is strictly forbidden outside SimMode.
		if !s.cfg.SimMode {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":             "access_denied",
				"error_description": "persona login is disabled outside simulator mode",
			})
			return
		}
		userID = r.FormValue("user_id")
	case "password", "":
		u, authErr := s.oidc.AuthenticatePassword(r.Context(), tenantID, r.FormValue("email"), r.FormValue("password"))
		if authErr != nil {
			s.renderAuthorizePage(w, r, params, "Invalid email or password for selected tenant.")
			return
		}
		userID = u.ID
	default:
		s.renderAuthorizePage(w, r, params, "Unsupported login mode.")
		return
	}

	code, err := s.oidc.IssueAuthCode(r.Context(), params, tenantID, userID, nil, mode)
	if err != nil {
		s.renderAuthorizePage(w, r, params, err.Error())
		return
	}

	redirectURL, err := url.Parse(params.RedirectURI)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	rq := redirectURL.Query()
	rq.Set("code", code)
	if params.State != "" {
		rq.Set("state", params.State)
	}
	redirectURL.RawQuery = rq.Encode()
	http.Redirect(w, r, redirectURL.String(), http.StatusFound)
}

func (s *Server) renderAuthorizePage(w http.ResponseWriter, r *http.Request, params oidc.AuthorizeParams, errMsg string) {
	tenants, _ := s.store.ListTenants(r.Context())
	var personas []domain.User
	if s.cfg.SimMode {
		filterTenant := params.Client.TenantID
		if filterTenant == "" {
			filterTenant = params.TenantHint
		}
		personas, _ = s.store.ListUsers(r.Context(), filterTenant)
		if len(personas) == 0 && filterTenant != "" {
			personas, _ = s.store.ListUsers(r.Context(), "")
		}
	}
	_ = s.renderer.RenderAuthorize(w, map[string]any{
		"SimMode":             s.cfg.SimMode,
		"Client":              params.Client,
		"ClientID":            params.ClientID,
		"RedirectURI":         params.RedirectURI,
		"ResponseType":        params.ResponseType,
		"Scope":               params.Scope,
		"State":               params.State,
		"Nonce":               params.Nonce,
		"CodeChallenge":       params.CodeChallenge,
		"CodeChallengeMethod": params.CodeChallengeMethod,
		"TenantHint":          params.TenantHint,
		"Tenants":             tenants,
		"Personas":            personas,
		"Error":               errMsg,
	})
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	var req oidc.TokenRequest
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "application/json") {
		var body struct {
			GrantType    string `json:"grant_type"`
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
			Code         string `json:"code"`
			RedirectURI  string `json:"redirect_uri"`
			CodeVerifier string `json:"code_verifier"`
			RefreshToken string `json:"refresh_token"`
			Scope        string `json:"scope"`
		}
		if err := decodeJSON(r, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		req = oidc.TokenRequest{
			GrantType:    body.GrantType,
			ClientID:     body.ClientID,
			ClientSecret: body.ClientSecret,
			Code:         body.Code,
			RedirectURI:  body.RedirectURI,
			CodeVerifier: body.CodeVerifier,
			RefreshToken: body.RefreshToken,
			Scope:        body.Scope,
		}
	} else {
		if err := r.ParseForm(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		req = oidc.TokenRequest{
			GrantType:    r.FormValue("grant_type"),
			ClientID:     r.FormValue("client_id"),
			ClientSecret: r.FormValue("client_secret"),
			Code:         r.FormValue("code"),
			RedirectURI:  r.FormValue("redirect_uri"),
			CodeVerifier: r.FormValue("code_verifier"),
			RefreshToken: r.FormValue("refresh_token"),
			Scope:        r.FormValue("scope"),
		}
	}

	if basicID, basicSecret, ok := r.BasicAuth(); ok {
		if req.ClientID == "" {
			req.ClientID = basicID
		}
		if req.ClientSecret == "" {
			req.ClientSecret = basicSecret
		}
	}

	resp, err := s.oidc.ExchangeToken(r.Context(), req)
	if err != nil {
		writeOAuthError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	token := bearerToken(r)
	if token == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return
	}
	info, err := s.oidc.UserInfo(r.Context(), token)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	token := extractTokenParam(r)
	writeJSON(w, http.StatusOK, s.oidc.Introspect(r.Context(), token))
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	token := extractTokenParam(r)
	_ = s.oidc.Revoke(r.Context(), token)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	idTokenHint := r.FormValue("id_token_hint")
	clientID := r.FormValue("client_id")
	postLogoutURI := r.FormValue("post_logout_redirect_uri")
	state := r.FormValue("state")

	target, err := s.oidc.ValidatePostLogoutRedirect(r.Context(), idTokenHint, clientID, postLogoutURI)
	if err != nil {
		writeOAuthError(w, err)
		return
	}
	if target != "" {
		u, parseErr := url.Parse(target)
		if parseErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		if state != "" {
			q := u.Query()
			q.Set("state", state)
			u.RawQuery = q.Encode()
		}
		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<!doctype html><html><body style="font-family:system-ui;background:#0f141c;color:#e6edf6;padding:32px;"><h2>Signed out</h2><p>Session ended in IAM_sim.</p><a href="/ui" style="color:#4f8cff;">Return to Console</a></body></html>`))
}

// --- Core IAM REST API Handlers ---

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	payload := map[string]any{
		"status":   "ok",
		"sim_mode": s.cfg.SimMode,
		"issuer":   s.oidc.Issuer(),
	}
	if s.sim != nil {
		payload["scenario"] = s.sim.Active()
	}
	writeJSON(w, http.StatusOK, payload)
}

type directoryUser struct {
	Sub               string `json:"sub"`
	PreferredUsername string `json:"preferred_username"`
	Name              string `json:"name"`
	GivenName         string `json:"given_name"`
	FamilyName        string `json:"family_name"`
	Email             string `json:"email"`
}

// handleListDirectoryUsers returns the tenant-scoped employee directory for the
// authenticated Bearer access token's tid claim.
func (s *Server) handleListDirectoryUsers(w http.ResponseWriter, r *http.Request) {
	token := bearerToken(r)
	if token == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return
	}
	claims, err := s.oidc.VerifyAccessToken(r.Context(), token)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return
	}
	if tokenUse, _ := claims["token_use"].(string); tokenUse != "access" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return
	}
	tid, _ := claims["tid"].(string)
	if strings.TrimSpace(tid) == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return
	}

	users, err := s.store.ListUsers(r.Context(), tid)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	out := make([]directoryUser, 0, len(users))
	for _, u := range users {
		givenName, familyName := oidc.ResolveNameParts(u)
		out = append(out, directoryUser{
			Sub:               u.ID,
			PreferredUsername: oidc.ResolvePreferredUsername(u),
			Name:              u.DisplayName,
			GivenName:         givenName,
			FamilyName:        familyName,
			Email:             u.Email,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (s *Server) handleAuthzEvaluate(w http.ResponseWriter, r *http.Request) {
	var req authz.EvalRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	res, err := s.authz.Evaluate(r.Context(), req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTokenInspect(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	writeJSON(w, http.StatusOK, s.oidc.InspectToken(r.Context(), body.Token))
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	events, err := s.store.ListAudit(r.Context(), domain.AuditFilter{
		TenantID: q.Get("tenant_id"),
		Category: q.Get("category"),
		Outcome:  q.Get("outcome"),
		ActorID:  q.Get("actor_id"),
		Limit:    limit,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, events)
}

// Tenants CRUD
func (s *Server) handleListTenants(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListTenants(r.Context())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	var t domain.Tenant
	if err := decodeJSON(r, &t); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if err := s.store.CreateTenant(r.Context(), t); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, t.ID, "tenant.created", t.ID)
	created, _ := s.store.GetTenant(r.Context(), t.ID)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleGetTenant(w http.ResponseWriter, r *http.Request) {
	t, err := s.store.GetTenant(r.Context(), r.PathValue("tenantID"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) handleUpdateTenant(w http.ResponseWriter, r *http.Request) {
	var t domain.Tenant
	if err := decodeJSON(r, &t); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	t.ID = r.PathValue("tenantID")
	if err := s.store.UpdateTenant(r.Context(), t); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, t.ID, "tenant.updated", t.ID)
	updated, _ := s.store.GetTenant(r.Context(), t.ID)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteTenant(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("tenantID")
	if err := s.store.DeleteTenant(r.Context(), id); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, id, "tenant.deleted", id)
	w.WriteHeader(http.StatusNoContent)
}

// Users CRUD
type userWriteRequest struct {
	ID                string         `json:"id"`
	Email             string         `json:"email"`
	DisplayName       string         `json:"display_name"`
	GivenName         string         `json:"given_name,omitempty"`
	FamilyName        string         `json:"family_name,omitempty"`
	PreferredUsername string         `json:"preferred_username,omitempty"`
	Password          string         `json:"password,omitempty"`
	Status            string         `json:"status,omitempty"`
	EmailVerified     *bool          `json:"email_verified,omitempty"`
	Roles             []string       `json:"roles,omitempty"`
	Groups            []string       `json:"groups,omitempty"`
	Attributes        map[string]any `json:"attributes,omitempty"`
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListUsers(r.Context(), r.PathValue("tenantID"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	tid := r.PathValue("tenantID")
	var body userWriteRequest
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	u := domain.User{
		ID:                body.ID,
		TenantID:          tid,
		Email:             body.Email,
		DisplayName:       body.DisplayName,
		GivenName:         body.GivenName,
		FamilyName:        body.FamilyName,
		PreferredUsername: body.PreferredUsername,
		Status:            body.Status,
		EmailVerified:     true,
		Roles:             body.Roles,
		Groups:            body.Groups,
		Attributes:        body.Attributes,
	}
	if body.EmailVerified != nil {
		u.EmailVerified = *body.EmailVerified
	}
	if body.Password != "" {
		h, err := bcrypt.GenerateFromPassword([]byte(body.Password), bcrypt.DefaultCost)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "password hashing failed"})
			return
		}
		u.PasswordHash = string(h)
	}
	if err := s.store.CreateUser(r.Context(), u); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, tid, "user.created", u.ID)
	created, _ := s.store.GetUser(r.Context(), tid, u.ID)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.GetUser(r.Context(), r.PathValue("tenantID"), r.PathValue("userID"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	tid := r.PathValue("tenantID")
	uid := r.PathValue("userID")
	var body userWriteRequest
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	u := domain.User{
		ID:                uid,
		TenantID:          tid,
		Email:             body.Email,
		DisplayName:       body.DisplayName,
		GivenName:         body.GivenName,
		FamilyName:        body.FamilyName,
		PreferredUsername: body.PreferredUsername,
		Status:            body.Status,
		EmailVerified:     true,
		Roles:             body.Roles,
		Groups:            body.Groups,
		Attributes:        body.Attributes,
	}
	if body.EmailVerified != nil {
		u.EmailVerified = *body.EmailVerified
	}
	if body.Password != "" {
		h, err := bcrypt.GenerateFromPassword([]byte(body.Password), bcrypt.DefaultCost)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "password hashing failed"})
			return
		}
		u.PasswordHash = string(h)
	}
	if err := s.store.UpdateUser(r.Context(), u); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, tid, "user.updated", uid)
	updated, _ := s.store.GetUser(r.Context(), tid, uid)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	tid := r.PathValue("tenantID")
	uid := r.PathValue("userID")
	if err := s.store.DeleteUser(r.Context(), tid, uid); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, tid, "user.deleted", uid)
	w.WriteHeader(http.StatusNoContent)
}

// Groups CRUD
func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListGroups(r.Context(), r.PathValue("tenantID"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	tid := r.PathValue("tenantID")
	var g domain.Group
	if err := decodeJSON(r, &g); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	g.TenantID = tid
	if err := s.store.CreateGroup(r.Context(), g); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, tid, "group.created", g.ID)
	created, _ := s.store.GetGroup(r.Context(), tid, g.ID)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleGetGroup(w http.ResponseWriter, r *http.Request) {
	g, err := s.store.GetGroup(r.Context(), r.PathValue("tenantID"), r.PathValue("groupID"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	tid := r.PathValue("tenantID")
	gid := r.PathValue("groupID")
	var g domain.Group
	if err := decodeJSON(r, &g); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	g.TenantID = tid
	g.ID = gid
	if err := s.store.UpdateGroup(r.Context(), g); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, tid, "group.updated", gid)
	updated, _ := s.store.GetGroup(r.Context(), tid, gid)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	tid := r.PathValue("tenantID")
	gid := r.PathValue("groupID")
	if err := s.store.DeleteGroup(r.Context(), tid, gid); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, tid, "group.deleted", gid)
	w.WriteHeader(http.StatusNoContent)
}

// Roles CRUD
func (s *Server) handleListRoles(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListRoles(r.Context(), r.PathValue("tenantID"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCreateRole(w http.ResponseWriter, r *http.Request) {
	tid := r.PathValue("tenantID")
	var role domain.Role
	if err := decodeJSON(r, &role); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	role.TenantID = tid
	if err := s.store.CreateRole(r.Context(), role); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, tid, "role.created", role.ID)
	created, _ := s.store.GetRole(r.Context(), tid, role.ID)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleGetRole(w http.ResponseWriter, r *http.Request) {
	role, err := s.store.GetRole(r.Context(), r.PathValue("tenantID"), r.PathValue("roleID"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, role)
}

func (s *Server) handleUpdateRole(w http.ResponseWriter, r *http.Request) {
	tid := r.PathValue("tenantID")
	rid := r.PathValue("roleID")
	var role domain.Role
	if err := decodeJSON(r, &role); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	role.TenantID = tid
	role.ID = rid
	if err := s.store.UpdateRole(r.Context(), role); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, tid, "role.updated", rid)
	updated, _ := s.store.GetRole(r.Context(), tid, rid)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteRole(w http.ResponseWriter, r *http.Request) {
	tid := r.PathValue("tenantID")
	rid := r.PathValue("roleID")
	if err := s.store.DeleteRole(r.Context(), tid, rid); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, tid, "role.deleted", rid)
	w.WriteHeader(http.StatusNoContent)
}

// Policies CRUD
func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListPolicies(r.Context(), r.PathValue("tenantID"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	tid := r.PathValue("tenantID")
	var p domain.Policy
	if err := decodeJSON(r, &p); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	p.TenantID = tid
	if err := s.store.CreatePolicy(r.Context(), p); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, tid, "policy.created", p.ID)
	created, _ := s.store.GetPolicy(r.Context(), tid, p.ID)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	p, err := s.store.GetPolicy(r.Context(), r.PathValue("tenantID"), r.PathValue("policyID"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	tid := r.PathValue("tenantID")
	pid := r.PathValue("policyID")
	var p domain.Policy
	if err := decodeJSON(r, &p); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	p.TenantID = tid
	p.ID = pid
	if err := s.store.UpdatePolicy(r.Context(), p); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, tid, "policy.updated", pid)
	updated, _ := s.store.GetPolicy(r.Context(), tid, pid)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	tid := r.PathValue("tenantID")
	pid := r.PathValue("policyID")
	if err := s.store.DeletePolicy(r.Context(), tid, pid); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, tid, "policy.deleted", pid)
	w.WriteHeader(http.StatusNoContent)
}

// OAuth Clients CRUD
type clientWriteRequest struct {
	ID                     string         `json:"id"`
	TenantID               string         `json:"tenant_id,omitempty"`
	Name                   string         `json:"name"`
	Type                   string         `json:"type"`
	Secret                 string         `json:"secret,omitempty"`
	Subject                string         `json:"subject,omitempty"`
	RedirectURIs           []string       `json:"redirect_uris,omitempty"`
	PostLogoutRedirectURIs []string       `json:"post_logout_redirect_uris,omitempty"`
	Audiences              []string       `json:"audiences,omitempty"`
	GrantTypes             []string       `json:"grant_types"`
	AllowedScopes          []string       `json:"allowed_scopes"`
	Roles                  []string       `json:"roles,omitempty"`
	Attributes             map[string]any `json:"attributes,omitempty"`
	AccessTokenTTLSec      int            `json:"access_token_ttl_seconds,omitempty"`
	RefreshTokenTTLSec     int            `json:"refresh_token_ttl_seconds,omitempty"`
}

func (s *Server) handleListClients(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListClients(r.Context(), r.URL.Query().Get("tenant_id"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCreateClient(w http.ResponseWriter, r *http.Request) {
	var body clientWriteRequest
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	c := domain.OAuthClient{
		ID:                     body.ID,
		TenantID:               body.TenantID,
		Name:                   body.Name,
		Type:                   body.Type,
		Subject:                body.Subject,
		RedirectURIs:           body.RedirectURIs,
		PostLogoutRedirectURIs: body.PostLogoutRedirectURIs,
		Audiences:              body.Audiences,
		GrantTypes:             body.GrantTypes,
		AllowedScopes:          body.AllowedScopes,
		Roles:                  body.Roles,
		Attributes:             body.Attributes,
		AccessTokenTTL:         time.Duration(body.AccessTokenTTLSec) * time.Second,
		RefreshTokenTTL:        time.Duration(body.RefreshTokenTTLSec) * time.Second,
	}
	if body.Secret != "" {
		h, err := bcrypt.GenerateFromPassword([]byte(body.Secret), bcrypt.DefaultCost)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "secret hashing failed"})
			return
		}
		c.SecretHash = string(h)
	}
	if err := s.store.CreateClient(r.Context(), c); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, c.TenantID, "client.created", c.ID)
	created, _ := s.store.GetClient(r.Context(), c.ID)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleGetClient(w http.ResponseWriter, r *http.Request) {
	c, err := s.store.GetClient(r.Context(), r.PathValue("clientID"))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleUpdateClient(w http.ResponseWriter, r *http.Request) {
	cid := r.PathValue("clientID")
	var body clientWriteRequest
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	c := domain.OAuthClient{
		ID:                     cid,
		TenantID:               body.TenantID,
		Name:                   body.Name,
		Type:                   body.Type,
		Subject:                body.Subject,
		RedirectURIs:           body.RedirectURIs,
		PostLogoutRedirectURIs: body.PostLogoutRedirectURIs,
		Audiences:              body.Audiences,
		GrantTypes:             body.GrantTypes,
		AllowedScopes:          body.AllowedScopes,
		Roles:                  body.Roles,
		Attributes:             body.Attributes,
		AccessTokenTTL:         time.Duration(body.AccessTokenTTLSec) * time.Second,
		RefreshTokenTTL:        time.Duration(body.RefreshTokenTTLSec) * time.Second,
	}
	if body.Secret != "" {
		h, err := bcrypt.GenerateFromPassword([]byte(body.Secret), bcrypt.DefaultCost)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "secret hashing failed"})
			return
		}
		c.SecretHash = string(h)
	}
	if err := s.store.UpdateClient(r.Context(), c); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, c.TenantID, "client.updated", cid)
	updated, _ := s.store.GetClient(r.Context(), cid)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteClient(w http.ResponseWriter, r *http.Request) {
	cid := r.PathValue("clientID")
	if err := s.store.DeleteClient(r.Context(), cid); err != nil {
		writeDomainError(w, err)
		return
	}
	s.recordAdmin(r, "", "client.deleted", cid)
	w.WriteHeader(http.StatusNoContent)
}

// --- Simulator-only Handlers (/sim/*) ---

func (s *Server) handleSimListScenarios(w http.ResponseWriter, r *http.Request) {
	list, err := s.sim.ListScenarios()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active":    s.sim.Active(),
		"scenarios": list,
	})
}

func (s *Server) handleSimLoadScenario(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sum, err := s.sim.LoadByID(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleSimUploadScenario(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read body"})
		return
	}
	sum, err := s.sim.LoadRaw(r.Context(), raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleSimReset(w http.ResponseWriter, r *http.Request) {
	sum, err := s.sim.Reset(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.mail.Reset()
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleSimSaveScenario(w http.ResponseWriter, r *http.Request) {
	sum, err := s.sim.SaveActive(r.Context(), s.store)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleSimRotateKey(w http.ResponseWriter, r *http.Request) {
	sk, err := s.oidc.Keys().Rotate()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.audit.Record(r.Context(), domain.AuditEvent{
		Category:  "sim",
		Action:    "sim.jwks_rotated",
		ActorID:   "simulator",
		ActorType: "system",
		Resource:  sk.KID,
		Outcome:   "success",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"active_kid": sk.KID,
		"total_keys": len(s.oidc.Keys().JWKS().Keys),
	})
}

func (s *Server) handleSimQuickToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID     string         `json:"tenant_id"`
		UserID       string         `json:"user_id"`
		ClientID     string         `json:"client_id"`
		Scope        string         `json:"scope"`
		CustomClaims map[string]any `json:"custom_claims,omitempty"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	resp, err := s.oidc.MintTokensForUser(r.Context(), body.ClientID, body.TenantID, body.UserID, body.Scope, body.CustomClaims)
	if err != nil {
		writeOAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- Mail Simulator & Customer Portal Handlers ---

// handleMailSendOutbound accepts outbound email from Relay (POST /api/v1/mail/send).
// Authenticated with a standard OAuth 2.0 Bearer access token carrying the "mail:send" scope.
func (s *Server) handleMailSendOutbound(w http.ResponseWriter, r *http.Request) {
	token := bearerToken(r)
	if token == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return
	}
	claims, err := s.oidc.VerifyAccessToken(r.Context(), token)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return
	}
	if tokenUse, _ := claims["token_use"].(string); tokenUse != "access" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return
	}
	scopeStr, _ := claims["scope"].(string)
	if !slices.Contains(strings.Fields(scopeStr), "mail:send") {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":             "insufficient_scope",
			"error_description": "token requires mail:send scope",
		})
		return
	}

	var req mail.OutboundRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	resp, err := s.mail.AcceptOutbound(req)
	if err != nil {
		if errors.Is(err, mail.ErrInvalidInput) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "from.address and at least one valid recipient in to are required"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	tid, _ := claims["tid"].(string)
	sub, _ := claims["sub"].(string)
	s.audit.Record(r.Context(), domain.AuditEvent{
		TenantID:  tid,
		Category:  "sim",
		Action:    "mail.outbound_accepted",
		ActorID:   sub,
		ActorType: "client",
		Resource:  resp.ProviderMessageID,
		Outcome:   "success",
		Details: map[string]any{
			"from":    req.From.Address,
			"subject": req.Subject,
			"to":      len(req.To),
		},
	})
	writeJSON(w, http.StatusAccepted, resp)
}

func (s *Server) handleSimRelayStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
	defer cancel()

	probeClient := &http.Client{Timeout: 1500 * time.Millisecond}
	candidates := []string{s.cfg.RelayURL + "/health", s.cfg.RelayURL + "/api/v1/health"}

	var lastErr string
	var statusCode int
	for _, target := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		resp, err := probeClient.Do(req)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		statusCode = resp.StatusCode
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if statusCode < 500 {
			writeJSON(w, http.StatusOK, map[string]any{
				"reachable":   true,
				"url":         s.cfg.RelayURL,
				"status_code": statusCode,
			})
			return
		}
		lastErr = "HTTP " + strconv.Itoa(statusCode)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"reachable":   false,
		"url":         s.cfg.RelayURL,
		"status_code": statusCode,
		"error":       lastErr,
	})
}

func (s *Server) handleSimListMailboxes(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"mailboxes": s.mail.ListMailboxes(),
	})
}

func (s *Server) handleSimAddMailbox(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Address string `json:"address"`
		Name    string `json:"name"`
		Kind    string `json:"kind"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	mb, err := s.mail.AddMailbox(body.Address, body.Name, body.Kind)
	if err != nil {
		switch {
		case errors.Is(err, mail.ErrConflict):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "mailbox already exists"})
		case errors.Is(err, mail.ErrInvalidInput):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid email address and kind (customer|support) required"})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		}
		return
	}
	writeJSON(w, http.StatusCreated, mb)
}

func (s *Server) handleSimDeleteMailbox(w http.ResponseWriter, r *http.Request) {
	addr := r.PathValue("address")
	if err := s.mail.DeleteMailbox(addr); err != nil {
		if errors.Is(err, mail.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "mailbox not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSimListMessages(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	writeJSON(w, http.StatusOK, map[string]any{
		"messages": s.mail.ListMessages(q.Get("mailbox"), q.Get("folder")),
	})
}

func (s *Server) handleSimMarkMessageRead(w http.ResponseWriter, r *http.Request) {
	if err := s.mail.MarkRead(r.PathValue("id")); err != nil {
		if errors.Is(err, mail.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSimDeleteMessage(w http.ResponseWriter, r *http.Request) {
	if err := s.mail.DeleteMessage(r.PathValue("id")); err != nil {
		if errors.Is(err, mail.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSimSendInboundMail(w http.ResponseWriter, r *http.Request) {
	var body struct {
		FromAddress    string            `json:"from_address"`
		FromName       string            `json:"from_name"`
		To             []mail.Address    `json:"to"`
		Cc             []mail.Address    `json:"cc"`
		Subject        string            `json:"subject"`
		TextBody       string            `json:"text_body"`
		HTMLBody       string            `json:"html_body"`
		InReplyTo      string            `json:"in_reply_to"`
		References     []string          `json:"references"`
		Headers        map[string]string `json:"headers"`
		StripThreading bool              `json:"strip_threading"`
		AutoReply      bool              `json:"auto_reply"`
		WebhookURL     string            `json:"webhook_url"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	fromAddr := mail.NormalizeAddress(body.FromAddress)
	if fromAddr == "" || !strings.Contains(fromAddr, "@") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid from_address is required"})
		return
	}
	if len(body.To) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least one recipient in to is required"})
		return
	}

	fromName := strings.TrimSpace(body.FromName)
	if fromName == "" {
		if mb, ok := s.mail.GetMailbox(fromAddr); ok {
			fromName = mb.Name
		}
	}

	toList := make([]mail.Address, 0, len(body.To))
	for _, rcpt := range body.To {
		addr := strings.TrimSpace(rcpt.Address)
		if addr == "" {
			continue
		}
		if body.StripThreading {
			addr = mail.BaseAddress(addr)
		}
		name := strings.TrimSpace(rcpt.Name)
		if name == "" {
			if mb, ok := s.mail.GetMailbox(addr); ok {
				name = mb.Name
			}
		}
		toList = append(toList, mail.Address{Name: name, Address: addr})
	}
	if len(toList) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid recipient in to is required"})
		return
	}

	ccList := body.Cc
	if ccList == nil {
		ccList = []mail.Address{}
	}

	inReplyTo := strings.TrimSpace(body.InReplyTo)
	refs := body.References
	if refs == nil {
		refs = []string{}
	}
	if body.StripThreading {
		inReplyTo = ""
		refs = []string{}
	}

	headers := make(map[string]string)
	for k, v := range body.Headers {
		headers[k] = v
	}
	if body.AutoReply {
		headers["Auto-Submitted"] = "auto-replied"
	}

	now := time.Now().UTC()
	payload := mail.InboundPayload{
		MessageID:  mail.GenerateMessageID(fromAddr),
		InReplyTo:  inReplyTo,
		References: refs,
		From:       mail.Address{Name: fromName, Address: fromAddr},
		To:         toList,
		Cc:         ccList,
		Subject:    body.Subject,
		TextBody:   body.TextBody,
		HTMLBody:   body.HTMLBody,
		Headers:    headers,
		ReceivedAt: now,
	}

	targetURL := strings.TrimSpace(body.WebhookURL)
	if targetURL == "" {
		targetURL = s.cfg.RelayURL + "/api/v1/inbound/email"
	}

	delivery := s.postToRelayWithClientToken(r.Context(), "mail:inbound", targetURL, payload)
	saved := s.mail.RecordInbound(payload, delivery)

	outcome := "success"
	if !delivery.OK {
		outcome = "failure"
	}
	s.audit.Record(r.Context(), domain.AuditEvent{
		Category:  "sim",
		Action:    "mail.inbound_sent",
		ActorID:   fromAddr,
		ActorType: "system",
		Resource:  targetURL,
		Outcome:   outcome,
		Details: map[string]any{
			"message_id":  payload.MessageID,
			"status_code": delivery.StatusCode,
			"error":       delivery.Error,
		},
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"message":  saved,
		"delivery": delivery,
	})
}

func (s *Server) handleSimListPortalTickets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"tickets": s.mail.ListPortalTickets(),
	})
}

func (s *Server) handleSimSubmitPortalTicket(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Title         string   `json:"title"`
		Description   string   `json:"description"`
		Priority      string   `json:"priority"`
		QueueSlug     string   `json:"queue_slug"`
		CustomerName  string   `json:"customer_name"`
		CustomerEmail string   `json:"customer_email"`
		Tags          []string `json:"tags"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	body.Title = strings.TrimSpace(body.Title)
	body.CustomerEmail = mail.NormalizeAddress(body.CustomerEmail)
	body.CustomerName = strings.TrimSpace(body.CustomerName)
	body.QueueSlug = strings.TrimSpace(body.QueueSlug)
	body.Priority = strings.TrimSpace(body.Priority)
	if body.Title == "" || body.CustomerEmail == "" || !strings.Contains(body.CustomerEmail, "@") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "title and valid customer_email are required"})
		return
	}
	if body.Priority == "" {
		body.Priority = "normal"
	}
	if body.QueueSlug == "" {
		body.QueueSlug = "general"
	}
	if body.Tags == nil {
		body.Tags = []string{}
	}
	if body.CustomerName == "" {
		if mb, ok := s.mail.GetMailbox(body.CustomerEmail); ok {
			body.CustomerName = mb.Name
		} else {
			body.CustomerName = body.CustomerEmail
		}
	}

	targetURL := s.cfg.RelayURL + "/api/v1/intake/tickets"
	delivery := s.postToRelayWithClientToken(r.Context(), "tickets:intake", targetURL, body)

	hruid := extractHRUID(delivery.ResponseBody)
	rec := s.mail.RecordPortalTicket(mail.PortalTicketRecord{
		HRUID:         hruid,
		Title:         body.Title,
		Description:   body.Description,
		Priority:      body.Priority,
		QueueSlug:     body.QueueSlug,
		CustomerName:  body.CustomerName,
		CustomerEmail: body.CustomerEmail,
		Tags:          body.Tags,
		StatusCode:    delivery.StatusCode,
		OK:            delivery.OK,
		Error:         delivery.Error,
		ResponseBody:  delivery.ResponseBody,
	})

	outcome := "success"
	if !delivery.OK {
		outcome = "failure"
	}
	s.audit.Record(r.Context(), domain.AuditEvent{
		Category:  "sim",
		Action:    "portal.ticket_submitted",
		ActorID:   body.CustomerEmail,
		ActorType: "system",
		Resource:  targetURL,
		Outcome:   outcome,
		Details: map[string]any{
			"hruid":       hruid,
			"queue_slug":  body.QueueSlug,
			"priority":    body.Priority,
			"status_code": delivery.StatusCode,
			"error":       delivery.Error,
		},
	})

	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) postToRelayWithClientToken(ctx context.Context, scope, targetURL string, payload any) mail.DeliveryStatus {
	now := time.Now().UTC()
	tok, err := s.oidc.ExchangeToken(ctx, oidc.TokenRequest{
		GrantType:    "client_credentials",
		ClientID:     s.cfg.PortalClientID,
		ClientSecret: s.cfg.PortalClientSecret,
		Scope:        scope,
	})
	if err != nil {
		return mail.DeliveryStatus{
			TargetURL:   targetURL,
			OK:          false,
			Error:       "failed to mint client_credentials token (" + s.cfg.PortalClientID + "): " + err.Error(),
			DeliveredAt: now,
		}
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return mail.DeliveryStatus{
			TargetURL:   targetURL,
			OK:          false,
			Error:       "marshal payload: " + err.Error(),
			DeliveredAt: now,
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(raw))
	if err != nil {
		return mail.DeliveryStatus{
			TargetURL:   targetURL,
			OK:          false,
			Error:       "invalid target URL: " + err.Error(),
			DeliveredAt: now,
		}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return mail.DeliveryStatus{
			TargetURL:   targetURL,
			OK:          false,
			Error:       err.Error(),
			DeliveredAt: now,
		}
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	respStr := strings.TrimSpace(string(respBytes))
	ok := resp.StatusCode >= 200 && resp.StatusCode < 300
	errMsg := ""
	if !ok {
		errMsg = "HTTP " + strconv.Itoa(resp.StatusCode)
		if respStr != "" {
			errMsg += ": " + respStr
		}
	}
	return mail.DeliveryStatus{
		TargetURL:    targetURL,
		StatusCode:   resp.StatusCode,
		OK:           ok,
		ResponseBody: respStr,
		Error:        errMsg,
		DeliveredAt:  now,
	}
}

func extractHRUID(raw string) string {
	if raw == "" {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return ""
	}
	if v, ok := m["hruid"].(string); ok && v != "" {
		return v
	}
	for _, key := range []string{"ticket", "data"} {
		if sub, ok := m[key].(map[string]any); ok {
			if v, ok := sub["hruid"].(string); ok && v != "" {
				return v
			}
		}
	}
	return ""
}

// --- Helpers ---

func (s *Server) recordAdmin(r *http.Request, tenantID, action, resource string) {
	s.audit.Record(r.Context(), domain.AuditEvent{
		TenantID:  tenantID,
		Category:  "admin",
		Action:    action,
		ActorID:   "admin-api",
		ActorType: "admin",
		Resource:  resource,
		Outcome:   "success",
	})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 2<<20))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOAuthError(w http.ResponseWriter, err error) {
	var oe *oidc.OAuthError
	if errors.As(err, &oe) {
		status := oe.HTTPStatus
		if status == 0 {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, oe)
		return
	}
	writeJSON(w, http.StatusInternalServerError, map[string]string{
		"error":             "server_error",
		"error_description": "internal error",
	})
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	case errors.Is(err, domain.ErrConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "already exists"})
	case errors.Is(err, domain.ErrInvalidInput):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid input"})
	case errors.Is(err, domain.ErrUnauthorized):
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
	case errors.Is(err, domain.ErrForbidden):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	}
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	return ""
}

func extractTokenParam(r *http.Request) string {
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "application/json") {
		var body struct {
			Token string `json:"token"`
		}
		if err := decodeJSON(r, &body); err == nil {
			return body.Token
		}
		return ""
	}
	_ = r.ParseForm()
	return r.FormValue("token")
}
