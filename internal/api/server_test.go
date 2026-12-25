package api_test

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"iamsim/internal/api"
	"iamsim/internal/audit"
	"iamsim/internal/authz"
	"iamsim/internal/oidc"
	"iamsim/internal/sim"
	"iamsim/internal/store/memory"
)

func newTestServer(t *testing.T, simMode bool) *httptest.Server {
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
	var srv *api.Server
	var ts *httptest.Server
	// Create test server first so we know its real URL for OIDC issuer.
	ts = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.ServeHTTP(w, r)
	}))
	ts.Start()
	t.Cleanup(ts.Close)

	oidcSvc := oidc.NewService(ts.URL, s, km, aud)
	authzEng := authz.NewEngine(s, aud)
	var simPtr *sim.Manager
	if simMode {
		simPtr = mgr
	}
	srv, err = api.NewServer(api.ServerConfig{SimMode: simMode}, s, oidcSvc, authzEng, aud, simPtr)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return ts
}

func TestEndToEndOIDCFlowAndDownstreamJWKSVerification(t *testing.T) {
	ts := newTestServer(t, true)
	httpClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Fetch OIDC discovery.
	resp, err := httpClient.Get(ts.URL + "/.well-known/openid-configuration")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("discovery failed: resp=%v err=%v", resp, err)
	}
	var disco map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&disco)
	resp.Body.Close()
	if disco["issuer"] != ts.URL {
		t.Fatalf("issuer mismatch: %v != %v", disco["issuer"], ts.URL)
	}

	// 2. Submit persona login to /oauth/authorize with PKCE S256.
	verifier := "downstream-app-pkce-verifier-000111222333"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	form := url.Values{
		"mode":                  {"persona"},
		"client_id":             {"demo-spa"},
		"redirect_uri":          {"http://localhost:8080/ui/callback"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email offline_access"},
		"state":                 {"xyz"},
		"nonce":                 {"n123"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"tenant_id":             {"acme"},
		"user_id":               {"usr_alice"},
	}
	resp, err = httpClient.PostForm(ts.URL+"/oauth/authorize", form)
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize post expected 302, got %v err=%v", resp.StatusCode, err)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	resp.Body.Close()
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "xyz" {
		t.Fatalf("unexpected callback redirect: %s", loc)
	}

	// 3. Exchange code at /oauth/token.
	tokResp, err := httpClient.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"demo-spa"},
		"code":          {code},
		"redirect_uri":  {"http://localhost:8080/ui/callback"},
		"code_verifier": {verifier},
	})
	if err != nil || tokResp.StatusCode != 200 {
		t.Fatalf("token exchange failed: %v err=%v", tokResp.StatusCode, err)
	}
	var tok struct {
		AccessToken  string `json:"access_token"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tok)
	tokResp.Body.Close()

	// 4. Verify JWT signature independently using ONLY /.well-known/jwks.json (just like a downstream API!).
	jwksResp, err := httpClient.Get(ts.URL + "/.well-known/jwks.json")
	if err != nil || jwksResp.StatusCode != 200 {
		t.Fatalf("jwks fetch failed: %v", err)
	}
	var jwks oidc.JWKS
	_ = json.NewDecoder(jwksResp.Body).Decode(&jwks)
	jwksResp.Body.Close()

	parsed, err := jwt.Parse(tok.AccessToken, func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		for _, k := range jwks.Keys {
			if k.KID == kid {
				nb, _ := base64.RawURLEncoding.DecodeString(k.N)
				eb, _ := base64.RawURLEncoding.DecodeString(k.E)
				return &rsa.PublicKey{
					N: new(big.Int).SetBytes(nb),
					E: int(new(big.Int).SetBytes(eb).Int64()),
				}, nil
			}
		}
		return nil, jwt.ErrTokenSignatureInvalid
	}, jwt.WithIssuer(ts.URL))
	if err != nil || !parsed.Valid {
		t.Fatalf("downstream JWKS verification failed: %v", err)
	}
	claims := parsed.Claims.(jwt.MapClaims)
	if claims["sub"] != "usr_alice" || claims["tid"] != "acme" {
		t.Fatalf("unexpected access token claims: %+v", claims)
	}
}

func TestAuthzEvaluateCRUDAndSimReset(t *testing.T) {
	ts := newTestServer(t, true)

	// Evaluate policy via REST API.
	reqBody := `{"tenant_id":"acme","subject_id":"usr_dave","action":"deployments:create","resource":"env:prod/api"}`
	resp, err := http.Post(ts.URL+"/api/v1/authz/evaluate", "application/json", strings.NewReader(reqBody))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("evaluate failed: %v err=%v", resp, err)
	}
	var evalRes authz.EvalResult
	_ = json.NewDecoder(resp.Body).Decode(&evalRes)
	resp.Body.Close()
	if evalRes.Allowed {
		t.Fatalf("expected contractor prod deployment denied")
	}

	// Create a temporary user via CRUD, verify it exists, then reset scenario and confirm gone.
	createBody := bytes.NewBufferString(`{"id":"usr_temp","email":"temp@acme.test","display_name":"Temp User","roles":["viewer"]}`)
	resp, err = http.Post(ts.URL+"/api/v1/tenants/acme/users", "application/json", createBody)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create user expected 201, got %v err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()

	resp, err = http.Post(ts.URL+"/sim/reset", "application/json", nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("sim reset failed: %v err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()

	resp, err = http.Get(ts.URL + "/api/v1/tenants/acme/users/usr_temp")
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected temp user gone after reset, got status=%d err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()
}

func TestStrictModeDisablesSimulatorEndpointsAndPersonaBypass(t *testing.T) {
	ts := newTestServer(t, false)

	// /sim/reset and /sim/scenarios/save must not exist in strict mode.
	resp, err := http.Post(ts.URL+"/sim/reset", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for /sim/reset in strict mode, got %d err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()

	resp, err = http.Post(ts.URL+"/sim/scenarios/save", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for /sim/scenarios/save in strict mode, got %d err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()

	for _, simPath := range []string{"/sim/mail/mailboxes", "/sim/portal/tickets", "/sim/relay/status"} {
		r, rErr := http.Get(ts.URL + simPath)
		if rErr != nil || r.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for %s in strict mode, got %v err=%v", simPath, r, rErr)
		}
		r.Body.Close()
	}

	// Persona bypass on /oauth/authorize must return 403 in strict mode.
	sum := sha256.Sum256([]byte("strict-verifier-123"))
	form := url.Values{
		"mode":                  {"persona"},
		"client_id":             {"demo-spa"},
		"redirect_uri":          {"http://localhost:8080/ui/callback"},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
		"tenant_id":             {"acme"},
		"user_id":               {"usr_alice"},
	}
	resp, err = http.PostForm(ts.URL+"/oauth/authorize", form)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for persona login in strict mode, got %d err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()
}

func TestTicketSystemOIDCContract(t *testing.T) {
	ts := newTestServer(t, true)
	httpClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Switch to ticket-system scenario.
	resp, err := httpClient.Post(ts.URL+"/sim/scenarios/ticket-system/load", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("load ticket-system scenario failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// 1. Check discovery advertises end_session_endpoint + CORS for http://localhost:5173.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/.well-known/openid-configuration", nil)
	req.Header.Set("Origin", "http://localhost:5173")
	resp, err = httpClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("discovery failed: %v", err)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
		t.Fatalf("expected CORS header for http://localhost:5173, got %q", got)
	}
	var disco map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&disco)
	resp.Body.Close()
	if disco["end_session_endpoint"] != ts.URL+"/oauth/logout" {
		t.Fatalf("expected end_session_endpoint=%s/oauth/logout, got %v", ts.URL, disco["end_session_endpoint"])
	}

	// 2. SPA PKCE login with redirect_uri=http://localhost:5173/auth/callback.
	verifier := "ticket-spa-pkce-verifier-abcdef0123456789"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	resp, err = httpClient.PostForm(ts.URL+"/oauth/authorize", url.Values{
		"mode":                  {"persona"},
		"client_id":             {"ticket-web"},
		"redirect_uri":          {"http://localhost:5173/auth/callback"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email"},
		"state":                 {"st-ticket"},
		"nonce":                 {"nonce-ticket"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"tenant_id":             {"tickets"},
		"user_id":               {"act_01j9k2m4n6p8q0r2"},
	})
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize expected 302, got %v err=%v", resp, err)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	resp.Body.Close()
	code := loc.Query().Get("code")

	tokResp, err := httpClient.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"ticket-web"},
		"code":          {code},
		"redirect_uri":  {"http://localhost:5173/auth/callback"},
		"code_verifier": {verifier},
	})
	if err != nil || tokResp.StatusCode != http.StatusOK {
		t.Fatalf("token exchange failed: %v err=%v", tokResp, err)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tok)
	tokResp.Body.Close()

	// Fetch JWKS and verify both Access Token (aud=ticket-api) and ID Token (aud=ticket-web, preferred_username=alice).
	jwksResp, _ := httpClient.Get(ts.URL + "/.well-known/jwks.json")
	var jwks oidc.JWKS
	_ = json.NewDecoder(jwksResp.Body).Decode(&jwks)
	jwksResp.Body.Close()

	keyFunc := func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		for _, k := range jwks.Keys {
			if k.KID == kid {
				nb, _ := base64.RawURLEncoding.DecodeString(k.N)
				eb, _ := base64.RawURLEncoding.DecodeString(k.E)
				return &rsa.PublicKey{
					N: new(big.Int).SetBytes(nb),
					E: int(new(big.Int).SetBytes(eb).Int64()),
				}, nil
			}
		}
		return nil, jwt.ErrTokenSignatureInvalid
	}

	at, err := jwt.Parse(tok.AccessToken, keyFunc, jwt.WithIssuer(ts.URL), jwt.WithAudience("ticket-api"))
	if err != nil || !at.Valid {
		t.Fatalf("access token verification with aud=ticket-api failed: %v", err)
	}
	atClaims := at.Claims.(jwt.MapClaims)
	if atClaims["sub"] != "act_01j9k2m4n6p8q0r2" {
		t.Fatalf("unexpected access token sub: %v", atClaims["sub"])
	}
	if atClaims["preferred_username"] != "alice" {
		t.Fatalf("unexpected access token preferred_username: %v", atClaims["preferred_username"])
	}

	idt, err := jwt.Parse(tok.IDToken, keyFunc, jwt.WithIssuer(ts.URL), jwt.WithAudience("ticket-web"))
	if err != nil || !idt.Valid {
		t.Fatalf("id token verification with aud=ticket-web failed: %v", err)
	}
	idClaims := idt.Claims.(jwt.MapClaims)
	if idClaims["name"] != "Alice Agent" || idClaims["preferred_username"] != "alice" {
		t.Fatalf("unexpected id token display claims: %+v", idClaims)
	}

	// 3. Verify end_session_endpoint allows registered post_logout_redirect_uri and rejects open redirects.
	logoutURL := ts.URL + "/oauth/logout?id_token_hint=" + url.QueryEscape(tok.IDToken) +
		"&post_logout_redirect_uri=" + url.QueryEscape("http://localhost:5173/") + "&state=bye"
	resp, err = httpClient.Get(logoutURL)
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("logout expected 302, got %v err=%v", resp, err)
	}
	if got := resp.Header.Get("Location"); got != "http://localhost:5173/?state=bye" {
		t.Fatalf("unexpected logout redirect: %q", got)
	}
	resp.Body.Close()

	badLogout := ts.URL + "/oauth/logout?client_id=ticket-web&post_logout_redirect_uri=" + url.QueryEscape("https://evil.example/")
	resp, err = httpClient.Get(badLogout)
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unregistered post_logout_redirect_uri, got %v err=%v", resp, err)
	}
	resp.Body.Close()

	// 4. Verify CORS preflight OPTIONS for http://localhost:5173 on /oauth/token.
	optReq, _ := http.NewRequest(http.MethodOptions, ts.URL+"/oauth/token", nil)
	optReq.Header.Set("Origin", "http://localhost:5173")
	optReq.Header.Set("Access-Control-Request-Method", "POST")
	optReq.Header.Set("Access-Control-Request-Headers", "content-type, authorization")
	optResp, err := httpClient.Do(optReq)
	if err != nil || optResp.StatusCode != http.StatusNoContent {
		t.Fatalf("CORS preflight expected 204, got %v err=%v", optResp, err)
	}
	if optResp.Header.Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("unexpected preflight ACAO: %q", optResp.Header.Get("Access-Control-Allow-Origin"))
	}
	optResp.Body.Close()
}

func TestTicketSystemSubjectStabilityAcrossResetAndRestart(t *testing.T) {
	loginAndExtractSubAud := func(ts *httptest.Server) (string, string) {
		t.Helper()
		httpClient := &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		verifier := "stability-check-pkce-verifier-0123456789abcdef"
		sum := sha256.Sum256([]byte(verifier))
		challenge := base64.RawURLEncoding.EncodeToString(sum[:])

		resp, err := httpClient.PostForm(ts.URL+"/oauth/authorize", url.Values{
			"mode":                  {"password"},
			"client_id":             {"ticket-web"},
			"redirect_uri":          {"http://localhost:5173/auth/callback"},
			"response_type":         {"code"},
			"scope":                 {"openid profile email"},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
			"tenant_id":             {"tickets"},
			"email":                 {"alice@tickets.local"},
			"password":              {"dev-password"},
		})
		if err != nil || resp.StatusCode != http.StatusFound {
			t.Fatalf("password authorize expected 302, got %v err=%v", resp, err)
		}
		loc, _ := url.Parse(resp.Header.Get("Location"))
		resp.Body.Close()

		tokResp, err := httpClient.PostForm(ts.URL+"/oauth/token", url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {"ticket-web"},
			"code":          {loc.Query().Get("code")},
			"redirect_uri":  {"http://localhost:5173/auth/callback"},
			"code_verifier": {verifier},
		})
		if err != nil || tokResp.StatusCode != http.StatusOK {
			t.Fatalf("token exchange failed: %v err=%v", tokResp, err)
		}
		var tok struct {
			AccessToken string `json:"access_token"`
		}
		_ = json.NewDecoder(tokResp.Body).Decode(&tok)
		tokResp.Body.Close()

		parsed, _, err := jwt.NewParser().ParseUnverified(tok.AccessToken, jwt.MapClaims{})
		if err != nil {
			t.Fatalf("ParseUnverified: %v", err)
		}
		mc := parsed.Claims.(jwt.MapClaims)
		sub, _ := mc["sub"].(string)
		aud, _ := mc["aud"].(string)
		return sub, aud
	}

	// Instance 1: load ticket-system, check sub & aud, then reset, then switch away & back.
	ts1 := newTestServer(t, true)
	resp, _ := http.Post(ts1.URL+"/sim/scenarios/ticket-system/load", "application/json", nil)
	resp.Body.Close()

	sub1, aud1 := loginAndExtractSubAud(ts1)

	resp, _ = http.Post(ts1.URL+"/sim/reset", "application/json", nil)
	resp.Body.Close()
	subAfterReset, audAfterReset := loginAndExtractSubAud(ts1)

	resp, _ = http.Post(ts1.URL+"/sim/scenarios/default/load", "application/json", nil)
	resp.Body.Close()
	resp, _ = http.Post(ts1.URL+"/sim/scenarios/ticket-system/load", "application/json", nil)
	resp.Body.Close()
	subAfterSwitch, audAfterSwitch := loginAndExtractSubAud(ts1)

	// Instance 2: brand-new in-memory store & server (simulating full process restart).
	ts2 := newTestServer(t, true)
	resp, _ = http.Post(ts2.URL+"/sim/scenarios/ticket-system/load", "application/json", nil)
	resp.Body.Close()
	subAfterRestart, audAfterRestart := loginAndExtractSubAud(ts2)

	const wantSub = "act_01j9k2m4n6p8q0r2"
	const wantAud = "ticket-api"
	for label, got := range map[string][2]string{
		"initial":       {sub1, aud1},
		"after_reset":   {subAfterReset, audAfterReset},
		"after_switch":  {subAfterSwitch, audAfterSwitch},
		"after_restart": {subAfterRestart, audAfterRestart},
	} {
		if got[0] != wantSub || got[1] != wantAud {
			t.Fatalf("%s mismatch: got sub=%q aud=%q, want sub=%q aud=%q", label, got[0], got[1], wantSub, wantAud)
		}
	}
}

func TestDirectoryUsersEndpointAndTenantIsolation(t *testing.T) {
	ts := newTestServer(t, true)
	httpClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Load ticketsys-dev scenario.
	resp, err := httpClient.Post(ts.URL+"/sim/scenarios/ticketsys-dev/load", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("load ticketsys-dev failed: status=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// Add a second tenant with a user to verify strict tenant isolation.
	resp, err = httpClient.Post(ts.URL+"/api/v1/tenants", "application/json", strings.NewReader(`{"id":"tnt_other","name":"Other Org","slug":"other"}`))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create other tenant failed: %v err=%v", resp, err)
	}
	resp.Body.Close()
	resp, err = httpClient.Post(ts.URL+"/api/v1/tenants/tnt_other/users", "application/json", strings.NewReader(`{"id":"usr_other","email":"outsider@other.de","display_name":"Outsider","preferred_username":"outsider"}`))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create outsider user failed: %v err=%v", resp, err)
	}
	resp.Body.Close()

	// Unauthenticated request must return 401.
	resp, err = httpClient.Get(ts.URL + "/api/v1/users")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %v err=%v", resp, err)
	}
	resp.Body.Close()

	// Mint tokens for John Smith in ticketsys-dev.
	tokResp, err := httpClient.Post(ts.URL+"/sim/quick-token", "application/json", strings.NewReader(`{
		"tenant_id": "tnt_abc6740606c6951133d68a5af28936af",
		"user_id": "usr_b2e808842c244ee6915dba0dc2c77e93",
		"client_id": "ticketsys-web",
		"scope": "openid profile email"
	}`))
	if err != nil || tokResp.StatusCode != http.StatusOK {
		t.Fatalf("quick-token failed: %v err=%v", tokResp, err)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tok)
	tokResp.Body.Close()

	// Verify access token, ID token, and /oauth/userinfo all include given_name, family_name, preferred_username, name, and email.
	parsed, _, err := jwt.NewParser().ParseUnverified(tok.AccessToken, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("parse access token: %v", err)
	}
	mc := parsed.Claims.(jwt.MapClaims)
	if mc["preferred_username"] != "john.smith" || mc["name"] != "John Smith" || mc["given_name"] != "John" || mc["family_name"] != "Smith" || mc["email"] != "john.smith@td.de" || mc["aud"] != "ticketsys-api" {
		t.Fatalf("unexpected access token claims: %+v", mc)
	}

	parsedID, _, err := jwt.NewParser().ParseUnverified(tok.IDToken, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("parse id token: %v", err)
	}
	idc := parsedID.Claims.(jwt.MapClaims)
	if idc["given_name"] != "John" || idc["family_name"] != "Smith" || idc["preferred_username"] != "john.smith" {
		t.Fatalf("unexpected id token claims: %+v", idc)
	}

	uiReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/oauth/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	uiResp, err := httpClient.Do(uiReq)
	if err != nil || uiResp.StatusCode != http.StatusOK {
		t.Fatalf("userinfo failed: %v err=%v", uiResp, err)
	}
	var uiBody map[string]any
	_ = json.NewDecoder(uiResp.Body).Decode(&uiBody)
	uiResp.Body.Close()
	if uiBody["given_name"] != "John" || uiBody["family_name"] != "Smith" {
		t.Fatalf("unexpected userinfo name parts: %+v", uiBody)
	}

	// ID token must be rejected as a bearer token for /api/v1/users.
	idReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/users", nil)
	idReq.Header.Set("Authorization", "Bearer "+tok.IDToken)
	resp, err = httpClient.Do(idReq)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for ID token on /api/v1/users, got %v err=%v", resp, err)
	}
	resp.Body.Close()

	// Valid access token returns only the caller's tenant users (John Smith + Jane Doe, not Outsider).
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/users", nil)
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	resp, err = httpClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/users failed: %v err=%v", resp, err)
	}
	var body struct {
		Users []struct {
			Sub               string `json:"sub"`
			PreferredUsername string `json:"preferred_username"`
			Name              string `json:"name"`
			GivenName         string `json:"given_name"`
			FamilyName        string `json:"family_name"`
			Email             string `json:"email"`
		} `json:"users"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode users response: %v", err)
	}
	resp.Body.Close()

	if len(body.Users) != 2 {
		t.Fatalf("expected 2 tenant users (John + Jane), got %d: %+v", len(body.Users), body.Users)
	}
	bySub := make(map[string]string)
	for _, u := range body.Users {
		if u.Sub == "usr_other" {
			t.Fatalf("cross-tenant leak: returned user from another tenant")
		}
		bySub[u.Sub] = u.PreferredUsername + "|" + u.Name + "|" + u.GivenName + "|" + u.FamilyName + "|" + u.Email
	}
	if bySub["usr_b2e808842c244ee6915dba0dc2c77e93"] != "john.smith|John Smith|John|Smith|john.smith@td.de" {
		t.Fatalf("unexpected John Smith entry: %q", bySub["usr_b2e808842c244ee6915dba0dc2c77e93"])
	}
	if bySub["usr_e1f8cf1a4f34a7d4beefc7501f249e79"] != "jane.doe|Jane Doe|Jane|Doe|jane.doe@td.de" {
		t.Fatalf("unexpected Jane Doe entry: %q", bySub["usr_e1f8cf1a4f34a7d4beefc7501f249e79"])
	}

	// Revoked access token must return 401.
	revResp, err := httpClient.PostForm(ts.URL+"/oauth/revoke", url.Values{"token": {tok.AccessToken}})
	if err != nil || revResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke failed: %v err=%v", revResp, err)
	}
	revResp.Body.Close()

	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/users", nil)
	req2.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	resp, err = httpClient.Do(req2)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked token, got %v err=%v", resp, err)
	}
	resp.Body.Close()
}

func TestRelaySimulatorEngineEndToEnd(t *testing.T) {
	// Mock Relay API capturing inbound email and portal intake payloads + verifying Bearer JWTs.
	var lastInboundAuth, lastPortalAuth string
	var inboundPayloads []map[string]any
	var portalPayload map[string]any

	mockRelay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/health":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/inbound/email":
			lastInboundAuth = r.Header.Get("Authorization")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			inboundPayloads = append(inboundPayloads, body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"accepted":true}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/intake/tickets":
			lastPortalAuth = r.Header.Get("Authorization")
			_ = json.NewDecoder(r.Body).Decode(&portalPayload)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"hruid":"RT-2FN-K9X","id":"tkt_123"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockRelay.Close()

	// Spin up IAM_sim wired to ticketsys-dev and mockRelay.
	s := memory.New()
	aud := audit.New(s)
	mgr := sim.NewManager(s, aud, filepath.Join("..", "..", "scenarios"))
	if _, err := mgr.LoadByID(context.Background(), "ticketsys-dev"); err != nil {
		t.Fatalf("load ticketsys-dev: %v", err)
	}
	km, err := oidc.NewKeyManager()
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	var srv *api.Server
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.ServeHTTP(w, r)
	}))
	ts.Start()
	defer ts.Close()

	oidcSvc := oidc.NewService(ts.URL, s, km, aud)
	authzEng := authz.NewEngine(s, aud)
	srv, err = api.NewServer(api.ServerConfig{
		SimMode:  true,
		RelayURL: mockRelay.URL,
	}, s, oidcSvc, authzEng, aud, mgr)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. Relay status check reports reachable.
	stResp, err := http.Get(ts.URL + "/sim/relay/status")
	if err != nil || stResp.StatusCode != http.StatusOK {
		t.Fatalf("relay status failed: %v err=%v", stResp, err)
	}
	var stBody map[string]any
	_ = json.NewDecoder(stResp.Body).Decode(&stBody)
	stResp.Body.Close()
	if reachable, _ := stBody["reachable"].(bool); !reachable {
		t.Fatalf("expected mock relay reachable, got %+v", stBody)
	}

	// 2. Client Credentials grant for sim-portal produces sub=svc_customer_portal, aud=ticketsys-api.
	ccResp, err := http.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"sim-portal"},
		"client_secret": {"sim-portal-secret"},
		"scope":         {"tickets:intake mail:inbound"},
	})
	if err != nil || ccResp.StatusCode != http.StatusOK {
		t.Fatalf("sim-portal client_credentials failed: %v err=%v", ccResp, err)
	}
	var ccTok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(ccResp.Body).Decode(&ccTok)
	ccResp.Body.Close()

	parsedCC, _, _ := jwt.NewParser().ParseUnverified(ccTok.AccessToken, jwt.MapClaims{})
	ccClaims := parsedCC.Claims.(jwt.MapClaims)
	if ccClaims["sub"] != "svc_customer_portal" || ccClaims["aud"] != "ticketsys-api" || ccClaims["tid"] != "tnt_abc6740606c6951133d68a5af28936af" {
		t.Fatalf("unexpected sim-portal claims: %+v", ccClaims)
	}

	// 3. POST /api/v1/mail/send rejects missing token (401) and missing mail:send scope (403).
	outboundJSON := `{
		"from": {"name": "Relay Support", "address": "support@td.de"},
		"reply_to": "support+RT-2FN-K9X.abc123@td.de",
		"to": [{"name": "Alice Meyer", "address": "alice@example.com"}],
		"subject": "RT-2FN-K9X -- VPN disconnects randomly",
		"message_id": "<msg-uuid.hmac@relay.local>",
		"text_body": "Plain text fallback",
		"html_body": "<p>Rendered HTML</p>"
	}`
	r401, _ := http.Post(ts.URL+"/api/v1/mail/send", "application/json", strings.NewReader(outboundJSON))
	if r401.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", r401.StatusCode)
	}
	r401.Body.Close()

	req403, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/mail/send", strings.NewReader(outboundJSON))
	req403.Header.Set("Authorization", "Bearer "+ccTok.AccessToken)
	r403, _ := http.DefaultClient.Do(req403)
	if r403.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without mail:send scope, got %d", r403.StatusCode)
	}
	r403.Body.Close()

	// Mint relay-api token with mail:send scope and send outbound email -> 202 Accepted.
	relayTokResp, err := http.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"relay-api"},
		"client_secret": {"relay-api-secret"},
		"scope":         {"mail:send"},
	})
	if err != nil || relayTokResp.StatusCode != http.StatusOK {
		t.Fatalf("relay-api token failed: %v err=%v", relayTokResp, err)
	}
	var relayTok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(relayTokResp.Body).Decode(&relayTok)
	relayTokResp.Body.Close()

	req202, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/mail/send", strings.NewReader(outboundJSON))
	req202.Header.Set("Authorization", "Bearer "+relayTok.AccessToken)
	r202, err := http.DefaultClient.Do(req202)
	if err != nil || r202.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted from /api/v1/mail/send, got %v err=%v", r202, err)
	}
	var outResp map[string]any
	_ = json.NewDecoder(r202.Body).Decode(&outResp)
	r202.Body.Close()
	if !strings.HasPrefix(outResp["provider_message_id"].(string), "sim_msg_") {
		t.Fatalf("unexpected outbound response: %+v", outResp)
	}

	// Verify Alice's inbox received it.
	msgResp, _ := http.Get(ts.URL + "/sim/mail/messages?mailbox=alice@example.com&folder=inbox")
	var msgBody struct {
		Messages []map[string]any `json:"messages"`
	}
	_ = json.NewDecoder(msgResp.Body).Decode(&msgBody)
	msgResp.Body.Close()
	if len(msgBody.Messages) != 1 || msgBody.Messages[0]["reply_to"] != "support+RT-2FN-K9X.abc123@td.de" {
		t.Fatalf("expected outbound message in Alice inbox, got %+v", msgBody.Messages)
	}

	// 4. Inbound reply (normal + edge-case stripped/auto-reply) delivers to mockRelay with Bearer JWT.
	inResp, err := http.Post(ts.URL+"/sim/mail/send-inbound", "application/json", strings.NewReader(`{
		"from_address": "alice@example.com",
		"to": [{"address": "support+RT-2FN-K9X.abc123@td.de"}],
		"subject": "Re: RT-2FN-K9X -- VPN disconnects randomly",
		"text_body": "Still happening!",
		"in_reply_to": "<msg-uuid.hmac@relay.local>",
		"references": ["<msg-uuid.hmac@relay.local>"]
	}`))
	if err != nil || inResp.StatusCode != http.StatusOK {
		t.Fatalf("send-inbound failed: %v err=%v", inResp, err)
	}
	inResp.Body.Close()

	edgeResp, err := http.Post(ts.URL+"/sim/mail/send-inbound", "application/json", strings.NewReader(`{
		"from_address": "alice@example.com",
		"to": [{"address": "support+RT-2FN-K9X.abc123@td.de"}],
		"subject": "Re: RT-2FN-K9X -- Out of office",
		"text_body": "I am OOO",
		"in_reply_to": "<msg-uuid.hmac@relay.local>",
		"references": ["<msg-uuid.hmac@relay.local>"],
		"strip_threading": true,
		"auto_reply": true
	}`))
	if err != nil || edgeResp.StatusCode != http.StatusOK {
		t.Fatalf("send-inbound edge case failed: %v err=%v", edgeResp, err)
	}
	edgeResp.Body.Close()

	if len(inboundPayloads) != 2 {
		t.Fatalf("expected 2 inbound deliveries to mockRelay, got %d", len(inboundPayloads))
	}
	if !strings.HasPrefix(lastInboundAuth, "Bearer ") {
		t.Fatalf("expected Bearer token on inbound webhook, got %q", lastInboundAuth)
	}
	// Verify edge-case stripped headers and plain support@td.de recipient.
	edge := inboundPayloads[1]
	if edge["in_reply_to"] != nil && edge["in_reply_to"] != "" {
		t.Fatalf("expected stripped in_reply_to, got %+v", edge["in_reply_to"])
	}
	edgeTo := edge["to"].([]any)[0].(map[string]any)["address"]
	if edgeTo != "support@td.de" {
		t.Fatalf("expected plain support@td.de when strip_threading=true, got %v", edgeTo)
	}
	edgeHeaders := edge["headers"].(map[string]any)
	if edgeHeaders["Auto-Submitted"] != "auto-replied" {
		t.Fatalf("expected Auto-Submitted=auto-replied, got %+v", edgeHeaders)
	}

	// 5. Customer Portal ticket trigger calls Relay intake API and extracts HRUID.
	pResp, err := http.Post(ts.URL+"/sim/portal/tickets", "application/json", strings.NewReader(`{
		"title": "Cannot connect to VPN",
		"description": "Drops every 10 minutes.",
		"priority": "high",
		"queue_slug": "general",
		"customer_name": "Alice Meyer",
		"customer_email": "alice@example.com",
		"tags": ["vpn"]
	}`))
	if err != nil || pResp.StatusCode != http.StatusOK {
		t.Fatalf("portal submit failed: %v err=%v", pResp, err)
	}
	var pRec map[string]any
	_ = json.NewDecoder(pResp.Body).Decode(&pRec)
	pResp.Body.Close()
	if pRec["hruid"] != "RT-2FN-K9X" || pRec["ok"] != true {
		t.Fatalf("unexpected portal ticket record: %+v", pRec)
	}
	if !strings.HasPrefix(lastPortalAuth, "Bearer ") {
		t.Fatalf("expected Bearer token on portal intake call, got %q", lastPortalAuth)
	}
	parsedPortal, _, _ := jwt.NewParser().ParseUnverified(strings.TrimPrefix(lastPortalAuth, "Bearer "), jwt.MapClaims{})
	pm := parsedPortal.Claims.(jwt.MapClaims)
	if pm["sub"] != "svc_customer_portal" || pm["scope"] != "tickets:intake" || pm["aud"] != "ticketsys-api" {
		t.Fatalf("unexpected portal Bearer claims: %+v", pm)
	}
}
