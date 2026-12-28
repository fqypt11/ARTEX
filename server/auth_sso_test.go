package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

// The fake issuer has its own TLS trust and RSA key; no company account,
// live identity provider or production database is used by these tests.
func fakeSSO(t *testing.T, s *Server) func(map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuer *httptest.Server
	var token, verifier string
	issuer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/auth", "token_endpoint": issuer.URL + "/token", "jwks_uri": issuer.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "test", "use": "sig", "alg": "RS256", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
		case "/token":
			r.ParseForm()
			if r.Form.Get("client_id") != "sigen-dast" || r.Form.Get("redirect_uri") != "https://sec-dast.sigenergy.com/api/auth/oidc/callback" || r.Form.Get("code_verifier") != verifier {
				http.Error(w, "invalid PKCE exchange", 400)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "never-return-to-browser", "token_type": "Bearer", "id_token": token, "expires_in": 300})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(issuer.Close)
	s.sso = newSSOAuth(config.SSO{Enabled: true, Issuer: issuer.URL, ClientID: "sigen-dast", PublicOrigin: "https://sec-dast.sigenergy.com", AdminRoles: []string{"dast-admin"}})
	s.sso.client = issuer.Client()
	t.Setenv("ARTEX_SSO_CLIENT_SECRET", "")
	return func(overrides map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		login := httptest.NewRecorder()
		request := httptest.NewRequest("GET", "https://evil.invalid/api/auth/oidc/login?next=https://evil.invalid/", nil)
		s.authOIDCLogin(login, request)
		if login.Code != 302 {
			t.Fatalf("login: %d %s", login.Code, login.Body)
		}
		u, _ := url.Parse(login.Header().Get("Location"))
		q := u.Query()
		tx := s.sso.transactions[q.Get("state")]
		verifier = tx.Verifier
		if q.Get("client_id") != "sigen-dast" || q.Get("redirect_uri") != "https://sec-dast.sigenergy.com/api/auth/oidc/callback" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != oauth2.S256ChallengeFromVerifier(verifier) {
			t.Fatal("wrong client, callback or PKCE")
		}
		claims := jwt.MapClaims{"iss": issuer.URL, "sub": "test-user", "aud": "sigen-dast", "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": tx.Nonce, "preferred_username": "same-username", "name": "Test developer"}
		for k, v := range overrides {
			claims[k] = v
		}
		signed := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		signed.Header["kid"] = "test"
		token, err = signed.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		callback := httptest.NewRequest("GET", "https://sec-dast.sigenergy.com/api/auth/oidc/callback?code=test-code&state="+tx.State, nil)
		callback.AddCookie(login.Result().Cookies()[0])
		w := httptest.NewRecorder()
		s.authOIDCCallback(w, callback)
		replay := httptest.NewRecorder()
		s.authOIDCCallback(replay, callback)
		if replay.Code != 400 {
			t.Fatal("callback replay accepted")
		}
		return w
	}
}

func TestSSORejectsInvalidIDTokens(t *testing.T) {
	s := &Server{}
	login := fakeSSO(t, s)
	for _, claims := range []map[string]any{{"iss": "https://wrong.invalid"}, {"aud": "security-operations-platform"}, {"exp": time.Now().Add(-time.Hour).Unix()}, {"nonce": "wrong"}, {"azp": "security-operations-platform"}, {"aud": []string{"sigen-dast", "other"}}} {
		if w := login(claims); w.Code != 401 {
			t.Fatalf("invalid claims accepted: %v: %d", claims, w.Code)
		}
	}
}

func TestSSOStateBindingAndCSRF(t *testing.T) {
	s := &Server{m: &Manager{}}
	login := fakeSSO(t, s)
	// Valid token reaches the unavailable DB, proving the positive crypto path.
	if w := login(nil); w.Code != 503 {
		t.Fatalf("valid claims path: %d", w.Code)
	}
	for _, binding := range []string{"", "wrong"} {
		tx := oidcTransaction{State: randomAuthSecret(), Binding: randomAuthSecret(), Expires: time.Now().Add(time.Minute)}
		s.sso.transactions[tx.State] = tx
		r := httptest.NewRequest("GET", "/api/auth/oidc/callback?code=x&state="+tx.State, nil)
		if binding != "" {
			r.AddCookie(&http.Cookie{Name: ssoTransactionCookie, Value: binding})
		}
		w := httptest.NewRecorder()
		s.authOIDCCallback(w, r)
		if w.Code != 400 {
			t.Fatal("browser binding bypass")
		}
	}
	for _, tc := range []struct {
		origin, csrf string
		want         bool
	}{{"", "", false}, {"https://evil.invalid", "secret", false}, {s.sso.cfg.PublicOrigin, "wrong", false}, {s.sso.cfg.PublicOrigin, "secret", true}} {
		r := httptest.NewRequest("POST", "/api/admin/users/1/role", nil)
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("X-ARTEX-CSRF", tc.csrf)
		if got := s.checkSessionCSRF(httptest.NewRecorder(), r, &authPrincipal{Session: true, CSRF: "secret"}); got != tc.want {
			t.Fatal("CSRF mismatch", tc)
		}
	}
	for _, raw := range []string{"https://evil.invalid/", "//evil.invalid/", "/share/finding/?id=1#access=secret", "/share/finding/?id=%31", "/function/tasks/"} {
		if safeAuthNext(raw) != "" {
			t.Fatal("unsafe return", raw)
		}
	}
	if safeAuthNext("/share/finding/?id=801") != "/share/finding/?id=801" {
		t.Fatal("lost scoped return")
	}
}

func TestSSODeveloperAuthorizationAndRevocation(t *testing.T) {
	s, fid := newRetestServer(t)
	s.jwtKey = []byte("test-admin-signing-key")
	login := fakeSSO(t, s)
	w := login(map[string]any{"resource_access": map[string]any{"security-operations-platform": map[string]any{"roles": []string{"dast-admin"}}}})
	if w.Code != 303 || w.Header().Get("Location") != "/developer/" {
		t.Fatalf("default developer login: %d %s", w.Code, w.Body)
	}
	var session *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == ssoCookie {
			session = c
		}
	}
	if session == nil || !session.Secure || !session.HttpOnly || session.SameSite != http.SameSiteLaxMode {
		t.Fatal("missing secure session")
	}
	u, csrf, err := s.m.pg.AuthSession(t.Context(), authSecretHash(session.Value))
	if err != nil || u == nil || u.Role != "developer" {
		t.Fatal("unexpected identity", err)
	}
	t.Cleanup(func() { s.m.pg.Exec("DELETE FROM auth_users WHERE issuer=$1", s.sso.cfg.Issuer) })
	token, hash, _ := newFindingShareToken()
	_, err = s.m.pg.CreateFindingShare(t.Context(), fid, hash, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	call := func(method, path string, hasSession, hasShare bool, csrfValue string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader("{}"))
		if hasSession {
			r.AddCookie(session)
		}
		if hasShare {
			r.Header.Set(findingShareHeader, token)
		}
		r.Header.Set("Origin", s.sso.cfg.PublicOrigin)
		r.Header.Set("X-ARTEX-CSRF", csrfValue)
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, r)
		return out
	}
	shared := "/api/shared/findings/" + strconv.FormatInt(fid, 10)
	for _, tc := range []struct {
		method, path   string
		session, share bool
		csrf           string
		want           int
	}{{"GET", "/api/tasks", true, false, "", 403}, {"PATCH", "/api/exploration/findings/" + strconv.FormatInt(fid, 10), true, true, csrf, 403}, {"GET", shared, false, true, "", 401}, {"GET", shared, true, false, "", 401}, {"GET", shared, true, true, "", 200}, {"GET", "/api/shared/findings/99999999", true, true, "", 401}, {"POST", shared + "/retests", true, true, "", 403}, {"POST", "/api/auth/init", false, false, "", 403}} {
		if out := call(tc.method, tc.path, tc.session, tc.share, tc.csrf); out.Code != tc.want {
			t.Fatalf("%s %s: %d want %d %s", tc.method, tc.path, out.Code, tc.want, out.Body)
		}
	}
	var retestCalls int
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		retestCalls++
		if retestCalls == 1 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "shared-fixed", Name: "record_finding_retest_result", Input: json.RawMessage(`{"verdict":"fixed","summary":"修复验证通过","evidence":"正常对照可用，原触发条件失效。"}`)}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("复测结论已保存")}}, "end_turn", llm.Usage{}, nil
	}})
	if out := call("POST", shared+"/retests", true, true, csrf); out.Code != http.StatusAccepted {
		t.Fatalf("developer retest: %d %s", out.Code, out.Body)
	}
	waitRetestIdle(t, s)
	finding, err := s.m.pg.GetFinding(fid)
	if err != nil || finding.Status != db.FindingFixed {
		t.Fatalf("verified developer retest did not update status: %+v %v", finding, err)
	}
	if out := call("PATCH", "/api/exploration/findings/"+strconv.FormatInt(fid, 10), true, true, csrf); out.Code != http.StatusForbidden {
		t.Fatalf("developer gained manual status permission: %d %s", out.Code, out.Body)
	}
	admin := "admin"
	if _, err = s.m.pg.SetAuthUserRole(t.Context(), u.ID, &admin); err != nil {
		t.Fatal(err)
	}
	if out := call("GET", "/api/tasks", true, false, ""); out.Code != 401 {
		t.Fatal("role change did not revoke session", out.Code)
	}
	w = login(nil)
	if w.Code != 303 || w.Header().Get("Location") != "/function/tasks/" {
		t.Fatal("local admin override ignored", w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == ssoCookie {
			session = c
		}
	}
	_, csrf, _ = s.m.pg.AuthSession(t.Context(), authSecretHash(session.Value))
	if out := call("POST", "/api/auth/logout", true, false, csrf); out.Code != 200 {
		t.Fatal("logout", out.Code)
	}
	if out := call("GET", "/api/tasks", true, false, ""); out.Code != 401 {
		t.Fatal("logout session survived")
	}
	w = login(map[string]any{"sub": "different-sub"})
	if w.Header().Get("Location") != "/developer/" {
		t.Fatal("username reused admin identity")
	}
	disabled := "disabled"
	s.m.pg.SetAuthUserRole(t.Context(), u.ID, &disabled)
	if w = login(nil); w.Code != 403 {
		t.Fatal("disabled user login accepted", w.Code)
	}
}
