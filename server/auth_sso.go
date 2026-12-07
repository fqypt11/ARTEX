package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const ssoCookie = "artex_session"
const ssoTransactionCookie = "artex_oidc"
const ssoSessionTTL = 30 * time.Minute

type oidcTransaction struct {
	State, Nonce, Verifier, Binding, Next string
	Expires                               time.Time
}
type ssoAuth struct {
	cfg          config.SSO
	mu           sync.Mutex
	provider     *oidc.Provider
	oauth        oauth2.Config
	transactions map[string]oidcTransaction
	client       *http.Client
}
type authPrincipal struct {
	User    *db.AuthUser
	CSRF    string
	Session bool
}
type principalContextKey struct{}

func newSSOAuth(cfg config.SSO) *ssoAuth {
	return &ssoAuth{cfg: cfg, transactions: make(map[string]oidcTransaction), client: &http.Client{Timeout: 15 * time.Second}}
}
func (s *Server) ssoEnabled() bool { return s.sso != nil && s.sso.cfg.Enabled }
func randomAuthSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func authSecretHash(token string) []byte { h := sha256.Sum256([]byte(token)); return h[:] }
func authSecretEqual(a, b string) bool   { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (a *ssoAuth) context(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, a.client)
}
func (a *ssoAuth) discover(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.provider != nil {
		return nil
	}
	p, err := oidc.NewProvider(a.context(ctx), a.cfg.Issuer)
	if err != nil {
		return err
	}
	ep := p.Endpoint()
	// Public clients use PKCE; a confidential registration may inject a secret.
	secret := os.Getenv("ARTEX_SSO_CLIENT_SECRET")
	if secret == "" {
		ep.AuthStyle = oauth2.AuthStyleInParams
	} else {
		ep.AuthStyle = oauth2.AuthStyleInHeader
	}
	a.oauth = oauth2.Config{ClientID: a.cfg.ClientID, ClientSecret: secret, Endpoint: ep, RedirectURL: a.cfg.PublicOrigin + "/api/auth/oidc/callback", Scopes: []string{oidc.ScopeOpenID, "profile", "email"}}
	a.provider = p
	return nil
}

// Never derive callback origin from Host / forwarded headers or accept external
// return URLs. A developer's requested admin page also resolves to /developer/.
func safeAuthNext(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Host != "" || u.Opaque != "" || strings.ContainsAny(raw, "\\\r\n") || strings.Contains(raw, "%") {
		return ""
	}
	if (u.Path == "/share/finding/" || u.Path == "/share/finding") && u.Fragment == "" {
		id := u.Query().Get("id")
		if id == "" || strings.IndexFunc(id, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			return ""
		}
		return "/share/finding/?id=" + id
	}
	return ""
}
func (a *ssoAuth) setCookie(w http.ResponseWriter, name, value, path string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: path, MaxAge: maxAge, HttpOnly: true, Secure: strings.HasPrefix(a.cfg.PublicOrigin, "https://"), SameSite: http.SameSiteLaxMode})
}
func (s *Server) authOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if !s.ssoEnabled() {
		writeErr(w, 404, "SSO 未启用")
		return
	}
	a := s.sso
	if err := a.discover(r.Context()); err != nil {
		writeErr(w, 503, "无法连接公司 SSO，请联系管理员检查配置")
		return
	}
	tx := oidcTransaction{State: randomAuthSecret(), Nonce: randomAuthSecret(), Verifier: oauth2.GenerateVerifier(), Binding: randomAuthSecret(), Next: safeAuthNext(r.URL.Query().Get("next")), Expires: time.Now().Add(10 * time.Minute)}
	a.mu.Lock()
	for k, v := range a.transactions {
		if time.Now().After(v.Expires) {
			delete(a.transactions, k)
		}
	}
	if len(a.transactions) >= 1024 {
		a.mu.Unlock()
		writeErr(w, 429, "登录请求过多，请稍后重试")
		return
	}
	a.transactions[tx.State] = tx
	a.mu.Unlock()
	a.setCookie(w, ssoTransactionCookie, tx.Binding, "/api/auth/oidc/", 600)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, a.oauth.AuthCodeURL(tx.State, oidc.Nonce(tx.Nonce), oauth2.S256ChallengeOption(tx.Verifier)), http.StatusFound)
}

func (s *Server) authOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !s.ssoEnabled() {
		writeErr(w, 404, "SSO 未启用")
		return
	}
	a := s.sso
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	cookie, err := r.Cookie(ssoTransactionCookie)
	if err != nil {
		writeErr(w, 400, "登录会话已失效，请重新登录")
		return
	}
	state := r.URL.Query().Get("state")
	a.mu.Lock()
	tx, ok := a.transactions[state]
	valid := ok && time.Now().Before(tx.Expires) && authSecretEqual(cookie.Value, tx.Binding)
	if valid {
		delete(a.transactions, state)
	}
	a.mu.Unlock()
	if !valid {
		writeErr(w, 400, "登录校验失败，请重新登录")
		return
	}
	a.setCookie(w, ssoTransactionCookie, "", "/api/auth/oidc/", -1)
	if r.URL.Query().Get("error") != "" || r.URL.Query().Get("code") == "" {
		writeErr(w, 400, "SSO 登录未完成，请重新登录")
		return
	}
	ctx := a.context(r.Context())
	token, err := a.oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(tx.Verifier))
	if err != nil {
		writeErr(w, 401, "SSO 授权码验证失败")
		return
	}
	raw, _ := token.Extra("id_token").(string)
	id, err := a.provider.Verifier(&oidc.Config{ClientID: a.cfg.ClientID, SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256}}).Verify(ctx, raw)
	if err != nil || id.Subject == "" || !authSecretEqual(id.Nonce, tx.Nonce) {
		writeErr(w, 401, "SSO 身份验证失败")
		return
	}
	var claims struct {
		Username    string `json:"preferred_username"`
		Name        string `json:"name"`
		Email       string `json:"email"`
		AZP         string `json:"azp"`
		RealmAccess struct {
			Roles []string `json:"roles"`
		} `json:"realm_access"`
		ResourceAccess map[string]struct {
			Roles []string `json:"roles"`
		} `json:"resource_access"`
	}
	if err := id.Claims(&claims); err != nil || (claims.AZP != "" && claims.AZP != a.cfg.ClientID) || (len(id.Audience) > 1 && claims.AZP != a.cfg.ClientID) {
		writeErr(w, 401, "SSO 身份声明无效")
		return
	}
	roles := append(claims.RealmAccess.Roles, claims.ResourceAccess[a.cfg.ClientID].Roles...)
	if len(a.cfg.RequiredRoles) > 0 && !overlappingRoles(roles, a.cfg.RequiredRoles) {
		writeErr(w, 403, "该 SSO 账号无 ARTEX 访问权限")
		return
	}
	role := "developer"
	if slices.Contains(a.cfg.AdminSubjects, id.Subject) || overlappingRoles(roles, a.cfg.AdminRoles) {
		role = "admin"
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	u, err := pg.UpsertAuthUser(r.Context(), id.Issuer, id.Subject, claims.Username, claims.Name, claims.Email, role)
	if err != nil {
		writeErr(w, 503, "无法保存 SSO 身份")
		return
	}
	if u.Role == "disabled" {
		writeErr(w, 403, "该账号已被停用")
		return
	}
	secret, csrf := randomAuthSecret(), randomAuthSecret()
	if err := pg.CreateAuthSession(r.Context(), authSecretHash(secret), u.ID, csrf, time.Now().Add(ssoSessionTTL)); err != nil {
		writeErr(w, 503, "无法创建登录会话")
		return
	}
	// Rotate the previous session, if any. OIDC tokens are never returned/stored.
	if old, err := r.Cookie(ssoCookie); err == nil {
		_ = pg.DeleteAuthSession(r.Context(), authSecretHash(old.Value))
	}
	a.setCookie(w, ssoCookie, secret, "/", int(ssoSessionTTL.Seconds()))
	next := tx.Next
	if next == "" {
		next = "/developer/"
		if u.Role == "admin" {
			next = "/function/tasks/"
		}
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}
func overlappingRoles(a, b []string) bool {
	for _, r := range a {
		if slices.Contains(b, r) {
			return true
		}
	}
	return false
}

func (s *Server) principal(r *http.Request) (*authPrincipal, error) {
	// Existing ARTEX password sessions retain administrator access.
	if token := extractToken(r); token != "" && verifyJWT(token, s.jwtKey) {
		return &authPrincipal{User: &db.AuthUser{Username: "ARTEX", Name: "Sigen DAST", Role: "admin"}}, nil
	}
	if !s.ssoEnabled() {
		return nil, nil
	}
	c, err := r.Cookie(ssoCookie)
	if err != nil || len(c.Value) != 43 {
		return nil, nil
	}
	if s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	u, csrf, err := s.m.pg.AuthSession(r.Context(), authSecretHash(c.Value))
	if err != nil || u == nil {
		return nil, err
	}
	return &authPrincipal{User: u, CSRF: csrf, Session: true}, nil
}
func (s *Server) checkSessionCSRF(w http.ResponseWriter, r *http.Request, p *authPrincipal) bool {
	if r.Method == "GET" || r.Method == "HEAD" || r.Method == "OPTIONS" {
		return true
	}
	if !p.Session {
		// Bearer clients already prove possession; browser cookie authentication
		// must additionally be bound to this application's configured origin.
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || !s.ssoEnabled() || r.Header.Get("Origin") == s.sso.cfg.PublicOrigin {
			return true
		}
		writeErr(w, 403, "请求来源校验失败")
		return false
	}
	if r.Header.Get("Origin") != s.sso.cfg.PublicOrigin || !authSecretEqual(r.Header.Get("X-ARTEX-CSRF"), p.CSRF) {
		writeErr(w, 403, "请求校验失败，请刷新页面后重试")
		return false
	}
	return true
}
func (s *Server) authMe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	publicOrigin := ""
	if s.ssoEnabled() {
		publicOrigin = s.sso.cfg.PublicOrigin
	}
	p, err := s.principal(r)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if p == nil {
		writeJSON(w, 200, map[string]any{"authenticated": false, "sso_enabled": s.ssoEnabled(), "public_origin": publicOrigin})
		return
	}
	writeJSON(w, 200, map[string]any{"authenticated": true, "sso_enabled": s.ssoEnabled(), "public_origin": publicOrigin, "user": p.User, "csrf_token": p.CSRF, "auth_type": map[bool]string{true: "sso", false: "local"}[p.Session]})
}
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	p, err := s.principal(r)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if p != nil && !s.checkSessionCSRF(w, r, p) {
		return
	}
	if s.ssoEnabled() {
		if c, err := r.Cookie(ssoCookie); err == nil {
			if err := s.m.pg.DeleteAuthSession(r.Context(), authSecretHash(c.Value)); err != nil {
				writeErr(w, 503, "退出登录失败")
				return
			}
		}
		s.sso.setCookie(w, ssoCookie, "", "/", -1)
	}
	http.SetCookie(w, &http.Cookie{Name: "artex_token", Value: "", Path: "/", MaxAge: -1, SameSite: http.SameSiteLaxMode})
	writeJSON(w, 200, map[string]bool{"ok": true})
}
func (s *Server) authUsers(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	users, err := pg.ListAuthUsers(r.Context())
	if err != nil {
		writeErr(w, 503, "无法读取用户列表")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"users": users, "roles": []string{"admin", "developer", "disabled"}})
}
func (s *Server) authSetUserRole(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "用户 ID 无效")
		return
	}
	var req struct {
		Role *string `json:"role"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	if req.Role != nil && !slices.Contains([]string{"admin", "developer", "disabled"}, *req.Role) {
		writeErr(w, 400, "角色无效")
		return
	}
	p, _ := s.principal(r)
	if p != nil && p.Session && p.User.ID == id {
		writeErr(w, 409, "请由其他管理员调整当前账号角色")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	found, err := pg.SetAuthUserRole(r.Context(), id, req.Role)
	if err != nil {
		writeErr(w, 503, "角色更新失败")
		return
	}
	if !found {
		writeErr(w, 404, "用户不存在")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) restrictSSOPages(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if !s.ssoEnabled() || strings.HasPrefix(p, "/_next/") || strings.Contains(p, ".") || p == "/login" || p == "/login/" || p == "/setup" || p == "/setup/" || p == "/developer" || p == "/developer/" || p == "/share/finding" || p == "/share/finding/" {
			next.ServeHTTP(w, r)
			return
		}
		principal, err := s.principal(r)
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		if principal == nil {
			http.Redirect(w, r, "/login/", http.StatusSeeOther)
			return
		}
		if principal.User.Role != "admin" {
			http.Redirect(w, r, "/developer/", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}
