package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/notify"
)

func TestSMSSessionNeverReturnsCredentialAndExpires(t *testing.T) {
	s := &Server{}
	s.smsSession.cookie = "sigen_system_session=private-value"
	s.smsSession.expiresAt = time.Now().Add(time.Minute)
	if s.smsSession.cookieHeader() == "" {
		t.Fatal("missing active session")
	}
	w := httptest.NewRecorder()
	s.smsSessionStatus(w, httptest.NewRequest("GET", "/api/sms/session", nil))
	if strings.Contains(w.Body.String(), "private-value") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Body)
	}
	s.smsSession.expiresAt = time.Now().Add(-time.Minute)
	if s.smsSession.cookieHeader() != "" {
		t.Fatal("expired credential usable")
	}
	w = httptest.NewRecorder()
	s.clearSMSSession(w, httptest.NewRequest("DELETE", "/api/sms/session", nil))
	if s.smsSession.cookie != "" {
		t.Fatal("logout did not clear session")
	}
}

func TestSMSSessionRejectsOtherCookiesBeforeNetwork(t *testing.T) {
	s := &Server{}
	for _, name := range []string{"other_session", "sigen_system_session_oidc_state", "sigen_system_session\r\nInjected"} {
		raw, _ := json.Marshal(map[string]any{"cookies": []any{map[string]string{"name": name, "value": "private"}}})
		w := httptest.NewRecorder()
		s.setSMSSession(w, httptest.NewRequest("POST", "/api/sms/session", strings.NewReader(string(raw))))
		if w.Code != 400 || s.smsSession.cookie != "" {
			t.Fatal(name, w.Code, w.Body)
		}
	}
}

func TestSMSAdminAndCSRFRequired(t *testing.T) {
	s, _ := newRetestServer(t)
	s.jwtKey = []byte("test-admin-signing-key")
	login := fakeSSO(t, s)
	w := login(nil)
	var session *http.Cookie
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == ssoCookie {
			session = cookie
		}
	}
	if session == nil {
		t.Fatal("missing login")
	}
	u, _, err := s.m.pg.AuthSession(t.Context(), authSecretHash(session.Value))
	if err != nil || u == nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.Exec("DELETE FROM auth_users WHERE issuer=$1", s.sso.cfg.Issuer) })
	h := s.Handler()
	call := func(method, path, csrf string, authenticated bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		if authenticated {
			r.AddCookie(session)
		}
		r.Header.Set("Origin", s.sso.cfg.PublicOrigin)
		r.Header.Set("X-ARTEX-CSRF", csrf)
		out := httptest.NewRecorder()
		h.ServeHTTP(out, r)
		return out
	}
	for _, method := range []string{"GET", "POST", "DELETE"} {
		if out := call(method, "/api/sms/session", "", false); out.Code != 401 {
			t.Fatal(out.Code)
		}
		if out := call(method, "/api/sms/session", "", true); out.Code != 403 {
			t.Fatal(out.Code)
		}
	}
	admin := "admin"
	if _, err = s.m.pg.SetAuthUserRole(t.Context(), u.ID, &admin); err != nil {
		t.Fatal(err)
	}
	w = login(nil)
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == ssoCookie {
			session = cookie
		}
	}
	_, csrf, err := s.m.pg.AuthSession(t.Context(), authSecretHash(session.Value))
	if err != nil {
		t.Fatal(err)
	}
	if out := call("DELETE", "/api/sms/session", "", true); out.Code != 403 {
		t.Fatal(out.Code)
	}
	if out := call("DELETE", "/api/sms/session", csrf, true); out.Code != 200 {
		t.Fatal(out.Code, out.Body)
	}
	if out := call("GET", "/api/sms/session", "", true); out.Code != 200 {
		t.Fatal(out.Code, out.Body)
	}
}

func TestSMSNotifierDoesNotClaimWithoutSessionOrCloseReopened(t *testing.T) {
	s, fid := newRetestServer(t)
	project := "SMS-" + t.Name()
	t.Cleanup(func() {
		s.m.pg.Exec(`DELETE FROM notification_channels WHERE kind='sms' AND config->>'project_key'=$1`, project)
	})
	if _, err := s.m.pg.Exec(`UPDATE findings SET status='fixed' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	_, err := s.m.pg.AddNotificationEvent(t.Context(), notify.EventFindingStatusChanged, fid, notify.Snapshot{Kind: notify.EventFindingStatusChanged, FindingID: fid, ToStatus: "fixed", Name: "test", Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.m.pg.ConfigureSMSSync(t.Context(), project, "https://sec-dast.sigenergy.com", map[string]notify.SMSBinding{}); err != nil {
		t.Fatal(err)
	}
	n := newNotifier(s)
	n.step(t.Context())
	var channel, delivery int64
	var attempts int
	if err = s.m.pg.QueryRow(`SELECT id FROM notification_channels WHERE kind='sms' AND config->>'project_key'=$1`, project).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	if err = s.m.pg.QueryRow(`SELECT id,attempts FROM notification_deliveries WHERE channel_id=$1`, channel).Scan(&delivery, &attempts); err != nil || attempts != 0 {
		t.Fatal(err, attempts)
	}
	if _, err = s.m.pg.Exec(`UPDATE findings SET status='pending' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	s.smsSession.cookie = "sigen_system_session=never-send"
	s.smsSession.expiresAt = time.Now().Add(time.Minute)
	n.step(t.Context())
	var state string
	if err = s.m.pg.QueryRow(`SELECT state FROM notification_deliveries WHERE id=$1`, delivery).Scan(&state); err != nil || state != "skipped" {
		t.Fatal(state, err)
	}
}
