package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/notify"
)

type smsSessionState struct {
	mu           sync.RWMutex
	updateMu     sync.Mutex
	cookie       string
	expiresAt    time.Time
	project      string
	importing    bool
	lastImported time.Time
	lastError    string
	matched      int
}

func (state *smsSessionState) cookieHeader() string {
	state.mu.RLock()
	defer state.mu.RUnlock()
	if time.Now().After(state.expiresAt) {
		return ""
	}
	return state.cookie
}

func (s *Server) registerSMSSync(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/sms/session", s.smsSessionStatus)
	mux.HandleFunc("POST /api/sms/session", s.setSMSSession)
	mux.HandleFunc("DELETE /api/sms/session", s.clearSMSSession)
	mux.HandleFunc("POST /api/sms/refresh", s.refreshSMSBindings)
}

func (s *Server) smsSessionStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	state := &s.smsSession
	state.mu.RLock()
	defer state.mu.RUnlock()
	writeJSON(w, 200, map[string]any{
		"configured":  state.cookie != "" && time.Now().Before(state.expiresAt),
		"project_key": state.project, "importing": state.importing,
		"matched": state.matched, "last_imported": state.lastImported,
		"error": state.lastError,
	})
}

func (s *Server) setSMSSession(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Cookies []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"cookies"`
		ExpiresAt  time.Time `json:"expires_at"`
		ProjectKey string    `json:"project_key"`
	}
	if !decodeConversationRequest(w, r, &request) {
		return
	}
	if len(request.Cookies) == 0 || len(request.Cookies) > 5 {
		writeErr(w, 400, "缺少 SMS 登录会话")
		return
	}
	var parts []string
	seen := map[string]bool{}
	for _, item := range request.Cookies {
		cookie := &http.Cookie{Name: item.Name, Value: item.Value}
		if !strings.HasPrefix(item.Name, "sigen_system_session") || strings.Contains(item.Name, "oidc_state") || seen[item.Name] || item.Value == "" || len(item.Value) > 8192 || cookie.Valid() != nil {
			writeErr(w, 400, "SMS 会话 Cookie 格式无效")
			return
		}
		seen[item.Name] = true
		parts = append(parts, cookie.String())
	}
	header := strings.Join(parts, "; ")
	if len(header) > 16384 {
		writeErr(w, 400, "SMS 会话超过长度限制")
		return
	}
	project := strings.TrimSpace(request.ProjectKey)
	if project == "" {
		project = "CSI"
	}
	if len(project) > 128 {
		writeErr(w, 400, "SMS 项目编号过长")
		return
	}
	expires := time.Now().Add(12 * time.Hour)
	if !request.ExpiresAt.IsZero() && request.ExpiresAt.Before(expires) {
		expires = request.ExpiresAt
	}
	if !expires.After(time.Now()) {
		writeErr(w, 400, "SMS 会话已过期")
		return
	}
	state := &s.smsSession
	state.updateMu.Lock()
	defer state.updateMu.Unlock()
	changed := state.cookieHeader() != header
	state.mu.RLock()
	changed = changed || state.project != project
	state.mu.RUnlock()
	if changed {
		if err := notify.ValidateSMSSession(r.Context(), header, project); err != nil {
			state.mu.Lock()
			state.lastError = "SMS 会话验证失败：" + err.Error()
			state.mu.Unlock()
			status := http.StatusBadGateway
			if notify.IsPermanent(err) {
				status = http.StatusUnauthorized
			}
			writeErr(w, status, err.Error())
			return
		}
	}
	state.mu.Lock()
	state.cookie, state.expiresAt, state.project = header, expires, project
	refresh := changed || time.Since(state.lastImported) > 10*time.Minute
	state.mu.Unlock()
	if refresh {
		s.startSMSImport()
	}
	s.smsSessionStatus(w, r)
}

func (s *Server) clearSMSSession(w http.ResponseWriter, r *http.Request) {
	s.smsSession.updateMu.Lock()
	s.smsSession.mu.Lock()
	s.smsSession.cookie = ""
	s.smsSession.expiresAt = time.Time{}
	s.smsSession.mu.Unlock()
	s.smsSession.updateMu.Unlock()
	s.smsSessionStatus(w, r)
}

func (s *Server) refreshSMSBindings(w http.ResponseWriter, r *http.Request) {
	if s.smsSession.cookieHeader() == "" {
		writeErr(w, 409, "请先通过扩展同步 SMS 会话")
		return
	}
	s.startSMSImport()
	s.smsSessionStatus(w, r)
}

func (s *Server) smsSourceOrigin() string {
	if s.ssoEnabled() {
		return strings.TrimSuffix(s.sso.cfg.PublicOrigin, "/")
	}
	if s.m != nil && s.m.pg != nil {
		if value, _, _ := s.m.pg.GetSetting(settingNotifyPublicBaseURL); value != "" {
			if origin, err := url.Parse(value); err == nil && origin.Host != "" {
				return origin.Scheme + "://" + origin.Host
			}
		}
	}
	return "http://127.0.0.1:8787"
}

func (s *Server) startSMSImport() {
	state := &s.smsSession
	state.mu.Lock()
	if state.importing || state.cookie == "" || time.Now().After(state.expiresAt) {
		state.mu.Unlock()
		return
	}
	cookie, project := state.cookie, state.project
	state.importing = true
	state.lastError = ""
	state.mu.Unlock()
	go func() {
		base := s.ctx
		if base == nil {
			base = context.Background()
		}
		ctx, cancel := context.WithTimeout(base, 4*time.Minute)
		defer cancel()
		names, err := s.m.pg.SMSFindingNames(ctx)
		var bindings map[string]notify.SMSBinding
		if err == nil {
			bindings, err = notify.DiscoverSMSBindings(ctx, cookie, project, s.smsSourceOrigin(), names)
		}
		state.updateMu.Lock()
		defer state.updateMu.Unlock()
		state.mu.RLock()
		current := state.cookie == cookie && state.project == project && time.Now().Before(state.expiresAt)
		state.mu.RUnlock()
		if err == nil && current {
			err = s.m.pg.ConfigureSMSSync(ctx, project, s.smsSourceOrigin(), bindings)
		}
		state.mu.Lock()
		state.importing = false
		if current {
			if err != nil {
				state.lastError = fmt.Sprintf("SMS 关联同步失败：%v", err)
			} else {
				state.lastImported = time.Now()
				state.matched = len(bindings)
			}
		}
		state.mu.Unlock()
	}()
}
