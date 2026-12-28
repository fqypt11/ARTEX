package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestFindingShareTokenIsNotAdminCredential(t *testing.T) {
	token, hash, err := newFindingShareToken()
	if err != nil || len(hash) != 32 || !bytes.Equal(hash, findingShareHash(token)) {
		t.Fatal("invalid capability generation", err)
	}
	other, _, _ := newFindingShareToken()
	if other == token {
		t.Fatal("reused capability")
	}
	for _, value := range []string{"", "fs_", strings.Repeat("x", 46), "fs_" + strings.Repeat("!", 43)} {
		if findingShareHash(value) != nil {
			t.Fatal("accepted malformed capability")
		}
	}
	s := &Server{jwtKey: []byte("test-admin-signing-key")}
	for _, header := range []string{"Authorization", findingShareHeader} {
		called := false
		h := s.requireAuth(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
		r := httptest.NewRequest("PATCH", "/api/exploration/findings/801", strings.NewReader(`{"status":"fixed"}`))
		if header == "Authorization" {
			r.Header.Set(header, "Bearer "+token)
		} else {
			r.Header.Set(header, token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if called || w.Code != 401 {
			t.Fatal("share capability authorized administrator API", w.Code)
		}
	}
}

func TestSharedRetestDTOHidesConversationAndSnapshot(t *testing.T) {
	cid := int64(123)
	in := &db.FindingRetest{ConversationID: &cid, Snapshot: json.RawMessage(`{"private":"snapshot"}`), Notes: "admin secret", Error: "SQL or config secret", Summary: "result"}
	out := sharedRetest(in)
	b, _ := json.Marshal(out)
	for _, secret := range []string{"123", "snapshot", "admin secret", "SQL or config secret"} {
		if bytes.Contains(b, []byte(secret)) {
			t.Fatal("shared history leaks private field", secret)
		}
	}
	if in.ConversationID == nil || in.Notes == "" || out.Summary != "result" {
		t.Fatal("sanitization mutated source or lost result")
	}
}

func TestFindingSharePermanentLifecycle(t *testing.T) {
	s, fid := newRetestServer(t)
	s.jwtKey = []byte("test-admin-signing-key")
	admin, _ := signJWT(s.jwtKey)
	h := s.Handler()
	base := "/api/exploration/findings/" + strconv.FormatInt(fid, 10)
	call := func(method, path, credential, body string, isAdmin bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if isAdmin {
			r.Header.Set("Authorization", "Bearer "+credential)
		} else {
			r.Header.Set(findingShareHeader, credential)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, body := range []string{`{}`, `{"expires_in_days":0}`} {
		w := call("POST", base+"/shares", admin, body, true)
		if w.Code != 201 {
			t.Fatalf("create permanent share: %d %s", w.Code, w.Body)
		}
		var result struct {
			Share db.FindingShare `json:"share"`
			Path  string          `json:"path"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Share.ExpiresAt != nil {
			t.Fatalf("permanent expiry must be null: %s, %v", w.Body, err)
		}
		token := strings.Split(result.Path, "#access=")[1]
		shared := "/api/shared/findings/" + strconv.FormatInt(fid, 10)
		if w := call("GET", shared, token, "", false); w.Code != 200 || !strings.Contains(w.Body.String(), `"expires_at":null`) {
			t.Fatalf("permanent share unavailable: %d %s", w.Code, w.Body)
		}
		if _, _, _, err := s.m.pg.CreateSharedFindingRetest(t.Context(), fid, result.Share.ID); err != nil {
			t.Fatalf("permanent share cannot create retest: %v", err)
		}
		if w := call("DELETE", base+"/shares/"+strconv.FormatInt(result.Share.ID, 10), admin, "", true); w.Code != 200 {
			t.Fatal("permanent share revocation failed", w.Body)
		}
		if w := call("GET", shared, token, "", false); w.Code != 401 {
			t.Fatal("revoked permanent share accepted", w.Code)
		}
		if _, _, _, err := s.m.pg.CreateSharedFindingRetest(t.Context(), fid, result.Share.ID); err != db.ErrFindingShareUnavailable {
			t.Fatalf("revoked permanent share can create retest: %v", err)
		}
	}
	for _, body := range []string{`{"expires_in_days":-1}`, `{"expires_in_days":31}`} {
		if w := call("POST", base+"/shares", admin, body, true); w.Code != 400 {
			t.Fatalf("invalid expiry accepted: %d", w.Code)
		}
	}
}

func TestFindingShareScopeLifecycleAndRetest(t *testing.T) {
	s, fid := newRetestServer(t)
	s.jwtKey = []byte("test-admin-signing-key")
	h := s.Handler()
	admin, _ := signJWT(s.jwtKey)
	call := func(method, path, token, body string, administrator bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if administrator {
			r.Header.Set("Authorization", "Bearer "+token)
		} else if token != "" {
			r.Header.Set(findingShareHeader, token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	base := "/api/exploration/findings/" + strconv.FormatInt(fid, 10)
	shared := "/api/shared/findings/" + strconv.FormatInt(fid, 10)
	w := call("POST", base+"/shares", admin, `{"expires_in_days":7}`, true)
	if w.Code != 201 {
		t.Fatalf("create share %d %s", w.Code, w.Body)
	}
	var created struct {
		Share db.FindingShare `json:"share"`
		Path  string          `json:"path"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(created.Path, "#access=")
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "/share/finding/?id=") {
		t.Fatal("invalid share URL")
	}
	token := parts[1]
	var persisted []byte
	if err := s.m.pg.QueryRow(`SELECT token_hash FROM finding_shares WHERE id=$1`, created.Share.ID).Scan(&persisted); err != nil || !bytes.Equal(persisted, findingShareHash(token)) {
		t.Fatal("capability not stored as a hash", err)
	}
	for _, tc := range []struct {
		method, path, credential, body string
		want                           int
	}{
		{"GET", shared, "", "", 401},
		{"GET", shared, token, "", 200},
		{"GET", shared + "?context_task=999999", token, "", 200},
		{"GET", shared + "/retests", token, "", 200},
		{"GET", "/api/shared/findings/999999999", token, "", 401},
		{"PATCH", shared, token, `{"status":"fixed"}`, 405},
		{"DELETE", shared, token, "", 405},
		{"GET", shared + "/traffic", token, "", 404},
		{"GET", shared + "/lineage", token, "", 404},
		{"GET", shared + "/shares", token, "", 404},
		{"GET", "/api/settings", token, "", 401},
		{"PATCH", base, token, `{"status":"fixed"}`, 401},
		{"POST", base + "/retests", token, `{}`, 401},
		{"POST", shared + "/retests", token, `{"notes":"change another finding"}`, 400},
		{"POST", shared + "/retests", token, `{"finding_id":1}`, 400},
		{"POST", shared + "/retests", token, `{"verdict":"fixed","status":"fixed","auto_update_status":true}`, 400},
		{"POST", shared + "/retests", token, `{} {}`, 400},
	} {
		w := call(tc.method, tc.path, tc.credential, tc.body, false)
		if w.Code != tc.want {
			t.Errorf("%s %s = %d, want %d: %s", tc.method, tc.path, w.Code, tc.want, w.Body)
		}
		if tc.path == shared && w.Code == 200 {
			for _, field := range []string{"task_description", "task_id", "conversation_id", "token_hash"} {
				if strings.Contains(w.Body.String(), field) {
					t.Errorf("share detail leaks %s", field)
				}
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Error("share detail is cacheable")
			}
		}
	}
	if w := call("GET", shared, admin, "", true); w.Code != 401 {
		t.Fatal("admin JWT substituted for share capability")
	}
	if w := call("GET", base+"/shares", admin, "", true); w.Code != 200 || strings.Contains(w.Body.String(), token) {
		t.Fatal("admin share listing leaks raw credential")
	}

	var calls int
	setRetestProvider(s, retestProvider{complete: func(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		calls++
		if calls > 2 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("已保存")}}, "end_turn", llm.Usage{}, nil
		}
		name, input := "get_finding_retest_context", `{}`
		if calls == 2 {
			name, input = "record_finding_retest_result", `{"verdict":"fixed","summary":"修复验证通过","evidence":"正常对照可用，原问题已无法复现"}`
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: strconv.Itoa(calls), Name: name, Input: json.RawMessage(input)}}}, "tool_use", llm.Usage{}, nil
	}})
	w = call("POST", shared+"/retests", token, `{}`, false)
	if w.Code != 202 {
		t.Fatalf("shared retest %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, s)
	f, _ := s.m.pg.GetFinding(fid)
	rows, err := s.m.pg.ListFindingRetests(fid)
	if err != nil || len(rows) != 1 || !rows[0].ApplyStatus || rows[0].Verdict != "fixed" || rows[0].Status != "completed" || f.Status != db.FindingFixed || f.Evidence != "original proof" {
		t.Fatalf("shared retest did not apply verified result: f=%+v rows=%+v err=%v", f, rows, err)
	}
	w = call("GET", shared+"/retests", token, "", false)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"conversation_id":null`) || strings.Contains(w.Body.String(), `"snapshot"`) {
		t.Fatal("bad shared history", w.Body)
	}
	if w := call("POST", shared+"/retests", token, `{}`, false); w.Code != 429 {
		t.Fatal("shared retest cooldown not enforced", w.Code)
	}
	if _, err := s.m.pg.Exec(`UPDATE finding_shares SET expires_at=$1 WHERE id=$2`, time.Now().Add(-time.Minute), created.Share.ID); err != nil {
		t.Fatal(err)
	}
	if w := call("GET", shared, token, "", false); w.Code != 401 {
		t.Fatal("expired share accepted", w.Code)
	}
	_, _ = s.m.pg.Exec(`UPDATE finding_shares SET expires_at=now()+interval '1 day' WHERE id=$1`, created.Share.ID)
	w = call("DELETE", base+"/shares/"+strconv.FormatInt(created.Share.ID, 10), admin, "", true)
	if w.Code != 200 {
		t.Fatal("revoke", w.Body)
	}
	if w := call("GET", shared, token, "", false); w.Code != 401 {
		t.Fatal("revoked share accepted", w.Code)
	}
	if _, _, _, err := s.m.pg.CreateSharedFindingRetest(t.Context(), fid, created.Share.ID); err != db.ErrFindingShareUnavailable {
		t.Fatal("transaction accepted revoked share", err)
	}
}
