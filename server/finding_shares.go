package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const findingShareHeader = "X-Finding-Share"

type findingShareContextKey struct{}

func newFindingShareToken() (string, []byte, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", nil, err
	}
	token := "fs_" + base64.RawURLEncoding.EncodeToString(secret)
	hash := sha256.Sum256([]byte(token))
	return token, hash[:], nil
}

func findingShareHash(token string) []byte {
	if len(token) != 46 || !strings.HasPrefix(token, "fs_") {
		return nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(token[3:]); err != nil || len(b) != 32 {
		return nil
	}
	hash := sha256.Sum256([]byte(token))
	return hash[:]
}

func (s *Server) registerFindingShares(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/exploration/findings/{id}/shares", s.listFindingShares)
	mux.HandleFunc("POST /api/exploration/findings/{id}/shares", s.createFindingShare)
	mux.HandleFunc("DELETE /api/exploration/findings/{id}/shares/{share_id}", s.revokeFindingShare)
}

func (s *Server) listFindingShares(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListFindingShares(r.Context(), id)
	if err != nil {
		writeErr(w, 500, "无法读取分享链接")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"shares": items})
}

func (s *Server) createFindingShare(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		ExpiresInDays int `json:"expires_in_days"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	if req.ExpiresInDays < 0 || req.ExpiresInDays > 30 {
		writeErr(w, 400, "有效期应为 0（永久有效）或 1 至 30 天")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	token, hash, err := newFindingShareToken()
	if err != nil {
		writeErr(w, 500, "无法生成分享链接")
		return
	}
	var expires time.Time
	if req.ExpiresInDays > 0 {
		expires = time.Now().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
	}
	share, err := pg.CreateFindingShare(r.Context(), id, hash, expires)
	if err != nil {
		writeErr(w, 500, "无法生成分享链接")
		return
	}
	if share == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	// A fragment never reaches HTTP access logs or Referer headers. The browser
	// sends it only in a scoped header; it is never an administrator JWT.
	path := "/share/finding/?id=" + strconv.FormatInt(id, 10) + "#access=" + token
	writeJSON(w, http.StatusCreated, map[string]any{"share": share, "path": path})
}

func (s *Server) revokeFindingShare(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	sid, sidOK := pathInt(r, "share_id")
	if !ok || !sidOK || id <= 0 || sid <= 0 {
		writeErr(w, 400, "bad share id")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	found, err := pg.RevokeFindingShare(r.Context(), id, sid)
	if err != nil {
		writeErr(w, 500, "无法撤销分享链接")
		return
	}
	if !found {
		writeErr(w, 404, "share not found")
		return
	}
	writeJSON(w, 200, map[string]bool{"revoked": true})
}

// Separate mux with an explicit allowlist. It never calls the administrator mux
// or accepts an admin cookie as a substitute for the single-finding capability.
func (s *Server) sharedFindingHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /api/shared/findings/{id}", s.requireFindingShare(http.HandlerFunc(s.getSharedFinding)))
	mux.Handle("GET /api/shared/findings/{id}/retests", s.requireFindingShare(http.HandlerFunc(s.listSharedFindingRetests)))
	mux.Handle("POST /api/shared/findings/{id}/retests", s.requireFindingShare(http.HandlerFunc(s.startSharedFindingRetest)))
	return mux
}

func (s *Server) requireFindingShare(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if s.ssoEnabled() {
			p, err := s.principal(r)
			if err != nil {
				writeErr(w, 503, errDataSourceUnavailable)
				return
			}
			if p == nil {
				writeJSON(w, 401, map[string]any{"error": "请先使用公司 SSO 登录", "sso_required": true})
				return
			}
			if p.User.Role != "admin" && p.User.Role != "developer" {
				writeErr(w, 403, "该账号无权查看漏洞")
				return
			}
			if !s.checkSessionCSRF(w, r, p) {
				return
			}
		}
		id, ok := pathInt(r, "id")
		hash := findingShareHash(r.Header.Get(findingShareHeader))
		if !ok || id <= 0 || hash == nil {
			writeErr(w, http.StatusUnauthorized, db.ErrFindingShareUnavailable.Error())
			return
		}
		pg := s.pg(w)
		if pg == nil {
			return
		}
		share, err := pg.FindFindingShare(r.Context(), id, hash)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "分享服务暂时不可用")
			return
		}
		if share == nil {
			writeErr(w, http.StatusUnauthorized, db.ErrFindingShareUnavailable.Error())
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), findingShareContextKey{}, share)))
	})
}

func (s *Server) getSharedFinding(w http.ResponseWriter, r *http.Request) {
	share := r.Context().Value(findingShareContextKey{}).(*db.FindingShare)
	f, err := s.m.pg.GetFinding(share.FindingID)
	if err != nil {
		writeErr(w, 503, "漏洞详情暂时不可用")
		return
	}
	if f == nil {
		writeErr(w, 404, "分享漏洞已不存在")
		return
	}
	// Deliberately exclude task descriptions, task links, graph nodes, workspace
	// files, asset credentials, raw traffic, and agent conversations.
	writeJSON(w, 200, map[string]any{
		"finding": map[string]any{"id": strconv.FormatInt(f.ID, 10), "name": f.Name,
			"vulnclass": f.VulnClass, "severity": f.Severity, "status": f.Status,
			"summary": f.Summary, "evidence": f.Evidence, "report": f.Report, "ts": f.CreatedAt},
		"expires_at": share.ExpiresAt,
	})
}

func sharedRetest(in *db.FindingRetest) *db.FindingRetest {
	out := *in
	out.ConversationID, out.Snapshot, out.Notes = nil, nil, ""
	if out.Error != "" {
		out.Error = "本次复测未成功完成，请联系平台管理员确认原因。"
	}
	return &out
}

func (s *Server) listSharedFindingRetests(w http.ResponseWriter, r *http.Request) {
	share := r.Context().Value(findingShareContextKey{}).(*db.FindingShare)
	items, err := s.m.pg.ListFindingRetests(share.FindingID)
	if err != nil {
		writeErr(w, 503, "复测记录暂时不可用")
		return
	}
	for i := range items {
		items[i] = sharedRetest(items[i])
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) startSharedFindingRetest(w http.ResponseWriter, r *http.Request) {
	// No free-form agent instructions or user-controlled target/snapshot/status.
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	var body struct{}
	if err := dec.Decode(&body); err != nil && err != io.EOF {
		writeErr(w, 400, "复测请求只能包含空对象")
		return
	}
	if err := dec.Decode(&body); err != io.EOF {
		writeErr(w, 400, "复测请求格式错误")
		return
	}
	share := r.Context().Value(findingShareContextKey{}).(*db.FindingShare)
	s.startFindingRetestWithShare(w, r, share)
}
