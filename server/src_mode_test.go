package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestSRCHTTPRealEvidenceScopeRedirectAndVerdict(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	var hits atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, "unexpected") }))
	defer outside.Close()
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, outside.URL, 302)
			return
		}
		if r.URL.Path == "/error" {
			w.WriteHeader(500)
			fmt.Fprint(w, "bad parameter")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"result":"observed","auth":%t}`, r.Header.Get("Authorization") != "")
	}))
	defer inside.Close()
	task, err := s.m.CreateTaskWithOptions("SRC integration", "offline local fixture", db.TaskCreateOptions{Mode: db.ModeSRC, SRCConfig: db.SRCConfig{AllowedHosts: []string{inside.URL}, MaxRequests: 8}})
	if err != nil {
		t.Fatal(err)
	}
	id := mustSRCID(t, task.ID)
	t.Cleanup(func() { s.m.pg.DeleteTask(id) })
	p := &agent.SRCPolicy{TaskID: id, Config: task.SRCConfig}
	ctx := context.Background()
	tool := s.srcHTTPTool(p, agent.RunInfo{TaskID: id})
	call := func(url string) string {
		out := workflowCall(t, ctx, tool, map[string]any{"url": url}, false)
		var v struct {
			EvidenceID string `json:"evidence_id"`
		}
		if err := json.Unmarshal([]byte(out), &v); err != nil || v.EvidenceID == "" {
			t.Fatal(out, err)
		}
		return v.EvidenceID
	}
	one := call(inside.URL + "/normal")
	two := call(inside.URL + "/error")
	redirect := call(inside.URL + "/redirect")
	workflowCall(t, ctx, tool, map[string]any{"url": outside.URL}, true)
	if hits.Load() != 0 {
		t.Fatal("redirect/allowlist escaped")
	}
	e, err := s.m.pg.SRCGetEvidence(ctx, id, one)
	if err != nil || !strings.Contains(e.Response, `"result":"observed"`) || !strings.Contains(e.Request, "GET /normal") || e.RequestHash != srcHash([]byte(e.Request)) {
		t.Fatal(e, err)
	}
	if r, err := s.m.pg.SRCGetEvidence(ctx, id, redirect); err != nil || r.Status != 302 {
		t.Fatal(r, err)
	}
	finding := s.srcFindingTool(p, agent.RunInfo{TaskID: id})
	args := map[string]any{"name": "test", "vulnclass": "A01", "severity": "high", "summary": "Observed fixture behavior", "verification_status": "verified", "evidence_ids": []string{two}}
	workflowCall(t, ctx, finding, args, true)
	args["evidence_ids"] = []string{one, two}
	workflowCall(t, ctx, finding, args, true) // a normal 200 plus a proof 500 cannot establish high-impact success
	args["severity"] = "medium"
	out := workflowCall(t, ctx, finding, args, false)
	if !strings.Contains(out, "finding recorded") {
		t.Fatal(out)
	}
	args["evidence_ids"] = []string{"invented", two}
	workflowCall(t, ctx, finding, args, true)
	other, err := s.m.CreateTaskWithOptions("other", "other", db.TaskCreateOptions{Mode: db.ModeSRC, SRCConfig: db.SRCConfig{AllowedHosts: []string{inside.URL}}})
	if err != nil {
		t.Fatal(err)
	}
	otherID := mustSRCID(t, other.ID)
	t.Cleanup(func() { s.m.pg.DeleteTask(otherID) })
	if _, err := s.m.pg.SRCGetEvidence(ctx, otherID, one); err == nil {
		t.Fatal("cross-task evidence exposed")
	}
}

func mustSRCID(t *testing.T, raw string) int64 {
	t.Helper()
	id, err := parseTaskID(raw)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSRCSeedPreservesDefaultPrompts(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	before := map[string]string{}
	for _, key := range []string{"planner", "worker", "reporter"} {
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatal(key, err)
		}
		before[key], _ = pg.CurrentPrompt(a.ID)
	}
	s.seedSRCMode()
	s.seedSRCMode()
	for key, want := range before {
		a, _ := pg.GetAgentByKey(key)
		got, _ := pg.CurrentPrompt(a.ID)
		if got != want {
			t.Fatal("default prompt overwritten", key)
		}
	}
	for _, key := range []string{"src_planner", "src_worker", "src_reporter"} {
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatal(key, err)
		}
		prompt, _ := pg.CurrentPrompt(a.ID)
		if prompt == "" {
			t.Fatal("missing prompt", key)
		}
	}
}
