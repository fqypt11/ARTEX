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
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestSRCSecopsIdentityScopeAndEvidence(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	var hits atomic.Int32
	business := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "session=fixture-private-cookie")
		fmt.Fprintf(w, `{"auth":%t,"token":"fixture-private-token","items":[1]}`, r.Header.Get("Authorization") != "")
	}))
	defer business.Close()
	const bridgeKey = "fixture-backend-key-32-characters-long"
	const accessKey = "fixture-mcp-access-key-32-characters-long"
	bridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/src/authorize" || r.Header.Get("X-Secops-Bridge-Key") != bridgeKey || r.Header.Get("Authorization") != "Bearer "+accessKey {
			w.WriteHeader(403)
			return
		}
		var input struct {
			Binding  string `json:"binding_ref"`
			Task     string `json:"task_ref"`
			Identity string `json:"identity_ref"`
			Request  struct {
				Params map[string]string `json:"pathParameters"`
				Query  map[string]any    `json:"query"`
			} `json:"request"`
		}
		_ = json.NewDecoder(r.Body).Decode(&input)
		if input.Binding != "binding-one" || input.Task != "task-one" {
			w.WriteHeader(403)
			return
		}
		headers := map[string]string{"Accept": "application/json"}
		if input.Identity != "anonymous" {
			headers["Authorization"] = "Bearer header.payload.signature"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"method": "GET", "url": business.URL + "/score/items/" + input.Request.Params["id"], "headers": headers, "identity_ref": input.Identity})
	}))
	defer bridge.Close()
	env, _ := json.Marshal(map[string]string{"Authorization": "Bearer " + accessKey, "X-Secops-Bridge-Key": bridgeKey})
	mid, err := s.m.pg.SaveMCP(&db.MCPServer{Name: "secops-src-fixture", Transport: "http", URL: bridge.URL + "/mcp", Env: env, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.DeleteMCP(mid) })
	ep := db.SRCSecopsEndpoint{ID: "endpoint-one", Method: "GET", URL: business.URL + "/score/items/{id}", CodePath: "/items/{id}"}
	ep.RouteExtraction.Status = "resolved"
	ep.Policy.Classification = "safe_read"
	snapshot := db.SRCSecopsSnapshot{ManifestID: "manifest-one", EndpointTotal: 2, Endpoints: []db.SRCSecopsEndpoint{ep}, Accounts: []db.SRCSecopsAccount{{ID: "account-one", Name: "installer"}}}
	snapshot.Service.ID = "service-one"
	snapshot.Scope.Origin = business.URL
	snapshot.Scope.PathPrefix = "/score/"
	mutation := ep
	mutation.ID = "mutation-one"
	mutation.Policy.Classification = "mutation"
	snapshot.Endpoints = append(snapshot.Endpoints, mutation)
	b := &db.SRCSecopsBinding{ServerID: mid, TaskRef: "task-one", BindingRef: "binding-one", ExpiresAt: time.Now().Add(time.Hour), Snapshot: snapshot}
	cfg := db.SRCConfig{AllowedHosts: []string{business.URL}, AllowedOrigins: []string{business.URL}, PathPrefixes: []string{"/score/"}, MaxRequests: 10, Secops: &db.SRCSecopsSource{MCPServerID: mid, ServiceID: "service-one", ManifestID: "manifest-one"}}
	task, err := s.m.CreateTaskWithOptions("SRC secops fixture", "local fixture", db.TaskCreateOptions{Mode: db.ModeSRC, SRCConfig: cfg, SecopsBinding: b})
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustSRCID(t, task.ID)
	t.Cleanup(func() { s.m.pg.DeleteTask(taskID) })
	p := &agent.SRCPolicy{TaskID: taskID, Config: task.SRCConfig}
	tool := s.srcHTTPTool(p, agent.RunInfo{TaskID: taskID})
	args := map[string]any{"url": business.URL + "/score/items/1", "endpoint_id": "endpoint-one"}
	anonymous := workflowCall(t, context.Background(), tool, args, false)
	args["identity_ref"] = "account-one"
	logged := workflowCall(t, context.Background(), tool, args, false)
	for _, out := range []string{anonymous, logged} {
		if strings.Contains(out, "fixture-private") || strings.Contains(out, "header.payload.signature") {
			t.Fatal("model output leaked credentials", out)
		}
	}
	var a, bout struct {
		ID string `json:"evidence_id"`
	}
	_ = json.Unmarshal([]byte(anonymous), &a)
	_ = json.Unmarshal([]byte(logged), &bout)
	if a.ID == "" || bout.ID == "" || a.ID == bout.ID {
		t.Fatal("missing paired evidence")
	}
	ae, err := s.m.pg.SRCGetEvidence(context.Background(), taskID, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	le, err := s.m.pg.SRCGetEvidence(context.Background(), taskID, bout.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ae.Request, "Authorization:") || !strings.Contains(le.Request, "Authorization: Bearer header.payload.signature") || ae.IdentityRef != "anonymous" || le.IdentityRef != "account-one" {
		t.Fatal("identity isolation failed", ae.IdentityRef, le.IdentityRef)
	}
	baseline := hits.Load()
	for _, extra := range []map[string]any{
		{"url": business.URL + "/other/items/1"}, {"url": business.URL + "/score/items/%252e%252e"},
		{"url": business.URL + "/score/another/1"}, {"identity_ref": "foreign-account"},
		{"endpoint_id": "mutation-one"}, {"headers": map[string]string{"Authorization": "Bearer injected"}},
	} {
		bad := map[string]any{"url": business.URL + "/score/items/1", "endpoint_id": "endpoint-one"}
		for k, v := range extra {
			bad[k] = v
		}
		workflowCall(t, context.Background(), tool, bad, true)
	}
	if hits.Load() != baseline {
		t.Fatal("rejected requests reached business target")
	}
	// Failure after authorization still creates durable evidence, without a response.
	business.Close()
	args["identity_ref"] = "anonymous"
	failed := workflowCall(t, context.Background(), tool, args, false)
	var fv struct {
		ID     string `json:"evidence_id"`
		Error  string `json:"request_error"`
		Status int    `json:"status"`
	}
	_ = json.Unmarshal([]byte(failed), &fv)
	if fv.ID == "" || fv.Error == "" || fv.Status != 0 {
		t.Fatal("failed dispatch lost evidence", failed)
	}
	persisted, err := s.m.pg.SRCGetEvidence(context.Background(), taskID, fv.ID)
	if err != nil || persisted.RequestError == "" {
		t.Fatal("failed evidence not durable", err)
	}
}

func TestSRCSecopsModelRedaction(t *testing.T) {
	text := "Authorization: Bearer top-secret-value\r\nSet-Cookie: sid=private\r\n\r\n{\"token\":\"private-token\",\"name\":\"ok\"}"
	clean := srcRedact(text)
	for _, secret := range []string{"top-secret-value", "sid=private", "private-token"} {
		if strings.Contains(clean, secret) {
			t.Fatal("secret was not redacted")
		}
	}
	if !strings.Contains(clean, `"name":"ok"`) {
		t.Fatal("unrelated evidence lost")
	}
}

func TestSRCSecopsAnonymousCannotUseAuthVariant(t *testing.T) {
	s := &Server{}
	err := s.srcAuthorize(context.Background(), &agent.SRCPolicy{}, &srcHTTPArgs{IdentityRef: "foreign"})
	if err == nil {
		t.Fatal("identity without binding accepted")
	}
}

func TestSRCSecopsPreflightPersistsSnapshotBeforeExecution(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	const bridgeKey = "preflight-bridge-key-longer-than-32-characters"
	snapshot := db.SRCSecopsSnapshot{ManifestID: "manifest-preflight", EndpointTotal: 1, Accounts: []db.SRCSecopsAccount{{ID: "account-one", Name: "installer"}}}
	snapshot.Service.ID = "service-one"
	snapshot.Service.Environment = "test"
	snapshot.Scope.Origin = "https://api-test.sigencloud.com"
	snapshot.Scope.PathPrefix = "/score/"
	ep := db.SRCSecopsEndpoint{ID: "endpoint-one", Method: "GET", URL: "https://api-test.sigencloud.com/score/items/{id}", CodePath: "/items/{id}"}
	ep.Policy.Classification = "safe_read"
	ep.RouteExtraction.Status = "resolved"
	snapshot.Endpoints = []db.SRCSecopsEndpoint{ep}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/src/bind" {
			if r.Header.Get("X-Secops-Bridge-Key") != bridgeKey {
				w.WriteHeader(403)
				return
			}
			var input struct {
				TaskRef string `json:"task_ref"`
			}
			_ = json.NewDecoder(r.Body).Decode(&input)
			_ = json.NewEncoder(w).Encode(map[string]any{"binding_ref": "binding-preflight", "task_ref": input.TaskRef, "expires_at": time.Now().Add(time.Hour), "snapshot": snapshot})
			return
		}
		var input struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&input)
		if input.Method == "notifications/initialized" {
			w.WriteHeader(202)
			return
		}
		result := map[string]any{}
		if input.Method == "initialize" {
			result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "secops-fixture", "version": "1"}}
		} else {
			result = map[string]any{"content": []map[string]string{{"type": "text", "text": `{"manifest_id":"manifest-preflight"}`}}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": input.ID, "result": result})
	}))
	defer backend.Close()
	env, _ := json.Marshal(map[string]string{"Authorization": "Bearer fixture", "X-Secops-Bridge-Key": bridgeKey})
	mid, err := s.m.pg.SaveMCP(&db.MCPServer{Name: "preflight-fixture", Transport: "http", URL: backend.URL + "/mcp", Env: env, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.DeleteMCP(mid) })
	cfg := db.SRCConfig{AllowedHosts: []string{"api-test.sigencloud.com"}, Secops: &db.SRCSecopsSource{MCPServerID: mid, ServiceID: "service-one"}}
	binding, prepared, err := s.prepareSecopsSource(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared.PathPrefixes) != 1 || prepared.PathPrefixes[0] != "/score/" || prepared.Secops.ManifestID != "manifest-preflight" {
		t.Fatal("scope was not narrowed", prepared)
	}
	task, err := s.m.CreateTaskWithOptions("preflight fixture", "local fixture", db.TaskCreateOptions{Mode: db.ModeSRC, SRCConfig: prepared, SecopsBinding: binding})
	if err != nil {
		t.Fatal(err)
	}
	id := mustSRCID(t, task.ID)
	t.Cleanup(func() { s.m.pg.DeleteTask(id) })
	loaded, err := s.m.pg.SRCSecopsBinding(context.Background(), id)
	if err != nil || loaded.Snapshot.EndpointTotal != 1 || loaded.BindingRef != "binding-preflight" {
		t.Fatal("binding was not atomically saved", err)
	}
	wire, _ := json.Marshal(loaded)
	if strings.Contains(string(wire), "binding-preflight") || strings.Contains(string(wire), bridgeKey) {
		t.Fatal("private binding leaked into public JSON")
	}
	cfg.AllowedHosts = []string{"outside.invalid"}
	if _, _, err = s.prepareSecopsSource(context.Background(), cfg); err == nil {
		t.Fatal("source expanded user scope")
	}
}
