package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
)

func (s *Server) seedSRCMode() {
	pg := s.m.pg
	for _, v := range []struct{ key, name, role, prompt, base string }{
		{"src_planner", "规划（黑盒 SRC）", "planner", agent.SRCPlannerPrompt, "planner"},
		{"src_worker", "执行（黑盒 SRC）", "worker", agent.SRCWorkerPrompt, "worker"},
		{"src_reporter", "报告撰写（黑盒 SRC）", "assistant", agent.SRCReporterPrompt, "reporter"},
	} {
		_, err := pg.Exec(`INSERT INTO agents(key,name,description,role,builtin,enabled,max_turns,run_seconds) VALUES($1,$2,'SRC 独立配置；仅使用当前任务证据与受控工具',$3,true,true,40,1200) ON CONFLICT(key) DO NOTHING`, v.key, v.name, v.role)
		if err != nil {
			log.Printf("[src] seed %s: %v", v.key, err)
			continue
		}
		a, err := pg.GetAgentByKey(v.key)
		if err != nil || a == nil {
			continue
		}
		if err = pg.SeedPromptIfEmpty(a.ID, v.prompt); err != nil {
			log.Printf("[src] prompt: %v", err)
		}
		_, err = pg.Exec(`INSERT INTO agent_prompt_vars(agent_id,var_name,description,example,source) SELECT $1,v.var_name,v.description,v.example,v.source FROM agent_prompt_vars v JOIN agents a ON a.id=v.agent_id WHERE a.key=$2 ON CONFLICT(agent_id,var_name) DO NOTHING`, a.ID, v.base)
		if err != nil {
			log.Printf("[src] vars: %v", err)
		}
		flag := "src_bindings_v1_" + v.key
		if done, _, _ := pg.GetSetting(flag); done != "true" {
			var names []string
			switch v.key {
			case "src_planner":
				names = []string{"graph_overview", "list_facts", "list_findings", "node_detail", "add_intent", "record_fact"}
			case "src_worker":
				names = []string{"graph_overview", "list_facts", "list_findings", "node_detail", "record_fact"}
			case "src_reporter":
				names = []string{"get_task_node_detail", "list_task_findings", "get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces", "get_task_graph"}
			}
			if err = pg.AddAgentToToolBinding(v.key, names); err == nil {
				_ = pg.SetSetting(flag, "true")
			}
		}
	}
	// The SRC reporter has its own trigger. Default triggers are never rewritten.
	if done, _, _ := pg.GetSetting("src_reporter_trigger_v1"); done != "true" {
		_, err := pg.CreateTrigger(&db.AgentTrigger{AgentKey: "src_reporter", Enabled: true, OnToolCall: true, ToolNames: []string{"src_report_finding"}, ToolCallMessage: "请只为上方本次新增发现写 SRC 报告，读取 src_finding_evidence 和 src_get_evidence 核实真实报文，最后 src_update_report 保存。不要重新探测。"})
		if err == nil {
			_ = pg.SetAgentTriggerBehavior("src_reporter", "parallel", "none", 3)
			_ = pg.SetSetting("src_reporter_trigger_v1", "true")
		}
	}
	agent.SRCPolicyResolver = func(ri agent.RunInfo) *agent.SRCPolicy {
		id := ri.TaskID
		if id > 0 {
			t := s.m.ResolveTask(strconv.FormatInt(id, 10))
			if t == nil || t.Mode != db.ModeSRC {
				return nil
			}
			return &agent.SRCPolicy{TaskID: id, Config: t.SRCConfig}
		}
		if id == 0 && strings.HasPrefix(ri.SessionID, "conv-") {
			cid, _ := strconv.ParseInt(strings.TrimPrefix(ri.SessionID, "conv-"), 10, 64)
			_ = pg.QueryRow(`SELECT COALESCE(src_task_id,0) FROM conversations WHERE id=$1`, cid).Scan(&id)
		}
		if id <= 0 {
			return nil
		}
		t, err := pg.GetTask(id)
		if err != nil {
			return &agent.SRCPolicy{TaskID: id, Error: "任务访问策略读取失败"}
		}
		if t == nil {
			return &agent.SRCPolicy{TaskID: id, Error: "任务不存在"}
		}
		if t.Mode != db.ModeSRC {
			return nil
		}
		return &agent.SRCPolicy{TaskID: id, Config: t.SRCConfig}
	}
	agent.SRCTools = func(ctx context.Context, key string, p *agent.SRCPolicy) []actool.CoreTool {
		tools := s.srcTools(ctx, key, p)
		rows, err := pg.ListTools()
		if err != nil {
			return nil
		}
		byKey := map[string]*db.Tool{}
		for _, r := range rows {
			byKey[r.Key] = r
		}
		out := []actool.CoreTool{}
		for _, tool := range tools {
			row := byKey[tool.Name()]
			if row != nil && row.Enabled && contains(row.Agents, func() string {
				if key == "mainagent" {
					return "src_planner"
				}
				return key
			}()) {
				out = append(out, meterTool(srcScopedTool{CoreTool: tool, taskID: p.TaskID, pg: pg}, pg, tool.Name(), key, agent.RunInfoFrom(ctx)))
			}
		}
		return out
	}
	agent.SRCScopeTool = func(tool actool.CoreTool, id int64) actool.CoreTool {
		return srcScopedTool{CoreTool: tool, taskID: id, pg: pg}
	}
	if flag, _, _ := pg.GetSetting("src_tools_seed_v2"); flag != "true" {
		ok := true
		for _, key := range []string{"src_planner", "src_worker", "src_reporter"} {
			for _, tool := range s.srcTools(context.Background(), key, &agent.SRCPolicy{TaskID: 1, Config: db.SRCConfig{Secops: &db.SRCSecopsSource{}}}) {
				schema, _ := json.Marshal(tool.InputSchema())
				bindings, _ := json.Marshal([]string{key})
				if err := pg.SeedTool(tool.Name(), tool.Description(), schema, bindings); err != nil {
					ok = false
				} else if err = pg.AddAgentToToolBinding(key, []string{tool.Name()}); err != nil {
					ok = false
				}
			}
		}
		if ok {
			_ = pg.SetSetting("src_tools_seed_v2", "true")
		}
	}
}

type srcCallIDKey struct{}

func srcCallID(ctx context.Context) string { v, _ := ctx.Value(srcCallIDKey{}).(string); return v }
func srcHash(b []byte) string              { v := sha256.Sum256(b); return hex.EncodeToString(v[:]) }

func (s *Server) srcTools(ctx context.Context, key string, p *agent.SRCPolicy) []actool.CoreTool {
	if p.TaskID <= 0 || p.Error != "" {
		return nil
	}
	ri := agent.RunInfoFrom(ctx)
	tools := []actool.CoreTool{
		roTool("src_status", "读取本任务 SRC 阶段、预算及 OWASP Top 10:2025 检查清单", objSchema(nil), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			st, err := s.m.pg.SRCState(ctx, p.TaskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(st)
		}),
		roTool("src_get_evidence", "按 evidence_id 读取本任务 HTTP 客户端记录；offset 按字节分页；不是网络原始字节抓包", objSchema(map[string]any{"evidence_id": strParam("真实证据 ID"), "offset": map[string]any{"type": "integer"}}, "evidence_id"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var a struct {
				EvidenceID string `json:"evidence_id"`
				Offset     int    `json:"offset"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			e, err := s.m.pg.SRCGetEvidence(ctx, p.TaskID, a.EvidenceID)
			if err != nil {
				return actool.Errorf("当前任务无此证据"), nil
			}
			request, response := e.Request, e.Response
			e.Request = srcSlice(srcRedact(request), a.Offset)
			e.Response = srcSlice(srcRedact(response), a.Offset)
			return jsonResult(map[string]any{"evidence": e, "offset": a.Offset, "request_bytes": len(request), "response_bytes": len(response), "page_bytes": 16000, "source": "http_client_record"})
		}),
		roTool("src_finding_evidence", "读取本任务漏洞绑定的真实 evidence_id，finding_id 为独立漏洞记录 ID", objSchema(map[string]any{"finding_id": strParam("独立漏洞 ID")}, "finding_id"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID json.RawMessage `json:"finding_id"`
			}
			_ = json.Unmarshal(raw, &a)
			id := parseProfileID(a.FindingID)
			var ok bool
			_ = s.m.pg.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND task_id=$2)`, id, p.TaskID).Scan(&ok)
			if !ok {
				return actool.Errorf("非本任务漏洞"), nil
			}
			ev, err := s.m.pg.SRCFindingEvidence(ctx, id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			for _, e := range ev {
				e.Request = ""
				e.Response = ""
			}
			return jsonResult(ev)
		}),
	}
	if key == "src_planner" || key == "mainagent" {
		tools = append(tools, wrTool("src_freeze", "冻结清单，停止新增意图；已有任务完成或记录阻碍后自动结束", objSchema(nil), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			if err := s.m.pg.SRCFreeze(ctx, p.TaskID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t := s.m.ResolveTask(strconv.FormatInt(p.TaskID, 10)); t != nil {
				t.Notify()
			}
			return actool.Text("SRC 清单已冻结，禁止新增探索；完成已有意图后收尾"), nil
		}),
			wrTool("src_update_check", "更新有限 OWASP 检查项；无法外部验证时用 inconclusive/blocked 并说明原因", objSchema(map[string]any{"category": strParam("src_status 返回的完整类别"), "status": strParam("testing / confirmed / not_found / inconclusive / blocked"), "notes": strParam("实际检查范围、依据或阻碍")}, "category", "status", "notes"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
				var a struct{ Category, Status, Notes string }
				if err := json.Unmarshal(raw, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := s.m.pg.SRCSetCase(ctx, p.TaskID, a.Category, a.Status, a.Notes); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text("检查项已更新"), nil
			}))
	}
	if key == "src_worker" {
		tools = append(tools, s.srcHTTPTool(p, ri), s.srcFindingTool(p, ri))
	}
	if key == "src_reporter" {
		tools = append(tools, wrTool("src_update_report", "保存当前任务 SRC 简报；finding_id 为探索节点 ID。只引用真实证据，不补造报文", objSchema(map[string]any{"finding_id": strParam("finding_node_id"), "report": strParam("SRC 简报 Markdown，最多 6000 字符")}, "finding_id", "report"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID json.RawMessage `json:"finding_id"`
				Report    string
			}
			_ = json.Unmarshal(raw, &a)
			if len([]rune(a.Report)) > 6000 {
				return actool.Errorf("SRC 简报最多 6000 字符，请精简复现和已验证影响"), nil
			}
			res, err := s.m.pg.ExecContext(ctx, `UPDATE findings SET report=$3,report_evidence_version=evidence_version WHERE node_id=$1 AND task_id=$2`, parseProfileID(a.FindingID), p.TaskID, a.Report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			n, _ := res.RowsAffected()
			if n == 0 {
				return actool.Errorf("非本任务漏洞"), nil
			}
			return actool.Text("SRC 简报已保存"), nil
		}))
	}
	if (key == "src_worker" || key == "src_planner" || key == "mainagent") && p.Config.Secops != nil {
		tools = append(tools, s.srcSecopsTools(p)...)
	}
	return tools
}

func srcSlice(s string, offset int) string {
	if offset < 0 {
		offset = 0
	}
	if offset >= len(s) {
		return ""
	}
	end := offset + 16000
	if end > len(s) {
		end = len(s)
	}
	return strings.ToValidUTF8(s[offset:end], "�")
}

func (s *Server) srcHTTPTool(p *agent.SRCPolicy, ri agent.RunInfo) actool.CoreTool {
	return wrTool("src_http_request", "对本任务授权范围发送一次 HTTP 请求并自动留证。secops 任务必须传 endpoint_id；identity_ref 默认为 anonymous，可用身份由 src_list_endpoints 返回，认证信息由后端注入。auth_variant 支持 normal/missing/malformed/invalid_signature。禁止手工提供登录凭据，不自动跟随重定向。", objSchema(map[string]any{"url": strParam("完整授权 URL"), "method": strParam("HTTP 方法，默认 GET"), "headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}}, "body": strParam("请求正文"), "max_response_bytes": map[string]any{"type": "integer"}, "endpoint_id": strParam("secops 清单接口 ID"), "identity_ref": strParam("anonymous 或本任务账户引用"), "auth_variant": map[string]any{"type": "string", "enum": []string{"normal", "missing", "malformed", "invalid_signature"}}}, "url"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var a srcHTTPArgs
		if err := json.Unmarshal(raw, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if !p.Config.Allows(a.URL) {
			return actool.Errorf("请求未执行：URL 不在 SRC 明确授权主机范围内"), nil
		}
		blocks, err := s.m.pg.ListAssetInterceptRules()
		if err != nil {
			return actool.Errorf("范围规则读取失败，请求未执行"), nil
		}
		tb, allows, err := s.m.Assets().TaskInterceptRulesSplit(p.TaskID)
		if err != nil {
			return actool.Errorf("任务范围规则读取失败，请求未执行"), nil
		}
		blocks = append(blocks, tb...)
		u, _ := url.Parse(a.URL)
		ips := []string{}
		if ip := net.ParseIP(u.Hostname()); ip != nil {
			ips = append(ips, ip.String())
		}
		if gate := db.EvaluateAssetGate(blocks, allows, []string{u.Hostname()}, ips, []string{a.URL}); !gate.Allowed {
			return actool.Errorf("请求未执行：" + gate.Reason), nil
		}
		if len(a.Body) > 1<<20 {
			return actool.Errorf("请求正文超过 1MB"), nil
		}
		if a.Method == "" {
			a.Method = "GET"
		}
		a.Method = strings.ToUpper(a.Method)
		if err := s.srcAuthorize(ctx, p, &a); err != nil {
			return actool.Errorf("请求未执行：" + err.Error()), nil
		}
		ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, a.Method, a.URL, strings.NewReader(a.Body))
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		for k, v := range a.Headers {
			if strings.EqualFold(k, "host") || strings.EqualFold(k, "proxy-authorization") || strings.EqualFold(k, "connection") || strings.EqualFold(k, "transfer-encoding") || strings.EqualFold(k, "content-length") {
				return actool.Errorf("受控 HTTP 不允许改写传输控制头"), nil
			}
			req.Header.Set(k, v)
		}
		if req.Header.Get("User-Agent") == "" {
			req.Header.Set("User-Agent", "ARTEX-SRC/1.0")
		}
		dump, err := httputil.DumpRequestOut(req, true)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if err = s.m.pg.SRCReserveRequest(ctx, p.TaskID); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		id := uuid.NewString()
		clean := func(b []byte) string {
			return strings.ToValidUTF8(strings.ReplaceAll(string(b), "\x00", "\\x00"), "�")
		}
		if _, err = s.m.pg.ExecContext(ctx, `INSERT INTO src_http_evidence(id,task_id,intent_id,url,method,status,request,response,request_hash,response_hash,request_bytes,tool_call_id,identity_ref,endpoint_id,auth_variant,request_error) VALUES($1,$2,$3,$4,$5,0,$6,'',$7,'',$8,$9,$10,$11,$12,'pending')`, id, p.TaskID, ri.IntentID, a.URL, a.Method, clean(dump), srcHash(dump), dump, srcCallID(ctx), a.IdentityRef, a.EndpointID, a.AuthVariant); err != nil {
			return actool.Errorf("留证初始化失败，请求未执行"), nil
		}
		failure := func(reason string) (actool.Result, error) {
			saveCtx, saveCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer saveCancel()
			_, saveErr := s.m.pg.ExecContext(saveCtx, `UPDATE src_http_evidence SET request_error=$2 WHERE id=$1`, id, reason)
			if saveErr != nil {
				reason += "；失败状态保存失败"
			}
			return jsonResult(map[string]any{"evidence_id": id, "request_error": reason, "status": 0, "identity_ref": a.IdentityRef, "endpoint_id": a.EndpointID, "source": "http_client_record", "note": "请求未取得完整响应，不能据此确认漏洞"})
		}
		tr := &http.Transport{Proxy: nil, DisableCompression: true, ForceAttemptHTTP2: false, MaxResponseHeaderBytes: 1 << 20}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Do(req)
		if err != nil {
			return failure("network_error")
		}
		defer resp.Body.Close()
		limit := a.MaxResponseBytes
		if limit <= 0 {
			limit = 2 << 20
		}
		if limit > 8<<20 {
			limit = 8 << 20
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return failure("response_read_error")
		}
		truncated := int64(len(body)) > limit
		if truncated {
			body = body[:limit]
		}
		resp.Body = io.NopCloser(bytes.NewReader(body))
		response, err := httputil.DumpResponse(resp, true)
		if err != nil {
			return failure("response_capture_error")
		}
		saveCtx, saveCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer saveCancel()
		_, err = s.m.pg.ExecContext(saveCtx, `UPDATE src_http_evidence SET status=$2,response=$3,response_hash=$4,truncated=$5,response_bytes=$6,request_error='' WHERE id=$1`, id, resp.StatusCode, clean(response), srcHash(response), truncated, response)
		if err != nil {
			return actool.Errorf("请求已执行但留证失败，请勿宣称已保存证据：" + err.Error()), nil
		}
		return jsonResult(map[string]any{"evidence_id": id, "status": resp.StatusCode, "response": srcSlice(srcRedact(clean(response)), 0), "response_bytes": len(response), "truncated": truncated, "identity_ref": a.IdentityRef, "endpoint_id": a.EndpointID, "auth_variant": a.AuthVariant, "source": "http_client_record", "note": "HTTP 客户端请求响应记录；模型输出已脱敏，完整报文保留在证据面板"})
	})
}

func (s *Server) srcFindingTool(p *agent.SRCPolicy, ri agent.RunInfo) actool.CoreTool {
	return wrTool("src_report_finding", "登记 SRC 发现，必须绑定本任务真实 evidence_ids。验证成立至少需对照和证明两条未截断证据，按正常对照在前、漏洞证明在后排列。参数校验/500 不证明业务影响；证据不足登记待验证，严禁虚构影响。", objSchema(map[string]any{"name": strParam("漏洞标题"), "vulnclass": strParam("类别"), "severity": strParam("high / medium / low"), "summary": strParam("已观察的具体安全边界与影响"), "verification_status": strParam("verified 或 inconclusive"), "evidence_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}}, "name", "vulnclass", "severity", "summary", "verification_status", "evidence_ids"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var a struct {
			Name, Vulnclass, Severity, Summary string
			Verdict                            string   `json:"verification_status"`
			IDs                                []string `json:"evidence_ids"`
		}
		if err := json.Unmarshal(raw, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if a.Verdict != "verified" && a.Verdict != "inconclusive" {
			return actool.Errorf("无效验证状态"), nil
		}
		if len(a.IDs) == 0 || len(a.IDs) > 12 {
			return actool.Errorf("需要 1–12 条真实 HTTP 证据"), nil
		}
		if a.Severity != "high" && a.Severity != "medium" && a.Severity != "low" {
			return actool.Errorf("严重等级必须为 high / medium / low"), nil
		}
		seen := map[string]bool{}
		ev := []*db.SRCEvidence{}
		proof := false
		for _, id := range a.IDs {
			if seen[id] {
				return actool.Errorf("证据 ID 重复"), nil
			}
			seen[id] = true
			e, err := s.m.pg.SRCGetEvidence(ctx, p.TaskID, id)
			if err != nil {
				return actool.Errorf("证据不存在于当前任务"), nil
			}
			ev = append(ev, e)
			if e.Status >= 200 && e.Status < 400 && !e.Truncated {
				proof = true
			}
		}
		if a.Verdict == "verified" {
			if a.Severity == "high" && (ev[len(ev)-1].Status < 200 || ev[len(ev)-1].Status >= 400) {
				return actool.Errorf("高危证明不足：最后一条证明请求仅返回错误，不能据此宣称业务写入或越权成功"), nil
			}
			if len(ev) < 2 || !proof {
				return actool.Errorf("验证不足：需要真实对照与证明，且不能仅凭错误响应确认漏洞"), nil
			}
			for _, e := range ev {
				if e.Truncated || e.Status == 0 || e.RequestError != "" {
					return actool.Errorf("截断证据不能作为完整验证依据"), nil
				}
			}
		}
		if a.Verdict != "verified" && a.Severity == "high" {
			return actool.Errorf("待验证问题不能登记为已证明高危，请记录实际影响或降为线索"), nil
		}
		tx, err := s.m.pg.BeginTx(ctx, nil)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		defer tx.Rollback()
		var exp int64
		if err = tx.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1 AND mode='src'`, p.TaskID).Scan(&exp); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		// Deduplicate by canonical evidence set; findings stay pending for human review.
		var duplicate int64
		_ = tx.QueryRowContext(ctx, `SELECT b.finding_id FROM src_finding_evidence b JOIN findings f ON f.id=b.finding_id WHERE f.task_id=$1 AND b.evidence_id=$2 AND f.vulnclass=$3 LIMIT 1`, p.TaskID, a.IDs[0], a.Vulnclass).Scan(&duplicate)
		if duplicate > 0 {
			return actool.Errorf(fmt.Sprintf("已登记同一证据问题 #%d，请补充原记录", duplicate)), nil
		}
		text := "证据来源：http_client_record；验证状态：" + a.Verdict + "；需人工复核语义与影响。\n" + a.Summary + "\n证据 ID：" + strings.Join(a.IDs, ", ")
		rec, err := db.RecordFindingTx(ctx, tx, db.RecordFindingInput{TaskID: p.TaskID, ExplorationID: exp, IntentID: ri.IntentID, Worker: "src_worker", Name: a.Name, VulnClass: a.Vulnclass, Severity: a.Severity, Summary: a.Summary, Evidence: text}, nil)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		for i, id := range a.IDs {
			if _, err = tx.ExecContext(ctx, `INSERT INTO src_finding_evidence(finding_id,evidence_id,position) VALUES($1,$2,$3)`, rec.FindingID, id, i); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		if a.Verdict != "verified" {
			_, err = tx.ExecContext(ctx, `UPDATE exploration_nodes SET state='dismissed' WHERE id=$1`, rec.NodeID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		if err = tx.Commit(); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		b, _ := json.Marshal(map[string]any{"finding_id": rec.FindingID, "finding_node_id": rec.NodeID, "verification_status": a.Verdict, "evidence_source": "http_client_record", "evidence_ids": a.IDs})
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", rec.NodeID, b)), nil
	})
}

func (s *Server) srcStateHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		return
	}
	st, err := s.m.pg.SRCState(r.Context(), id)
	if err != nil {
		writeErr(w, 404, "SRC 任务不存在")
		return
	}
	writeJSON(w, 200, st)
}
func (s *Server) srcFreezeHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		return
	}
	if _, err := s.m.pg.SRCState(r.Context(), id); err != nil {
		writeErr(w, 404, "SRC 任务不存在")
		return
	}
	if err := s.m.pg.SRCFreeze(r.Context(), id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if t := s.m.ResolveTask(strconv.FormatInt(id, 10)); t != nil {
		t.Notify()
	}
	writeJSON(w, 200, map[string]any{"phase": "draining"})
}
func (s *Server) srcFindingEvidenceHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		return
	}
	ev, err := s.m.pg.SRCFindingEvidence(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"source": "http_client_record", "evidence": ev})
}

func (s *Server) srcRawEvidenceHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		return
	}
	side := r.URL.Query().Get("side")
	if side != "request" && side != "response" {
		writeErr(w, 400, "side 必须是 request 或 response")
		return
	}
	var body []byte
	err := s.m.pg.QueryRowContext(r.Context(), `SELECT `+side+`_bytes FROM src_http_evidence WHERE task_id=$1 AND id=$2`, id, r.PathValue("evidence_id")).Scan(&body)
	if err != nil {
		writeErr(w, 404, "本任务无此证据")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"src-%s.http\"", side))
	w.Header().Set("Cache-Control", "no-store")
	w.Write(body)
}

// Mode-aware completion does not require the LLM to invent a successful exploit.
func (e *Engine) srcConverge(ctx context.Context, t *Task) bool {
	if t.Mode != db.ModeSRC {
		return false
	}
	id, _ := strconv.ParseInt(t.ID, 10, 64)
	st, err := e.m.pg.SRCState(ctx, id)
	if err != nil {
		return true
	}
	if st.Intents >= st.Config.MaxIntents || st.Requests >= st.Config.MaxRequests {
		_ = e.m.pg.SRCFreeze(ctx, id)
		st.Phase = "draining"
	}
	if st.Phase == "exploring" {
		return false
	}
	active, err := t.Store.HasActiveIntent()
	if err != nil || active {
		return true
	}
	_, err = e.m.pg.ExecContext(ctx, `UPDATE src_checklist SET status='inconclusive',notes=CASE WHEN notes='' THEN '收尾时未能完成验证；不代表目标无漏洞' ELSE notes END WHERE task_id=$1 AND status IN ('not_tested','testing')`, id)
	if err != nil {
		return true
	}
	if won, err := e.m.SetTaskStatusGuarded(t.ID, "done"); err == nil && won {
		_, _ = e.m.pg.ExecContext(ctx, `UPDATE src_task_state SET phase='completed' WHERE task_id=$1`, id)
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: "SRC 已按冻结清单收尾。未覆盖或证据不足项目已明确保留，完成不代表目标无漏洞。"})
	}
	return true
}

// Reject cross-task IDs even when a custom prompt asks a shared read tool to use them.
type srcScopedTool struct {
	actool.CoreTool
	taskID int64
	pg     *db.DB
}

func (t srcScopedTool) Call(ctx context.Context, raw json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var a map[string]json.RawMessage
	if err := json.Unmarshal(raw, &a); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if id := parseProfileID(a["task_id"]); id > 0 && id != t.taskID {
		return actool.Errorf("SRC 禁止访问其他任务"), nil
	}
	if tc != nil {
		ctx = context.WithValue(ctx, srcCallIDKey{}, tc.ToolUseID)
	}
	return t.CoreTool.Call(ctx, raw, tc)
}
