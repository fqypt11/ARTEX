package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

const ModeDefault = "default"
const ModeSRC = "src"

type SRCConfig struct {
	AllowedHosts   []string         `json:"allowed_hosts"`
	AllowedOrigins []string         `json:"allowed_origins,omitempty"`
	PathPrefixes   []string         `json:"path_prefixes,omitempty"`
	Secops         *SRCSecopsSource `json:"secops,omitempty"`
	MaxIntents     int              `json:"max_intents"`
	MaxRequests    int              `json:"max_requests"`
}

func NormalizeTaskMode(mode string, cfg SRCConfig, timeout int, sources, companies int) (string, SRCConfig, int, error) {
	if mode == "" {
		mode = ModeDefault
	}
	if mode == ModeDefault {
		return mode, SRCConfig{}, timeout, nil
	}
	if mode != ModeSRC {
		return "", cfg, timeout, errors.New("任务模式必须是 default 或 src")
	}
	if sources > 0 || companies > 0 {
		return "", cfg, timeout, errors.New("SRC 模式不继承其他任务或企业资产，请明确填写授权主机")
	}
	if len(cfg.AllowedHosts) == 0 || len(cfg.AllowedHosts) > 32 {
		return "", cfg, timeout, errors.New("SRC 模式需要 1–32 个明确授权的主机（可带端口）")
	}
	seen := map[string]bool{}
	hosts := []string{}
	for _, raw := range cfg.AllowedHosts {
		h := strings.TrimSpace(strings.ToLower(raw))
		if !strings.Contains(h, "://") {
			h = "https://" + h
		}
		u, err := url.Parse(h)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.ContainsAny(u.Host, "*\\% \t\r\n") || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return "", cfg, timeout, fmt.Errorf("无效授权主机：%s", raw)
		}
		if p := u.Port(); p != "" {
			if _, err = net.LookupPort("tcp", p); err != nil {
				return "", cfg, timeout, fmt.Errorf("无效端口：%s", raw)
			}
		}
		h = u.Host
		if !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	cfg.AllowedHosts = hosts
	if cfg.Secops != nil && (cfg.Secops.MCPServerID <= 0 || !SRCIdentifier(cfg.Secops.ServiceID)) {
		return "", cfg, timeout, errors.New("secops 来源需要有效 MCP 服务和微服务 ID")
	}
	for _, origin := range cfg.AllowedOrigins {
		u, e := url.Parse(origin)
		if e != nil || u.User != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return "", cfg, timeout, errors.New("SRC origin 必须是明确 HTTP(S) 根地址")
		}
		if !seen[strings.ToLower(u.Host)] {
			return "", cfg, timeout, errors.New("SRC origin 超出授权主机")
		}
	}
	for _, prefix := range cfg.PathPrefixes {
		clean, ok := SRCCanonicalPath(prefix)
		if !ok || clean != prefix || !strings.HasPrefix(prefix, "/") || !strings.HasSuffix(prefix, "/") {
			return "", cfg, timeout, errors.New("SRC 路径前缀必须是规范的 /path/ 形式")
		}
	}
	if cfg.MaxIntents == 0 {
		cfg.MaxIntents = 40
	}
	if cfg.MaxRequests == 0 {
		cfg.MaxRequests = 1000
	}
	if cfg.MaxIntents < 1 || cfg.MaxIntents > 200 || cfg.MaxRequests < 1 || cfg.MaxRequests > 10000 {
		return "", cfg, timeout, errors.New("SRC 意图上限为 1–200，请求上限为 1–10000")
	}
	if timeout == 0 {
		timeout = 5400
	}
	if timeout < 60 || timeout > 86400 {
		return "", cfg, timeout, errors.New("SRC 任务时限必须在 1 分钟至 24 小时之间")
	}
	return mode, cfg, timeout, nil
}

func (c SRCConfig) Allows(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.Fragment != "" || strings.ContainsAny(raw, "\\\r\n\x00") {
		return false
	}
	if len(c.AllowedOrigins) > 0 {
		matched := false
		for _, origin := range c.AllowedOrigins {
			if u.Scheme+"://"+strings.ToLower(u.Host) == origin {
				matched = true
			}
		}
		if !matched {
			return false
		}
	}
	p, ok := SRCCanonicalPath(u.EscapedPath())
	if !ok {
		return false
	}
	if len(c.PathPrefixes) > 0 {
		matched := false
		for _, prefix := range c.PathPrefixes {
			if strings.HasPrefix(p, prefix) || p == strings.TrimSuffix(prefix, "/") {
				matched = true
			}
		}
		if !matched {
			return false
		}
	}
	h := strings.ToLower(u.Host)
	for _, allow := range c.AllowedHosts {
		if h == allow {
			return true
		}
	}
	return false
}

type SRCState struct {
	Phase     string    `json:"phase"`
	Requests  int       `json:"requests"`
	Intents   int       `json:"intents"`
	Config    SRCConfig `json:"config"`
	Checklist []SRCCase `json:"checklist"`
}
type SRCCase struct {
	Category string `json:"category"`
	Status   string `json:"status"`
	Notes    string `json:"notes"`
}

var SRCCategories = []string{"A01 访问控制失效（含 SSRF）", "A02 安全配置错误", "A03 软件供应链失效", "A04 加密失效", "A05 注入（含 XSS）", "A06 不安全设计", "A07 身份认证失效", "A08 软件或数据完整性失效", "A09 安全日志与告警失效", "A10 异常条件处理不当"}

func (d *DB) SRCState(ctx context.Context, taskID int64) (*SRCState, error) {
	s := &SRCState{Checklist: []SRCCase{}}
	var raw []byte
	err := d.QueryRowContext(ctx, `SELECT s.phase,s.requests,t.src_config,(SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='intent') FROM tasks t JOIN src_task_state s ON s.task_id=t.id WHERE t.id=$1 AND t.mode='src'`, taskID).Scan(&s.Phase, &s.Requests, &raw, &s.Intents)
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(raw, &s.Config); err != nil {
		return nil, err
	}
	rows, err := d.QueryContext(ctx, `SELECT category,status,notes FROM src_checklist WHERE task_id=$1 ORDER BY category`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c SRCCase
		if err = rows.Scan(&c.Category, &c.Status, &c.Notes); err != nil {
			return nil, err
		}
		s.Checklist = append(s.Checklist, c)
	}
	return s, rows.Err()
}

func (d *DB) SRCFreeze(ctx context.Context, taskID int64) error {
	_, err := d.ExecContext(ctx, `UPDATE src_task_state SET phase='draining' WHERE task_id=$1 AND phase='exploring'`, taskID)
	return err
}

func (d *DB) SRCReserveRequest(ctx context.Context, taskID int64) error {
	var n int
	err := d.QueryRowContext(ctx, `UPDATE src_task_state s SET requests=requests+1 FROM tasks t WHERE s.task_id=t.id AND t.id=$1 AND t.mode='src' AND t.status NOT IN ('done','failed','timeout') AND NOT t.paused AND (t.deadline_at IS NULL OR t.deadline_at>now()) AND s.requests < (t.src_config->>'max_requests')::int RETURNING s.requests`, taskID).Scan(&n)
	if err != nil {
		return fmt.Errorf("请求未执行：任务已停止、超时或请求预算耗尽（%w）", err)
	}
	return nil
}

func (d *DB) SRCSetCase(ctx context.Context, taskID int64, category, status, notes string) error {
	switch status {
	case "not_tested", "testing", "confirmed", "not_found", "inconclusive", "blocked":
	default:
		return errors.New("无效检查状态")
	}
	res, err := d.ExecContext(ctx, `UPDATE src_checklist SET status=$3,notes=$4 WHERE task_id=$1 AND category=$2`, taskID, category, status, notes)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("未知 OWASP 检查项")
	}
	return nil
}

type SRCEvidence struct {
	ID           string `json:"id"`
	TaskID       int64  `json:"task_id"`
	IntentID     int64  `json:"intent_id"`
	URL          string `json:"url"`
	Method       string `json:"method"`
	Status       int    `json:"status"`
	CapturedAt   string `json:"captured_at"`
	Request      string `json:"request"`
	Response     string `json:"response"`
	RequestHash  string `json:"request_hash"`
	ResponseHash string `json:"response_hash"`
	Truncated    bool   `json:"truncated"`
	IdentityRef  string `json:"identity_ref"`
	EndpointID   string `json:"endpoint_id"`
	AuthVariant  string `json:"auth_variant"`
	RequestError string `json:"request_error,omitempty"`
}

func (d *DB) SRCGetEvidence(ctx context.Context, taskID int64, id string) (*SRCEvidence, error) {
	e := &SRCEvidence{}
	err := d.QueryRowContext(ctx, `SELECT id,task_id,intent_id,url,method,status,captured_at::text,request,response,request_hash,response_hash,truncated,identity_ref,endpoint_id,auth_variant,request_error FROM src_http_evidence WHERE task_id=$1 AND id=$2`, taskID, id).Scan(&e.ID, &e.TaskID, &e.IntentID, &e.URL, &e.Method, &e.Status, &e.CapturedAt, &e.Request, &e.Response, &e.RequestHash, &e.ResponseHash, &e.Truncated, &e.IdentityRef, &e.EndpointID, &e.AuthVariant, &e.RequestError)
	return e, err
}

func (d *DB) SRCFindingEvidence(ctx context.Context, findingID int64) ([]*SRCEvidence, error) {
	rows, err := d.QueryContext(ctx, `SELECT e.task_id,e.id FROM src_finding_evidence b JOIN src_http_evidence e ON e.id=b.evidence_id WHERE b.finding_id=$1 ORDER BY b.position`, findingID)
	if err != nil {
		return nil, err
	}
	type ref struct {
		task int64
		id   string
	}
	refs := []ref{}
	for rows.Next() {
		var r ref
		if err = rows.Scan(&r.task, &r.id); err != nil {
			rows.Close()
			return nil, err
		}
		refs = append(refs, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	out := []*SRCEvidence{}
	for _, r := range refs {
		e, err := d.SRCGetEvidence(ctx, r.task, r.id)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}
