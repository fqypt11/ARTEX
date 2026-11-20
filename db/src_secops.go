package db

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type SRCSecopsSource struct {
	MCPServerID int64  `json:"mcp_server_id"`
	ServiceID   string `json:"service_id"`
	ManifestID  string `json:"manifest_id,omitempty"`
}
type SRCSecopsAccount struct {
	ID          string `json:"account_id"`
	Name        string `json:"name"`
	Username    string `json:"username"`
	AccountType string `json:"account_type"`
}
type SRCSecopsEndpoint struct {
	ID                  string          `json:"endpointKey"`
	Method              string          `json:"method"`
	CodePath            string          `json:"codePath"`
	URL                 string          `json:"fullUrl"`
	Parameters          json.RawMessage `json:"parameters"`
	ParameterExtraction json.RawMessage `json:"parameterExtraction"`
	RouteExtraction     struct {
		Status string `json:"status"`
	} `json:"routeExtraction"`
	Policy struct {
		Classification       string `json:"classification"`
		RequiresConfirmation bool   `json:"requiresConfirmation"`
	} `json:"executionPolicy"`
}
type SRCSecopsSnapshot struct {
	ManifestID string `json:"manifest_id"`
	Service    struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Environment string `json:"environment"`
	} `json:"service"`
	Scope struct {
		Origin     string `json:"origin"`
		PathPrefix string `json:"path_prefix"`
	} `json:"scope"`
	Source        json.RawMessage     `json:"source"`
	EndpointTotal int                 `json:"endpoint_total"`
	Accounts      []SRCSecopsAccount  `json:"accounts"`
	Endpoints     []SRCSecopsEndpoint `json:"endpoints"`
	Limitations   []string            `json:"coverage_limitations"`
	ExpiresAt     string              `json:"expires_at"`
}
type SRCSecopsBinding struct {
	TaskID     int64             `json:"-"`
	ServerID   int64             `json:"-"`
	TaskRef    string            `json:"-"`
	BindingRef string            `json:"-"`
	ExpiresAt  time.Time         `json:"-"`
	Snapshot   SRCSecopsSnapshot `json:"snapshot"`
}

var srcIdentifierPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

func SRCIdentifier(s string) bool { return srcIdentifierPattern.MatchString(s) }

// Reject ambiguous encoded separators and dot segments before scope matching.
func SRCCanonicalPath(raw string) (string, bool) {
	p := raw
	if p == "" {
		return "/", true
	}
	for i := 0; i < 5; i++ {
		next, err := url.PathUnescape(p)
		if err != nil {
			return "", false
		}
		if strings.ContainsAny(next, "\\\x00\r\n?#") {
			return "", false
		}
		for _, part := range strings.Split(next, "/") {
			if part == "." || part == ".." {
				return "", false
			}
		}
		if next == p {
			return p, strings.HasPrefix(p, "/")
		}
		p = next
	}
	return "", false
}
func (s SRCSecopsSnapshot) Endpoint(id string) *SRCSecopsEndpoint {
	for i := range s.Endpoints {
		if s.Endpoints[i].ID == id {
			return &s.Endpoints[i]
		}
	}
	return nil
}
func (e SRCSecopsEndpoint) ReadOnly() bool {
	return e.Policy.Classification == "safe_read" && !e.Policy.RequiresConfirmation && e.RouteExtraction.Status == "resolved"
}
func (e SRCSecopsEndpoint) Match(raw, method string) (map[string]string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("无效请求 URL")
	}
	template, err := url.Parse(e.URL)
	if err != nil || u.Scheme != template.Scheme || !strings.EqualFold(u.Host, template.Host) || method != e.Method {
		return nil, errors.New("请求方法或 origin 不匹配清单")
	}
	actual, ok := SRCCanonicalPath(u.EscapedPath())
	if !ok {
		return nil, errors.New("请求路径编码不明确")
	}
	pattern, ok := SRCCanonicalPath(template.EscapedPath())
	if !ok {
		return nil, errors.New("清单路径无效")
	}
	a, b := strings.Split(actual, "/"), strings.Split(pattern, "/")
	if len(a) != len(b) {
		return nil, errors.New("请求路径不匹配清单")
	}
	params := map[string]string{}
	for i, part := range b {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			name := strings.SplitN(strings.TrimSuffix(strings.TrimPrefix(part, "{"), "}"), ":", 2)[0]
			if a[i] == "" || !SRCIdentifier(name) {
				return nil, errors.New("无效路径参数")
			}
			params[name] = a[i]
		} else if part != a[i] {
			return nil, errors.New("请求路径不匹配清单")
		}
	}
	return params, nil
}
func (d *DB) SaveSRCSecopsBinding(ctx context.Context, b *SRCSecopsBinding) error {
	raw, err := json.Marshal(b.Snapshot)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `INSERT INTO src_secops_bindings(task_id,mcp_server_id,task_ref,binding_ref,expires_at,snapshot) VALUES($1,$2,$3,$4,$5,$6)`, b.TaskID, b.ServerID, b.TaskRef, b.BindingRef, b.ExpiresAt, raw)
	return err
}
func (d *DB) SRCSecopsBinding(ctx context.Context, taskID int64) (*SRCSecopsBinding, error) {
	b := &SRCSecopsBinding{TaskID: taskID}
	var raw []byte
	err := d.QueryRowContext(ctx, `SELECT mcp_server_id,task_ref,binding_ref,expires_at,snapshot FROM src_secops_bindings WHERE task_id=$1`, taskID).Scan(&b.ServerID, &b.TaskRef, &b.BindingRef, &b.ExpiresAt, &raw)
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(raw, &b.Snapshot)
	return b, err
}
