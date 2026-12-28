package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const SMSOrigin = "https://sms.sigenergy.com"
const smsAPI = SMSOrigin + "/api/domains/D02/biz/issues/v1/pingcode/projects/"

// SMS is an explicitly configured internal service. Keep the generic webhook
// private-network guard intact; this client only receives paths under SMSOrigin.
var smsTransport = func() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return transport
}()

var smsHTTPClient = &http.Client{
	Timeout:       20 * time.Second,
	Transport:     smsTransport,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

type SMSBinding struct {
	ProjectKey string `json:"project_key"`
	IssueKey   string `json:"issue_key"`
	Code       string `json:"code"`
}

type smsChannel struct{}

func (smsChannel) Kind() string           { return KindSMS }
func (smsChannel) DefaultRatePerMin() int { return 30 }
func (smsChannel) SecretKeys() []string   { return []string{"cookie_header"} }
func (smsChannel) DestinationKeys() []string {
	return []string{"project_key", "source_origin", "bindings"}
}
func (smsChannel) Validate(cfg map[string]any) error {
	if key := cfgString(cfg, "project_key"); key == "" || len(key) > 128 {
		return errors.New("请填写 SMS 项目编号")
	}
	origin, err := url.Parse(cfgString(cfg, "source_origin"))
	if err != nil || origin.Host == "" || origin.User != nil || (origin.Scheme != "http" && origin.Scheme != "https") || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return errors.New("请填写 DAST 的完整站点源地址")
	}
	return nil
}

// SMS requests use the same fixed origin and session as the normal issue UI.
// Only bounded, redacted business messages enter notification history.
func smsRequest(ctx context.Context, cookie, method, path string, body any) (map[string]any, error) {
	if cookie == "" || len(cookie) > 16384 || strings.ContainsAny(cookie, "\r\n") {
		return nil, Permanent(errors.New("请先使用扩展同步 SMS 会话"))
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, smsAPI+path, reader)
	if err != nil {
		return nil, errors.New("SMS 请求地址无效")
	}
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Origin", SMSOrigin)
	req.Header.Set("Referer", SMSOrigin+"/app/IPD/D02.FL4.issue_management")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := smsHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("SMS 连接失败：%s", redactTransportError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, Permanent(errors.New("SMS 会话已失效或当前账号无权操作，请重新同步会话"))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, respBodyLimit))
		var failure struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &failure) == nil {
			if message := smsBusinessMessage(failure.Message, cookie); message != "" {
				return nil, fmt.Errorf("SMS 返回 HTTP %d：%s", resp.StatusCode, message)
			}
		}
		return nil, fmt.Errorf("SMS 返回 HTTP %d", resp.StatusCode)
	}
	const limit = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit {
		return nil, errors.New("SMS 响应读取失败或超过大小限制")
	}
	var envelope struct {
		Success bool           `json:"success"`
		Data    map[string]any `json:"data"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&envelope) != nil || !envelope.Success || envelope.Data == nil {
		return nil, errors.New("SMS 未确认操作成功，请在问题单中核对")
	}
	if source := cfgString(envelope.Data, "source"); source == "access-denied" || source == "server-error" || source == "server-not-found" {
		return nil, Permanent(errors.New("SMS 项目不可用或当前账号无权访问"))
	}
	return envelope.Data, nil
}

func smsBusinessMessage(message, header string) string {
	redact := func(secret string) {
		if secret == "" {
			return
		}
		for _, form := range []string{secret, url.QueryEscape(secret), url.PathEscape(secret)} {
			message = strings.ReplaceAll(message, form, "[会话已隐藏]")
		}
	}
	redact(header)
	request := &http.Request{Header: http.Header{"Cookie": []string{header}}}
	for _, cookie := range request.Cookies() {
		redact(cookie.Value)
	}
	message = smsFindingURL.ReplaceAllString(message, "[链接已隐藏]")
	return OneLine(message, 240)
}

func smsIssueKey(issue map[string]any) string {
	for _, key := range []string{"key", "code", "identifier", "id"} {
		if value := cfgString(issue, key); value != "" {
			return value
		}
	}
	return ""
}

func ValidateSMSSession(ctx context.Context, cookie, project string) error {
	_, err := smsRequest(ctx, cookie, "GET", url.PathEscape(project)+"/defects?libraryKey=research&mode=all&page=1&pageSize=1", nil)
	return err
}

var smsFindingURL = regexp.MustCompile(`https?://[^\s<>"'\\]+`)

func SMSFindingIDs(issue map[string]any, origin string) []int64 {
	seen := map[int64]bool{}
	var visit func(any)
	visit = func(value any) {
		switch value := value.(type) {
		case string:
			for _, text := range smsFindingURL.FindAllString(html.UnescapeString(value), -1) {
				u, err := url.Parse(text)
				if err != nil || u.User != nil || u.Scheme+"://"+u.Host != origin {
					continue
				}
				path := strings.TrimSuffix(u.Path, "/")
				if path != "/share/finding" && path != "/function/findings/detail" {
					continue
				}
				values := u.Query()["id"]
				if len(values) != 1 {
					continue
				}
				id, err := strconv.ParseInt(values[0], 10, 64)
				if err == nil && id > 0 {
					seen[id] = true
				}
			}
		case map[string]any:
			for _, child := range value {
				visit(child)
			}
		case []any:
			for _, child := range value {
				visit(child)
			}
		}
	}
	for _, key := range []string{"description", "descriptionHtml"} {
		visit(issue[key])
	}
	if raw, ok := issue["rawFields"].(map[string]any); ok {
		visit(raw["description"])
		visit(raw["descriptionHtml"])
	}
	ids := make([]int64, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	return ids
}

// DiscoverSMSBindings verifies links in full issue descriptions, including when
// list responses only contain summaries. Titles never authorize a status write.
func DiscoverSMSBindings(ctx context.Context, cookie, project, origin string, names map[int64]string) (map[string]SMSBinding, error) {
	bindings := map[string]SMSBinding{}
	duplicates := map[string]bool{}
	seen := map[string]bool{}
	for page := 1; page <= 100; page++ {
		query := url.Values{"page": {strconv.Itoa(page)}, "pageSize": {"100"}, "libraryKey": {"research"}, "mode": {"all"}, "sort": {"created_desc"}}
		data, err := smsRequest(ctx, cookie, "GET", url.PathEscape(project)+"/defects?"+query.Encode(), nil)
		if err != nil {
			return nil, err
		}
		items, ok := data["items"].([]any)
		if !ok {
			return nil, errors.New("SMS 问题列表格式无效")
		}
		for _, value := range items {
			issue, ok := value.(map[string]any)
			if !ok {
				return nil, errors.New("SMS 问题记录格式无效")
			}
			key := smsIssueKey(issue)
			if key == "" || seen[key] {
				return nil, errors.New("SMS 分页出现缺失或重复的问题编号")
			}
			seen[key] = true
			ids := SMSFindingIDs(issue, origin)
			if len(ids) == 0 {
				issue, err = smsRequest(ctx, cookie, "GET", url.PathEscape(project)+"/defects/"+url.PathEscape(key)+"?refresh=0", nil)
				if err != nil {
					return nil, err
				}
				if smsIssueKey(issue) != key {
					return nil, errors.New("SMS 返回的问题编号不一致")
				}
				ids = SMSFindingIDs(issue, origin)
			}
			if len(ids) != 1 {
				continue
			}
			id := ids[0]
			if _, exists := names[id]; !exists {
				continue
			}
			finding := strconv.FormatInt(id, 10)
			if _, exists := bindings[finding]; exists {
				duplicates[finding] = true
			}
			bindings[finding] = SMSBinding{ProjectKey: project, IssueKey: key, Code: cfgString(issue, "code")}
		}
		hasMore, specified := data["hasMore"].(bool)
		if specified && !hasMore || !specified && len(items) < 100 {
			for finding := range duplicates {
				delete(bindings, finding)
			}
			return bindings, nil
		}
		if len(items) == 0 {
			return nil, errors.New("SMS 分页未完整返回问题清单")
		}
	}
	return nil, errors.New("SMS 问题清单超过同步分页上限")
}

func (c smsChannel) Send(ctx context.Context, cfg map[string]any, message Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	encoded, err := json.Marshal(cfg["bindings"])
	if err != nil {
		return 0, Permanent(errors.New("SMS 关联配置无效"))
	}
	var bindings map[string]SMSBinding
	if json.Unmarshal(encoded, &bindings) != nil {
		return 0, Permanent(errors.New("SMS 关联配置无效"))
	}
	for index, item := range message.Items {
		if item.ToStatus != "fixed" {
			return index, Permanent(errors.New("SMS 仅接收已修复状态"))
		}
		binding, ok := bindings[strconv.FormatInt(item.FindingID, 10)]
		if !ok {
			return index, Permanent(fmt.Errorf("漏洞 #%d 尚未关联唯一的 SMS 问题单，请刷新关联", item.FindingID))
		}
		if binding.ProjectKey != cfgString(cfg, "project_key") || binding.IssueKey == "" {
			return index, Permanent(errors.New("SMS 问题关联与项目配置不一致"))
		}
		path := url.PathEscape(binding.ProjectKey) + "/defects/" + url.PathEscape(binding.IssueKey)
		issue, err := smsRequest(ctx, cfgString(cfg, "cookie_header"), "GET", path+"?refresh=force", nil)
		if err != nil {
			return index, err
		}
		if err := validateSMSIssue(issue, binding, item.FindingID, cfgString(cfg, "source_origin")); err != nil {
			return index, Permanent(err)
		}
		if cfgString(issue, "status") == "关闭" {
			continue
		}
		version := issue["recordVersion"]
		if version == nil {
			return index, Permanent(errors.New("SMS 未返回问题版本，无法安全更新状态"))
		}
		opinions := map[string]any{"recordVersion": version}
		for _, field := range []string{"testConfirmHtml", "regressionResultHtml"} {
			if smsOpinionPresent(issue, field) {
				continue
			}
			if item.VerifiedRetestID <= 0 || strings.TrimSpace(item.VerifiedRetestSummary) == "" {
				return index, Permanent(errors.New("SMS 确认意见为空，且最新一次复测未成功判定已修复，无法自动补充意见"))
			}
			opinions[field] = smsVerificationHTML(item, cfgString(cfg, "source_origin"))
		}
		if len(opinions) > 1 {
			// Follow SMS's ordinary workflow: save the required opinions before
			// changing status, and use the version returned by the subsequent read.
			if _, err = smsRequest(ctx, cfgString(cfg, "cookie_header"), "PATCH", path, opinions); err != nil {
				return index, err
			}
			issue, err = smsRequest(ctx, cfgString(cfg, "cookie_header"), "GET", path+"?refresh=force", nil)
			if err != nil {
				return index, err
			}
			if err = validateSMSIssue(issue, binding, item.FindingID, cfgString(cfg, "source_origin")); err != nil {
				return index, Permanent(err)
			}
			if cfgString(issue, "status") == "关闭" {
				continue
			}
			version = issue["recordVersion"]
			if version == nil {
				return index, Permanent(errors.New("SMS 未返回补充意见后的问题版本"))
			}
			if !smsOpinionPresent(issue, "testConfirmHtml") || !smsOpinionPresent(issue, "regressionResultHtml") {
				return index, errors.New("SMS 确认意见尚未保存成功，暂不更新关闭状态")
			}
		}
		_, err = smsRequest(ctx, cfgString(cfg, "cookie_header"), "PATCH", path, map[string]any{"status": "关闭", "stateType": "closed", "recordVersion": version})
		if err != nil {
			return index, err
		}
		verified, err := smsRequest(ctx, cfgString(cfg, "cookie_header"), "GET", path+"?refresh=force", nil)
		if err != nil {
			return index, err
		}
		if validateSMSIssue(verified, binding, item.FindingID, cfgString(cfg, "source_origin")) != nil || cfgString(verified, "status") != "关闭" {
			return index, errors.New("SMS 关闭状态尚未核实，将稍后重试")
		}
	}
	return len(message.Items), nil
}

var smsHTMLTag = regexp.MustCompile(`<[^>]*>`)
var smsMediaTag = regexp.MustCompile(`(?i)<(?:img|video|audio|table)\b`)

func smsRichTextPresent(text string) bool {
	if smsMediaTag.MatchString(text) {
		return true
	}
	plain := html.UnescapeString(smsHTMLTag.ReplaceAllString(text, ""))
	plain = strings.NewReplacer("\u200b", "", "\ufeff", "").Replace(plain)
	return strings.TrimSpace(plain) != ""
}

func smsOpinionPresent(issue map[string]any, field string) bool {
	label, alias := "测试经理确认意见", "ceshijingliquerenyijian"
	if field == "regressionResultHtml" {
		label, alias = "回归测试结论", "huiguiceshijielun"
	}
	if smsRichTextPresent(cfgString(issue, field)) {
		return true
	}
	if raw, ok := issue["rawFields"].(map[string]any); ok {
		for _, key := range []string{field, label, alias} {
			if smsRichTextPresent(cfgString(raw, key)) {
				return true
			}
		}
	}
	if fields, ok := issue["detailFields"].([]any); ok {
		for _, value := range fields {
			entry, ok := value.(map[string]any)
			if !ok {
				continue
			}
			if cfgString(entry, "fieldKey") == field || cfgString(entry, "key") == field || cfgString(entry, "label") == label {
				if smsRichTextPresent(cfgString(entry, "html")) || smsRichTextPresent(cfgString(entry, "value")) {
					return true
				}
			}
		}
	}
	return false
}

func smsVerificationHTML(item Item, origin string) string {
	link := origin + "/function/findings/detail/?id=" + strconv.FormatInt(item.FindingID, 10)
	return fmt.Sprintf(`<p>【DAST 自动同步】漏洞 #%d 的最新复测 #%d 已完成，结论：已修复。</p><p>%s</p><p><a href="%s">DAST 复测记录</a></p>`, item.FindingID, item.VerifiedRetestID, html.EscapeString(OneLine(item.VerifiedRetestSummary, 2000)), html.EscapeString(link))
}

func validateSMSIssue(issue map[string]any, binding SMSBinding, finding int64, origin string) error {
	ids := SMSFindingIDs(issue, origin)
	if len(ids) != 1 || ids[0] != finding || smsIssueKey(issue) != binding.IssueKey || binding.Code != "" && cfgString(issue, "code") != binding.Code {
		return errors.New("SMS 问题单编号或 DAST 关联链接已变化，请重新核对关联")
	}
	return nil
}
