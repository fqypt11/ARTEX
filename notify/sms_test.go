package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type smsRoundTrip func(*http.Request) (*http.Response, error)

func (f smsRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fakeSMS(t *testing.T, handler func(*http.Request) (int, any)) {
	t.Helper()
	previous := smsHTTPClient
	smsHTTPClient = &http.Client{Transport: smsRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme+"://"+r.URL.Host != SMSOrigin || !strings.HasPrefix(r.URL.Path, "/api/domains/D02/biz/issues/v1/pingcode/projects/") {
			t.Fatalf("unexpected credential destination: %s", r.URL)
		}
		if r.Header.Get("Cookie") != "sigen_system_session=test-secret" {
			t.Fatal("missing session")
		}
		code, data := handler(r)
		raw, _ := json.Marshal(map[string]any{"success": code == 200, "data": data})
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(string(raw))), Header: make(http.Header)}, nil
	})}
	t.Cleanup(func() { smsHTTPClient = previous })
}

func smsTestIssue(key string, id string) map[string]any {
	return map[string]any{"key": key, "code": key, "descriptionHtml": `<a href="https://sec-dast.sigenergy.com/share/finding/?id=` + id + `#access=secret">DAST</a>`, "status": "测试经理确认", "recordVersion": json.Number("9007199254740993"), "testConfirmHtml": "<p>人工确认意见</p>", "regressionResultHtml": "<p>人工回归结论</p>"}
}

func TestSMSFindingLinksRequireExactOriginAndSingleID(t *testing.T) {
	for _, text := range []string{
		"https://evil.invalid/share/finding/?id=780",
		"https://sec-dast.sigenergy.com.evil.invalid/share/finding/?id=780",
		"https://sec-dast.sigenergy.com@evil.invalid/share/finding/?id=780",
		"https://sec-dast.sigenergy.com/other/?id=780",
		"https://sec-dast.sigenergy.com/share/finding/?id=780&id=781",
	} {
		if ids := SMSFindingIDs(map[string]any{"description": text}, "https://sec-dast.sigenergy.com"); len(ids) != 0 {
			t.Fatal(text, ids)
		}
	}
	if ids := SMSFindingIDs(smsTestIssue("SG-CSI-0365", "780"), "https://sec-dast.sigenergy.com"); len(ids) != 1 || ids[0] != 780 {
		t.Fatal(ids)
	}
}

func TestSMSDiscoverRejectsAmbiguityAndUsesFullDescriptions(t *testing.T) {
	fakeSMS(t, func(r *http.Request) (int, any) {
		if strings.HasSuffix(r.URL.Path, "/defects") {
			return 200, map[string]any{"items": []any{map[string]any{"key": "A", "title": "unrelated title"}, smsTestIssue("B", "780"), smsTestIssue("C", "781")}, "hasMore": false}
		}
		if !strings.HasSuffix(r.URL.Path, "/A") {
			t.Fatal(r.URL)
		}
		return 200, smsTestIssue("A", "780")
	})
	bindings, err := DiscoverSMSBindings(context.Background(), "sigen_system_session=test-secret", "CSI", "https://sec-dast.sigenergy.com", map[int64]string{780: "name", 781: "name"})
	if err != nil || len(bindings) != 1 || bindings["781"].IssueKey != "C" {
		t.Fatal(bindings, err)
	}
}

func TestSMSCloseChecksVersionIdentityAndReadback(t *testing.T) {
	for _, scenario := range []string{"close", "already-closed", "changed-link", "missing-version", "conflict", "not-applied", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			calls, patches := 0, 0
			fakeSMS(t, func(r *http.Request) (int, any) {
				calls++
				if r.Method == "GET" && r.URL.Query().Get("refresh") != "force" {
					t.Fatal("close must use a fresh issue version")
				}
				issue := smsTestIssue("SG-CSI-0365", "780")
				if scenario == "expired" {
					return 401, map[string]any{"secret": "test-secret"}
				}
				if scenario == "changed-link" {
					issue = smsTestIssue("SG-CSI-0365", "781")
				}
				if scenario == "missing-version" {
					delete(issue, "recordVersion")
				}
				if scenario == "already-closed" || patches > 0 && scenario != "not-applied" {
					issue["status"] = "关闭"
				}
				if r.Method == "PATCH" {
					patches++
					var body map[string]any
					decoder := json.NewDecoder(r.Body)
					decoder.UseNumber()
					if decoder.Decode(&body) != nil || len(body) != 3 || body["status"] != "关闭" || body["stateType"] != "closed" || body["recordVersion"] != json.Number("9007199254740993") {
						t.Fatal(body)
					}
					if scenario == "conflict" {
						return 409, issue
					}
				}
				return 200, issue
			})
			cfg := map[string]any{"project_key": "CSI", "source_origin": "https://sec-dast.sigenergy.com", "cookie_header": "sigen_system_session=test-secret", "bindings": map[string]SMSBinding{"780": {ProjectKey: "CSI", IssueKey: "SG-CSI-0365", Code: "SG-CSI-0365"}}}
			kept, err := (smsChannel{}).Send(context.Background(), cfg, Message{Items: []Item{{FindingID: 780, ToStatus: "fixed"}}})
			wantOK := scenario == "close" || scenario == "already-closed"
			if (err == nil) != wantOK || wantOK && kept != 1 {
				t.Fatal(kept, err)
			}
			if err != nil && strings.Contains(err.Error(), "test-secret") {
				t.Fatal("credential leaked")
			}
			if scenario == "close" && (calls != 3 || patches != 1) {
				t.Fatal(calls, patches)
			}
			if (scenario == "changed-link" || scenario == "missing-version" || scenario == "already-closed") && patches != 0 {
				t.Fatal("unexpected update")
			}
		})
	}
}

func TestSMSBusinessErrorIsUsefulAndRedactsSession(t *testing.T) {
	old := smsHTTPClient
	smsHTTPClient = &http.Client{Transport: smsRoundTrip(func(*http.Request) (*http.Response, error) {
		payload, _ := json.Marshal(map[string]any{"message": "问题版本冲突：private+session/value " + "private%2Bsession%2Fvalue https://example.invalid/?token=private"})
		return &http.Response{StatusCode: 409, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(payload)))}, nil
	})}
	t.Cleanup(func() { smsHTTPClient = old })
	_, err := smsRequest(context.Background(), "sigen_system_session=private+session/value", "PATCH", "CSI/defects/SG-CSI-0365", map[string]any{"status": "关闭", "recordVersion": 1})
	if err == nil || !strings.Contains(err.Error(), "问题版本冲突") || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), "example.invalid") {
		t.Fatal(err)
	}
	if len([]rune(smsBusinessMessage(strings.Repeat("很长的错误", 1000), "sigen_system_session=secret"))) > 245 {
		t.Fatal("business message is not bounded")
	}
}
