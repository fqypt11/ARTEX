package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestSMSConfirmationUsesVerifiedRetestAndPreservesHumanOpinions(t *testing.T) {
	for _, scenario := range []string{"empty", "human", "legacy-human", "missing-proof", "one-empty", "empty-html"} {
		t.Run(scenario, func(t *testing.T) {
			patched, closed := false, false
			version := 1
			saved := map[string]any{}
			fakeSMS(t, func(r *http.Request) (int, any) {
				issue := smsTestIssue("SG-CSI-0365", "780")
				issue["recordVersion"] = json.Number(strconv.Itoa(version))
				if scenario != "human" {
					issue["testConfirmHtml"] = ""
					issue["regressionResultHtml"] = ""
				}
				if scenario == "one-empty" {
					issue["testConfirmHtml"] = "<p>人工确认，不可覆盖</p>"
				}
				if scenario == "empty-html" {
					issue["testConfirmHtml"] = "<p><br>&nbsp;\u200b</p>"
				}
				if scenario == "legacy-human" {
					issue["rawFields"] = map[string]any{"ceshijingliquerenyijian": "<p>旧人工意见</p>", "huiguiceshijielun": "<p>旧人工回归</p>"}
				}
				for key, value := range saved {
					issue[key] = value
				}
				if closed {
					issue["status"] = "关闭"
				}
				if r.Method == "PATCH" {
					patched = true
					var body map[string]any
					decoder := json.NewDecoder(r.Body)
					decoder.UseNumber()
					if decoder.Decode(&body) != nil {
						t.Fatal("invalid patch")
					}
					if scenario == "missing-proof" {
						t.Fatal("wrote confirmation without a verified retest")
					}
					if _, exists := body["regressionResultHtml"]; exists {
						t.Fatal("only the test manager confirmation may be filled")
					}
					if body["recordVersion"] != json.Number(strconv.Itoa(version)) {
						t.Fatal("stale update version", body)
					}
					version++
					if body["status"] == "关闭" {
						if !smsOpinionPresent(issue, "testConfirmHtml") {
							t.Fatal("closed before opinions were saved")
						}
						if len(body) != 3 {
							t.Fatal("status update must remain minimal")
						}
						closed = true
						return 200, issue
					}
					if scenario == "human" || scenario == "legacy-human" {
						if len(body) != 3 {
							t.Fatal("overwrote human opinions", body)
						}
					} else {
						if scenario == "one-empty" {
							if _, exists := body["testConfirmHtml"]; exists {
								t.Fatal("overwrote existing confirmation")
							}
						}
						for _, field := range []string{"testConfirmHtml"} {
							if scenario == "one-empty" && field == "testConfirmHtml" {
								continue
							}
							text, ok := body[field].(string)
							if !ok || !strings.Contains(text, "DAST 自动同步") || !strings.Contains(text, "#35") || !strings.Contains(text, "已修复") || strings.Contains(text, "<script>") || !strings.Contains(text, "&lt;script&gt;") || !strings.Contains(text, "id=780") {
								t.Fatal(field, text)
							}
						}
					}
					for key, value := range body {
						if key != "recordVersion" {
							saved[key] = value
						}
					}
				}
				return 200, issue
			})
			item := Item{FindingID: 780, ToStatus: "fixed", VerifiedRetestID: 35, VerifiedRetestSummary: "对照正常，已修复 <script>untrusted</script>"}
			if scenario == "missing-proof" {
				item.VerifiedRetestID = 0
			}
			cfg := map[string]any{"project_key": "CSI", "source_origin": "https://sec-dast.sigenergy.com", "cookie_header": "sigen_system_session=test-secret", "bindings": map[string]SMSBinding{"780": {ProjectKey: "CSI", IssueKey: "SG-CSI-0365", Code: "SG-CSI-0365"}}}
			_, err := (smsChannel{}).Send(context.Background(), cfg, Message{Items: []Item{item}})
			if scenario == "missing-proof" {
				if err == nil || !IsPermanent(err) || patched {
					t.Fatal(err, patched)
				}
			} else if err != nil || !patched || !closed {
				t.Fatal(err, patched)
			}
		})
	}
}

func TestSMSRichOpinionsKeepMeaningfulExistingContent(t *testing.T) {
	for _, value := range []string{"<p>人工意见</p>", `<img src="/image">`, "<table></table>", "<p>0</p>"} {
		if !smsRichTextPresent(value) {
			t.Fatal(value)
		}
	}
	for _, value := range []string{"", "  ", "<p><br></p>", "<p>&nbsp;\u200b</p>"} {
		if smsRichTextPresent(value) {
			t.Fatal(value)
		}
	}
}
