package db

import "testing"

func TestSRCSecopsOriginPathAndTemplateBoundary(t *testing.T) {
	c := SRCConfig{AllowedHosts: []string{"api-test.sigencloud.com"}, AllowedOrigins: []string{"https://api-test.sigencloud.com"}, PathPrefixes: []string{"/score/"}}
	for _, raw := range []string{"http://api-test.sigencloud.com/score/x", "https://api-test.sigencloud.com/other/x", "https://api-test.sigencloud.com/score/../other", "https://api-test.sigencloud.com/score/%252e%252e/other", "https://api-test.sigencloud.com:443/score/x", "https://api-test.sigencloud.com.evil.invalid/score/x", "https://user:pass@api-test.sigencloud.com/score/x", "https://api-test.sigencloud.com/score/x#other"} {
		if c.Allows(raw) {
			t.Errorf("scope escape accepted: %s", raw)
		}
	}
	if !c.Allows("https://api-test.sigencloud.com/score/items/1?q=%27") {
		t.Fatal("legitimate query rejected")
	}
	ep := SRCSecopsEndpoint{ID: "item", Method: "GET", URL: "https://api-test.sigencloud.com/score/items/{id}"}
	params, err := ep.Match("https://api-test.sigencloud.com/score/items/42?x=1", "GET")
	if err != nil || params["id"] != "42" {
		t.Fatal(params, err)
	}
	for _, raw := range []string{"https://api-test.sigencloud.com/score/items/1/extra", "https://api-test.sigencloud.com/score/items/%252fsecret", "https://api-test.sigencloud.com/score/items/%2e%2e"} {
		if _, err = ep.Match(raw, "GET"); err == nil {
			t.Errorf("template escape accepted: %s", raw)
		}
	}
	if _, err = ep.Match("https://api-test.sigencloud.com/score/items/1", "POST"); err == nil {
		t.Fatal("method override accepted")
	}
}

func TestSRCSecopsConfigValidation(t *testing.T) {
	for _, cfg := range []SRCConfig{
		{AllowedHosts: []string{"api-test.sigencloud.com"}, AllowedOrigins: []string{"https://outside.invalid"}},
		{AllowedHosts: []string{"api-test.sigencloud.com"}, PathPrefixes: []string{"/score/../"}},
		{AllowedHosts: []string{"api-test.sigencloud.com"}, Secops: &SRCSecopsSource{MCPServerID: 1, ServiceID: "../other"}},
	} {
		if _, _, _, err := NormalizeTaskMode(ModeSRC, cfg, 600, 0, 0); err == nil {
			t.Fatal("invalid config accepted", cfg)
		}
	}
}
