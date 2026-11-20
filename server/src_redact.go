package server

import "regexp"

var srcSecretHeaders = regexp.MustCompile(`(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key):[^\r\n]*`)
var srcSecretJSON = regexp.MustCompile(`(?i)("(?:password|passwd|access_token|refresh_token|token|secret|authorization|cookie)"\s*:\s*)"(?:\\.|[^"\\])*"`)
var srcBearerValue = regexp.MustCompile(`(?i)\bBearer\s+[a-zA-Z0-9._~+/=-]+`)
var srcJWTValue = regexp.MustCompile(`\beyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+`)

func srcRedact(text string) string {
	text = srcSecretHeaders.ReplaceAllString(text, "$1: [REDACTED]")
	text = srcSecretJSON.ReplaceAllString(text, `${1}"[REDACTED]"`)
	text = srcBearerValue.ReplaceAllString(text, "Bearer [REDACTED]")
	return srcJWTValue.ReplaceAllString(text, "[REDACTED]")
}
