package config

import (
	"fmt"
	"net/url"
	"os"
	"strings"
)

// SSO contains public OIDC registration and authorization policy. Secrets are
// read exclusively from ARTEX_SSO_CLIENT_SECRET at runtime.
type SSO struct {
	Enabled       bool     `json:"enabled"`
	Issuer        string   `json:"issuer"`
	ClientID      string   `json:"client_id"`
	PublicOrigin  string   `json:"public_origin"`
	AdminRoles    []string `json:"admin_roles"`
	AdminSubjects []string `json:"admin_subjects"`
	RequiredRoles []string `json:"required_roles"`
}

func SSOConfig() (SSO, error) {
	c := Load().SSO
	if v := os.Getenv("ARTEX_SSO_ENABLED"); v != "" {
		if v != "true" && v != "false" {
			return c, fmt.Errorf("ARTEX_SSO_ENABLED must be true or false")
		}
		c.Enabled = v == "true"
	}
	if c.Issuer == "" {
		c.Issuer = "https://sso-dev.sigenergy.com/realms/company-internal"
	}
	if c.ClientID == "" {
		c.ClientID = "sigen-dast"
	}
	if c.PublicOrigin == "" {
		c.PublicOrigin = "https://sec-dast.sigenergy.com"
	}
	for key, dst := range map[string]*string{"ARTEX_SSO_ISSUER": &c.Issuer, "ARTEX_SSO_CLIENT_ID": &c.ClientID, "ARTEX_PUBLIC_ORIGIN": &c.PublicOrigin} {
		if v := os.Getenv(key); v != "" {
			*dst = strings.TrimSpace(v)
		}
	}
	for key, dst := range map[string]*[]string{"ARTEX_SSO_ADMIN_ROLES": &c.AdminRoles, "ARTEX_SSO_ADMIN_SUBJECTS": &c.AdminSubjects, "ARTEX_SSO_REQUIRED_ROLES": &c.RequiredRoles} {
		if v, ok := os.LookupEnv(key); ok {
			*dst = nil
			for _, item := range strings.Split(v, ",") {
				if item = strings.TrimSpace(item); item != "" {
					*dst = append(*dst, item)
				}
			}
		}
	}
	if !c.Enabled {
		return c, nil
	}
	issuer, err := url.Parse(c.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.RawQuery != "" || issuer.Fragment != "" || issuer.User != nil {
		return c, fmt.Errorf("SSO issuer must be an HTTPS issuer URL")
	}
	u, err := url.Parse(c.PublicOrigin)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"))) {
		return c, fmt.Errorf("ARTEX_PUBLIC_ORIGIN must be an HTTPS origin (HTTP loopback allowed for development)")
	}
	if strings.TrimSpace(c.ClientID) == "" {
		return c, fmt.Errorf("SSO client ID is required")
	}
	c.PublicOrigin = strings.TrimSuffix(c.PublicOrigin, "/")
	return c, nil
}
