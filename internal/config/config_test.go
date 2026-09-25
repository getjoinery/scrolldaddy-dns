package config

import (
	"strings"
	"testing"
)

func TestParseSites(t *testing.T) {
	sites, err := ParseSites(" https://scrolldaddy.app/|public_a|secret_a , https://networksentry.example|public_b|secret_b ")
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 2 || sites[0].Base != "https://scrolldaddy.app" || sites[0].PublicKey != "public_a" ||
		sites[1].SecretKey != "secret_b" || sites[1].Host() != "networksentry.example" {
		t.Errorf("parsed %+v", sites)
	}
}

func TestParseSitesRefuses(t *testing.T) {
	cases := map[string]string{
		"nothing":             "",
		"two fields":          "https://a.example|public_a",
		"plain http":          "http://a.example|public_a|secret_a",
		"a path":              "https://a.example/api|public_a|secret_a",
		"an empty secret":     "https://a.example|public_a|",
		"the same site twice": "https://a.example|p|s,https://a.example|q|r",
	}
	for name, raw := range cases {
		_, err := ParseSites(raw)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, secret := range []string{"secret_a", "public_a"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: the error carries a key: %v", name, err)
			}
		}
	}
}

// During a switchover the env file keeps 1.8.0's database lines, so the
// installer's rollback can start 1.8.0 from the same file. 2.0.0 reads only
// its own variables and must start with those lines present.
func TestLoadIgnoresRetiredVariables(t *testing.T) {
	t.Setenv("SCD_JOINERY_SITES", "https://a.example|public_a|secret_a")
	for _, k := range []string{"SCD_DB_HOST", "SCD_DB_PORT", "SCD_DB_NAME", "SCD_DB_USER", "SCD_DB_PASSWORD",
		"SCD_JOINERY_DB_URLS", "SCD_BLOCKLIST_RELOAD_INTERVAL"} {
		t.Setenv(k, "leftover")
	}
	cfg, err := Load()
	if err != nil || len(cfg.Sites) != 1 {
		t.Fatalf("Load with 1.8.0's variables present: %v", err)
	}
}
