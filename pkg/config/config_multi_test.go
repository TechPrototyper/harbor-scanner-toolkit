package config

import (
	"strings"
	"testing"
	"time"
)

func TestMultiEngineDefaults(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Engines, ",") != "grype" {
		t.Errorf("engines = %v, want the single-engine default [grype]", c.Engines)
	}
	if c.EngineTimeout != 5*time.Minute {
		t.Errorf("engine timeout = %v", c.EngineTimeout)
	}
	if c.AllowPartial {
		t.Error("a failed engine must fail the scan by default")
	}
	if !c.ProvenancePrefix {
		t.Error("provenance prefix must default to on")
	}
	if c.TrivyPath != "trivy" {
		t.Errorf("trivy path = %q", c.TrivyPath)
	}
	if c.DBRefreshInterval != 12*time.Hour {
		t.Errorf("db refresh interval = %v", c.DBRefreshInterval)
	}
}

func TestMultiEngineOverrides(t *testing.T) {
	c, err := Load(env(map[string]string{
		"SCANNER_ENGINES":             " grype , trivy ",
		"SCANNER_ENGINE_TIMEOUT":      "90s",
		"SCANNER_ALLOW_PARTIAL":       "true",
		"SCANNER_PROVENANCE_PREFIX":   "false",
		"SCANNER_TRIVY_PATH":          "/opt/trivy",
		"SCANNER_DB_REFRESH_INTERVAL": "6h",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Engines, ",") != "grype,trivy" {
		t.Errorf("engines = %v, want whitespace trimmed", c.Engines)
	}
	if c.EngineTimeout != 90*time.Second || !c.AllowPartial || c.ProvenancePrefix ||
		c.TrivyPath != "/opt/trivy" || c.DBRefreshInterval != 6*time.Hour {
		t.Errorf("overrides not applied: %+v", c)
	}
}

func TestEnginesValidation(t *testing.T) {
	// An empty value is indistinguishable from an unset variable (Getenv
	// returns "" for both), so it falls back to the default like every
	// other key. Everything that IS distinguishable must be rejected.
	c, err := Load(env(map[string]string{"SCANNER_ENGINES": ""}))
	if err != nil {
		t.Fatalf("an empty SCANNER_ENGINES must fall back to the default, got %v", err)
	}
	if strings.Join(c.Engines, ",") != "grype" {
		t.Errorf("engines = %v, want the default [grype]", c.Engines)
	}
	for _, bad := range []string{" , ", ",", "grype,grype", "grype,bogus", "grype,,trivy"} {
		if _, err := Load(env(map[string]string{"SCANNER_ENGINES": bad})); err == nil {
			t.Errorf("SCANNER_ENGINES=%q must be rejected", bad)
		}
	}
	if _, err := Load(env(map[string]string{"SCANNER_ENGINE_TIMEOUT": "soon"})); err == nil {
		t.Error("an unparseable engine timeout must be rejected")
	}
	if _, err := Load(env(map[string]string{"SCANNER_ALLOW_PARTIAL": "maybe"})); err == nil {
		t.Error("an unparseable boolean must be rejected")
	}
}

// Review after M6: main decided the code path by engine COUNT
// (len(cfg.Engines) > 1), so SCANNER_ENGINES=trivy fell through to the
// legacy single-runner path - which runs Grype. The adapter would have
// reported Grype findings while the operator had configured Trivy.
func TestUseEnginePath(t *testing.T) {
	cases := []struct {
		engines []string
		want    bool
		why     string
	}{
		{[]string{"grype"}, false, "the default keeps the published legacy behaviour"},
		{[]string{"trivy"}, true, "a single non-grype engine must NOT fall back to grype"},
		{[]string{"grype", "trivy"}, true, "several engines always use the engine path"},
		{[]string{"trivy", "grype"}, true, "order does not matter"},
	}
	for _, c := range cases {
		got := Config{Engines: c.engines}.UseEnginePath()
		if got != c.want {
			t.Errorf("UseEnginePath(%v) = %v, want %v: %s", c.engines, got, c.want, c.why)
		}
	}
}
