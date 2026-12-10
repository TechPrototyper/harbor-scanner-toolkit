package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) Getenv { return func(k string) string { return m[k] } }

func TestDefaults(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{Addr: ":8080", GrypePath: "grype", ScanTimeout: 5 * time.Minute, JobTTL: time.Hour,
		CleanupInterval: 5 * time.Minute, PreferCVE: true, LogLevel: "info",
		Engines: []string{"grype"}, EngineTimeout: 5 * time.Minute, ProvenancePrefix: true,
		TrivyPath: "trivy", DBRefreshInterval: 6 * time.Hour, DBRefreshTimeout: 10 * time.Minute,
		DBRefreshWait: 15 * time.Minute, DBMaxAge: 120 * time.Hour, TrivySkipDBUpdate: true,
		MaxConcurrent: 2, QueueTimeout: time.Hour}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("defaults = %+v, want %+v", c, want)
	}
}

func TestOverrides(t *testing.T) {
	c, err := Load(env(map[string]string{
		"SCANNER_API_ADDR": ":9000", "SCANNER_GRYPE_PATH": "/opt/grype", "SCANNER_SCAN_TIMEOUT": "90s",
		"SCANNER_JOB_TTL": "0", "SCANNER_CLEANUP_INTERVAL": "1m", "SCANNER_REGISTRY_INSECURE_SKIP_TLS": "TRUE",
		"SCANNER_REGISTRY_USE_HTTP": "1", "SCANNER_GRYPE_DB_AUTO_UPDATE": "true", "SCANNER_PREFER_CVE": "false",
		"SCANNER_LOG_LEVEL": "debug",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{Addr: ":9000", GrypePath: "/opt/grype", ScanTimeout: 90 * time.Second, JobTTL: 0,
		CleanupInterval: time.Minute, InsecureSkipTLS: true, UseHTTP: true, DBAutoUpdate: true, PreferCVE: false, LogLevel: "debug",
		Engines: []string{"grype"}, EngineTimeout: 5 * time.Minute, ProvenancePrefix: true,
		TrivyPath: "trivy", DBRefreshInterval: 6 * time.Hour, DBRefreshTimeout: 10 * time.Minute,
		DBRefreshWait: 15 * time.Minute, DBMaxAge: 120 * time.Hour, TrivySkipDBUpdate: true,
		MaxConcurrent: 2, QueueTimeout: time.Hour}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("got %+v, want %+v", c, want)
	}
}

func TestInvalidValues(t *testing.T) {
	for k, v := range map[string]string{
		"SCANNER_SCAN_TIMEOUT":               "soon",
		"SCANNER_REGISTRY_INSECURE_SKIP_TLS": "yes",
		"SCANNER_LOG_LEVEL":                  "loud",
	} {
		if _, err := Load(env(map[string]string{k: v})); err == nil {
			t.Errorf("%s=%q must be rejected", k, v)
		}
	}
}

// ── database freshness and scan concurrency ───────────────────────────

func TestFreshnessAndConcurrencySettings(t *testing.T) {
	c, err := Load(env(map[string]string{
		"SCANNER_DB_REFRESH_INTERVAL": "2m", "SCANNER_DB_REFRESH_TIMEOUT": "30s", "SCANNER_DB_REFRESH_WAIT": "1m",
		"SCANNER_DB_MAX_AGE": "48h", "SCANNER_TRIVY_SKIP_DB_UPDATE": "false",
		"SCANNER_MAX_CONCURRENT": "5", "SCANNER_QUEUE_TIMEOUT": "30m",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.DBRefreshInterval != 2*time.Minute || c.DBRefreshTimeout != 30*time.Second || c.DBRefreshWait != time.Minute ||
		c.DBMaxAge != 48*time.Hour || c.TrivySkipDBUpdate || c.MaxConcurrent != 5 || c.QueueTimeout != 30*time.Minute {
		t.Fatalf("got %+v", c)
	}
	if !c.RefresherEnabled() {
		t.Error("a positive interval enables the refresher")
	}
}

func TestZeroAndNegativeIntervalDisableTheRefresher(t *testing.T) {
	for _, v := range []string{"0", "0s", "-1h"} {
		c, err := Load(env(map[string]string{"SCANNER_DB_REFRESH_INTERVAL": v}))
		if err != nil {
			t.Fatalf("%q must be accepted: %v", v, err)
		}
		if c.RefresherEnabled() {
			t.Errorf("interval %q must disable the refresher", v)
		}
	}
}

func TestZeroDisablesTheAgeCheckAndLiftsTheConcurrencyCap(t *testing.T) {
	c, err := Load(env(map[string]string{"SCANNER_DB_MAX_AGE": "0", "SCANNER_MAX_CONCURRENT": "0", "SCANNER_QUEUE_TIMEOUT": "0"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.DBMaxAge != 0 || c.MaxConcurrent != 0 || c.QueueTimeout != 0 {
		t.Fatalf("got %+v", c)
	}
}

func TestInvalidFreshnessAndConcurrencyValuesAreRejected(t *testing.T) {
	for k, v := range map[string]string{
		"SCANNER_MAX_CONCURRENT":       "-1",
		"SCANNER_DB_MAX_AGE":           "-5h",
		"SCANNER_DB_REFRESH_TIMEOUT":   "0",
		"SCANNER_DB_REFRESH_WAIT":      "-1m",
		"SCANNER_QUEUE_TIMEOUT":        "-1s",
		"SCANNER_TRIVY_SKIP_DB_UPDATE": "maybe",
		"SCANNER_DB_REFRESH_INTERVAL":  "6 hours",
	} {
		if _, err := Load(env(map[string]string{k: v})); err == nil {
			t.Errorf("%s=%q must be rejected", k, v)
		}
	}
}

func TestAMaxAgeBelowTheRefreshIntervalIsWorthAWarning(t *testing.T) {
	c, err := Load(env(map[string]string{"SCANNER_DB_MAX_AGE": "1h", "SCANNER_DB_REFRESH_INTERVAL": "6h"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "SCANNER_DB_MAX_AGE") {
		t.Fatalf("warnings = %v", c.Warnings)
	}
	c, _ = Load(env(map[string]string{"SCANNER_DB_MAX_AGE": "1h", "SCANNER_DB_REFRESH_INTERVAL": "0"}))
	if len(c.Warnings) != 0 {
		t.Errorf("without a refresher there is nothing to compare: %v", c.Warnings)
	}
	c, _ = Load(env(nil))
	if len(c.Warnings) != 0 {
		t.Errorf("the defaults must not warn: %v", c.Warnings)
	}
}

func TestMaxConcurrentMustBeAWholeNumber(t *testing.T) {
	for _, v := range []string{"two", "1.5", "2x"} {
		if _, err := Load(env(map[string]string{"SCANNER_MAX_CONCURRENT": v})); err == nil {
			t.Errorf("SCANNER_MAX_CONCURRENT=%q must be rejected", v)
		}
	}
}
