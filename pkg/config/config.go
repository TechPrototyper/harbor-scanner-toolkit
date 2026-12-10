// Package config reads the adapter configuration from environment
// variables. All keys are prefixed SCANNER_.
package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Configuration keys.
const (
	keyAddr              = "SCANNER_API_ADDR"
	keyGrypePath         = "SCANNER_GRYPE_PATH"
	keyScanTimeout       = "SCANNER_SCAN_TIMEOUT"
	keyJobTTL            = "SCANNER_JOB_TTL"
	keyCleanupInterval   = "SCANNER_CLEANUP_INTERVAL"
	keyInsecureSkipTLS   = "SCANNER_REGISTRY_INSECURE_SKIP_TLS"
	keyUseHTTP           = "SCANNER_REGISTRY_USE_HTTP"
	keyDBAutoUpdate      = "SCANNER_GRYPE_DB_AUTO_UPDATE"
	keyPreferCVE         = "SCANNER_PREFER_CVE"
	keyLogLevel          = "SCANNER_LOG_LEVEL"
	keyEngines           = "SCANNER_ENGINES"
	keyEngineTimeout     = "SCANNER_ENGINE_TIMEOUT"
	keyAllowPartial      = "SCANNER_ALLOW_PARTIAL"
	keyProvenancePrefix  = "SCANNER_PROVENANCE_PREFIX"
	keyTrivyPath         = "SCANNER_TRIVY_PATH"
	keyDBRefreshInterval = "SCANNER_DB_REFRESH_INTERVAL"
	keyDBRefreshTimeout  = "SCANNER_DB_REFRESH_TIMEOUT"
	keyDBRefreshWait     = "SCANNER_DB_REFRESH_WAIT"
	keyDBMaxAge          = "SCANNER_DB_MAX_AGE"
	keyTrivySkipDBUpdate = "SCANNER_TRIVY_SKIP_DB_UPDATE"
	keyMaxConcurrent     = "SCANNER_MAX_CONCURRENT"
	keyQueueTimeout      = "SCANNER_QUEUE_TIMEOUT"
)

// Config of the adapter process.
type Config struct {
	Addr            string        // SCANNER_API_ADDR, default ":8080"
	GrypePath       string        // SCANNER_GRYPE_PATH, default "grype"
	ScanTimeout     time.Duration // SCANNER_SCAN_TIMEOUT, default 5m
	JobTTL          time.Duration // SCANNER_JOB_TTL, default 1h; 0 disables cleanup
	CleanupInterval time.Duration // SCANNER_CLEANUP_INTERVAL, default 5m
	InsecureSkipTLS bool          // SCANNER_REGISTRY_INSECURE_SKIP_TLS, default false
	UseHTTP         bool          // SCANNER_REGISTRY_USE_HTTP, default false
	DBAutoUpdate    bool          // SCANNER_GRYPE_DB_AUTO_UPDATE, default false
	PreferCVE       bool          // SCANNER_PREFER_CVE, default true
	LogLevel        string        // SCANNER_LOG_LEVEL, default "info" (debug|info|warn|error)

	// Multi-engine settings.
	Engines          []string      // SCANNER_ENGINES, default ["grype"]
	EngineTimeout    time.Duration // SCANNER_ENGINE_TIMEOUT, default 5m
	AllowPartial     bool          // SCANNER_ALLOW_PARTIAL, default false
	ProvenancePrefix bool          // SCANNER_PROVENANCE_PREFIX, default true
	TrivyPath        string        // SCANNER_TRIVY_PATH, default "trivy"

	// Vulnerability database freshness.
	//
	// DBRefreshInterval is how often the running adapter refreshes the
	// engines' databases; zero or negative turns the refresher off. Trivy
	// publishes a database about every six hours and Grype one a day, and
	// Trivy itself only downloads when its database says it is due, so a
	// shorter interval would not make either fetch more often.
	DBRefreshInterval time.Duration // SCANNER_DB_REFRESH_INTERVAL, default 6h
	DBRefreshTimeout  time.Duration // SCANNER_DB_REFRESH_TIMEOUT, default 10m, per engine
	// DBRefreshWait bounds how long a refresh waits for running scans to
	// finish before it gives up on that round.
	DBRefreshWait time.Duration // SCANNER_DB_REFRESH_WAIT, default 15m
	// DBMaxAge makes the Trivy engine fail a scan whose vulnerability
	// database was built longer ago than this; Grype enforces its own
	// five days. Zero disables the check.
	DBMaxAge time.Duration // SCANNER_DB_MAX_AGE, default 120h
	// TrivySkipDBUpdate runs Trivy scans with its database updates
	// (vulnerability and Java index) skipped. Leave it on: with the update
	// on, Trivy sends the registry token of the image pull to the registry
	// of its databases, which refuses it.
	TrivySkipDBUpdate bool // SCANNER_TRIVY_SKIP_DB_UPDATE, default true

	// Scan concurrency.
	MaxConcurrent int           // SCANNER_MAX_CONCURRENT, default 2; 0 means unlimited
	QueueTimeout  time.Duration // SCANNER_QUEUE_TIMEOUT, default 1h; 0 means a scan may wait for ever

	// Warnings are findings that do not stop the process but that the
	// operator should see; the caller logs them.
	Warnings []string
}

// Getenv is the lookup function; tests override it. Empty string means unset.
type Getenv func(key string) string

// knownEngines are the engine names the adapter can build drivers for;
// SCANNER_ENGINES must name a subset of them, or startup fails.
var knownEngines = map[string]bool{"grype": true, "trivy": true}

// Load parses the environment. Booleans accept true/false/1/0 (case-
// insensitive); durations use time.ParseDuration. Invalid values are
// errors, never silently defaulted.
func Load(getenv Getenv) (Config, error) {
	c := Config{
		Addr:              ":8080",
		GrypePath:         "grype",
		ScanTimeout:       5 * time.Minute,
		JobTTL:            time.Hour,
		CleanupInterval:   5 * time.Minute,
		PreferCVE:         true,
		LogLevel:          "info",
		Engines:           []string{"grype"},
		EngineTimeout:     5 * time.Minute,
		ProvenancePrefix:  true,
		TrivyPath:         "trivy",
		DBRefreshInterval: 6 * time.Hour,
		DBRefreshTimeout:  10 * time.Minute,
		DBRefreshWait:     15 * time.Minute,
		DBMaxAge:          120 * time.Hour,
		TrivySkipDBUpdate: true,
		MaxConcurrent:     2,
		QueueTimeout:      time.Hour,
	}

	if v := getenv(keyAddr); v != "" {
		c.Addr = v
	}
	if v := getenv(keyGrypePath); v != "" {
		c.GrypePath = v
	}

	durations := []struct {
		key string
		dst *time.Duration
	}{
		{keyScanTimeout, &c.ScanTimeout},
		{keyJobTTL, &c.JobTTL},
		{keyCleanupInterval, &c.CleanupInterval},
		{keyEngineTimeout, &c.EngineTimeout},
		{keyDBRefreshInterval, &c.DBRefreshInterval},
		{keyDBRefreshTimeout, &c.DBRefreshTimeout},
		{keyDBRefreshWait, &c.DBRefreshWait},
		{keyDBMaxAge, &c.DBMaxAge},
		{keyQueueTimeout, &c.QueueTimeout},
	}
	for _, d := range durations {
		v := getenv(d.key)
		if v == "" {
			continue
		}
		parsed, err := time.ParseDuration(v)
		if err != nil {
			return Config{}, fmt.Errorf("%s: %w", d.key, err)
		}
		*d.dst = parsed
	}

	bools := []struct {
		key string
		dst *bool
	}{
		{keyInsecureSkipTLS, &c.InsecureSkipTLS},
		{keyUseHTTP, &c.UseHTTP},
		{keyDBAutoUpdate, &c.DBAutoUpdate},
		{keyPreferCVE, &c.PreferCVE},
		{keyAllowPartial, &c.AllowPartial},
		{keyProvenancePrefix, &c.ProvenancePrefix},
		{keyTrivySkipDBUpdate, &c.TrivySkipDBUpdate},
	}
	for _, b := range bools {
		v := getenv(b.key)
		if v == "" {
			continue
		}
		parsed, err := parseBool(b.key, v)
		if err != nil {
			return Config{}, err
		}
		*b.dst = parsed
	}

	if v := getenv(keyLogLevel); v != "" {
		level := strings.ToLower(v)
		switch level {
		case "debug", "info", "warn", "error":
			c.LogLevel = level
		default:
			return Config{}, fmt.Errorf("%s: invalid level %q (want debug|info|warn|error)", keyLogLevel, v)
		}
	}

	if v := getenv(keyEngines); v != "" {
		names, err := parseEngines(v)
		if err != nil {
			return Config{}, err
		}
		c.Engines = names
	}

	if v := getenv(keyTrivyPath); v != "" {
		c.TrivyPath = v
	}

	if v := getenv(keyMaxConcurrent); v != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 {
			return Config{}, fmt.Errorf("%s: invalid value %q (want a whole number, 0 for unlimited)", keyMaxConcurrent, v)
		}
		c.MaxConcurrent = n
	}

	if err := c.validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// validate rejects combinations that would break the adapter at runtime
// rather than at startup, and notes the ones that merely look odd.
func (c *Config) validate() error {
	for _, d := range []struct {
		key string
		v   time.Duration
	}{
		{keyDBMaxAge, c.DBMaxAge},
		{keyQueueTimeout, c.QueueTimeout},
	} {
		if d.v < 0 {
			return fmt.Errorf("%s: %s must not be negative (0 switches it off)", d.key, d.v)
		}
	}
	for _, d := range []struct {
		key string
		v   time.Duration
	}{
		{keyDBRefreshTimeout, c.DBRefreshTimeout},
		{keyDBRefreshWait, c.DBRefreshWait},
	} {
		if d.v <= 0 {
			return fmt.Errorf("%s: %s must be positive", d.key, d.v)
		}
	}
	if c.DBMaxAge > 0 && c.RefresherEnabled() && c.DBMaxAge < c.DBRefreshInterval {
		c.Warnings = append(c.Warnings, fmt.Sprintf(
			"%s (%s) is shorter than %s (%s): scans will fail in the stretch between the database growing too old and the next refresh",
			keyDBMaxAge, c.DBMaxAge, keyDBRefreshInterval, c.DBRefreshInterval))
	}
	return nil
}

// RefresherEnabled reports whether the adapter refreshes the engines'
// databases itself (SCANNER_DB_REFRESH_INTERVAL above zero).
func (c Config) RefresherEnabled() bool { return c.DBRefreshInterval > 0 }

// parseEngines parses the SCANNER_ENGINES comma list. Every entry must
// be a known engine name exactly once; whitespace around entries is
// tolerated, unknown or duplicated names are rejected at startup, not
// at the first scan.
func parseEngines(value string) ([]string, error) {
	names := make([]string, 0)
	seen := make(map[string]bool)
	for _, part := range strings.Split(value, ",") {
		name := strings.TrimSpace(part)
		if name == "" {
			return nil, fmt.Errorf("%s: %q: empty engine name", keyEngines, value)
		}
		if !knownEngines[name] {
			return nil, fmt.Errorf("%s: unknown engine %q (known: grype, trivy)", keyEngines, name)
		}
		if seen[name] {
			return nil, fmt.Errorf("%s: duplicate engine %q", keyEngines, name)
		}
		seen[name] = true
		names = append(names, name)
	}
	return names, nil
}

func parseBool(key, value string) (bool, error) {
	switch strings.ToLower(value) {
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, fmt.Errorf("%s: invalid boolean %q (want true/false/1/0)", key, value)
	}
}

// UseEnginePath reports whether the adapter must run the multi-engine
// path (engine.RunAll + merge) instead of the legacy single-runner one.
//
// The legacy path exists solely to keep the published single-engine
// Grype adapter byte-for-byte unchanged, so it applies to exactly one
// configuration: the default ["grype"]. Anything else - a different
// single engine, or several - goes through the engine path. Deciding
// this by engine COUNT would silently run Grype for
// SCANNER_ENGINES=trivy.
func (c Config) UseEnginePath() bool {
	return !(len(c.Engines) == 1 && c.Engines[0] == "grype")
}
