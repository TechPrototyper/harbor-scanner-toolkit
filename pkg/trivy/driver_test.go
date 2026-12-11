package trivy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/engine"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
)

var _ engine.Driver = (*CLIDriver)(nil)

type stubExec struct {
	stdout  []byte
	err     error
	gotName string
	gotArgs []string
	gotEnv  []string
	delay   time.Duration
}

func (s *stubExec) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	s.gotName, s.gotArgs, s.gotEnv = name, args, env
	if len(args) > 0 && args[0] == "version" {
		return []byte(`{"Version":"0.68.2","VulnerabilityDB":{"UpdatedAt":"2026-09-06T12:00:00Z"}}`), nil
	}
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.stdout, s.err
}

var target = engine.Target{
	Repository: "platform/app",
	Digest:     "sha256:0000",
	Registry:   "https://harbor.example:8443/",
	Auth:       "Bearer tok.en",
}

func loadReport(t *testing.T) *Report {
	t.Helper()
	raw, err := os.ReadFile("testdata/trivy-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	var rep Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("fixture must parse: %v", err)
	}
	return &rep
}

func envValue(env []string, key string) (string, bool) {
	for _, e := range env {
		if strings.HasPrefix(e, key+"=") {
			return strings.TrimPrefix(e, key+"="), true
		}
	}
	return "", false
}

// wantQuiet fails the test unless env turns off Trivy's version check and
// its telemetry, which every Trivy process of the driver must do.
func wantQuiet(t *testing.T, what string, env []string) {
	t.Helper()
	for _, key := range []string{EnvSkipVersionCheck, EnvDisableTelemetry} {
		if v, ok := envValue(env, key); !ok || v != "true" {
			t.Errorf("%s: %s = %q (present=%v), want true", what, key, v, ok)
		}
	}
}

// The names are Trivy's: the flags --skip-version-check and
// --disable-telemetry, read from the environment with the TRIVY_ prefix.
func TestVersionCheckAndTelemetryVariableNames(t *testing.T) {
	if EnvSkipVersionCheck != "TRIVY_SKIP_VERSION_CHECK" || EnvDisableTelemetry != "TRIVY_DISABLE_TELEMETRY" {
		t.Fatalf("variable names changed: %s, %s", EnvSkipVersionCheck, EnvDisableTelemetry)
	}
}

func find(t *testing.T, items []harbor.VulnerabilityItem, id, pkg string) harbor.VulnerabilityItem {
	t.Helper()
	for _, it := range items {
		if it.ID == id && it.Pkg == pkg {
			return it
		}
	}
	t.Fatalf("item %s/%s not found", id, pkg)
	return harbor.VulnerabilityItem{}
}

func TestNewDefaults(t *testing.T) {
	d := New(Options{})
	if d.Opts.Path != "trivy" || d.Opts.Timeout != 5*time.Minute || d.Opts.UpdateDB || d.Exec == nil {
		t.Fatalf("defaults not applied: %+v exec=%v", d.Opts, d.Exec != nil)
	}
}

// The scan-time update default used to be applied only to a completely
// zero Options value, so a caller that set any field (path, cache dir,
// timeout, TLS flags: every real caller) silently got the opposite of
// the documented default. The field is now the inverse, whose zero value
// is the safe one, and no combination of other fields can change that.
func TestScanNeverUpdatesTheDatabasesUnlessAsked(t *testing.T) {
	for name, opts := range map[string]Options{
		"zero":            {},
		"path only":       {Path: "/usr/bin/trivy"},
		"cache dir":       {CacheDir: "/cache"},
		"timeout":         {Timeout: time.Minute},
		"tls flags":       {InsecureTLS: true, UseHTTP: true},
		"everything else": {Path: "/t", Timeout: time.Second, InsecureTLS: true, UseHTTP: true, CacheDir: "/c", MaxDBAge: time.Hour},
	} {
		cmd, err := New(opts).BuildCommand(target)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{EnvSkipDBUpdate, EnvSkipJavaDBUpdate} {
			if v, ok := envValue(cmd.Env, key); !ok || v != "true" {
				t.Errorf("%s: %s = %q (present=%v), want true", name, key, v, ok)
			}
		}
		wantQuiet(t, "scan "+name, cmd.Env)
	}
}

// Trivy opens its Java database lazily, the first time it meets a JAR,
// and would then download it with the registry token of the image pull.
func TestUpdateDBLetsTrivyUpdateBothDatabases(t *testing.T) {
	cmd, err := New(Options{UpdateDB: true}).BuildCommand(target)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{EnvSkipDBUpdate, EnvSkipJavaDBUpdate} {
		if v, ok := envValue(cmd.Env, key); !ok || v != "false" {
			t.Errorf("%s = %q (present=%v), want false when UpdateDB is set", key, v, ok)
		}
	}
	wantQuiet(t, "scan with UpdateDB", cmd.Env)
}

func TestImageRef(t *testing.T) {
	ref, err := ImageRef(target)
	if err != nil {
		t.Fatal(err)
	}
	if ref != "harbor.example:8443/platform/app@sha256:0000" {
		t.Fatalf("ref = %q", ref)
	}
	if _, err := ImageRef(engine.Target{}); err == nil {
		t.Fatal("empty target must be an error")
	}
	if _, err := ImageRef(engine.Target{Registry: "https://h", Repository: "r"}); err == nil {
		t.Fatal("missing digest must be an error")
	}
}

func TestBuildCommandBearer(t *testing.T) {
	cmd, err := New(Options{}).BuildCommand(target)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(cmd.Args, " ")
	for _, want := range []string{"image", "--format json", "--quiet", "harbor.example:8443/platform/app@sha256:0000"} {
		if !strings.Contains(joined, want) {
			t.Errorf("args %q missing %q", joined, want)
		}
	}
	if v, ok := envValue(cmd.Env, EnvToken); !ok || v != "tok.en" {
		t.Errorf("%s = %q (present=%v)", EnvToken, v, ok)
	}
	if _, ok := envValue(cmd.Env, EnvUsername); ok {
		t.Error("no username for Bearer auth")
	}
	if v, _ := envValue(cmd.Env, EnvSkipDBUpdate); v != "true" {
		t.Errorf("%s = %q, want true by default", EnvSkipDBUpdate, v)
	}
	if v, _ := envValue(cmd.Env, EnvSkipJavaDBUpdate); v != "true" {
		t.Errorf("%s = %q, want true by default", EnvSkipJavaDBUpdate, v)
	}
	wantQuiet(t, "bearer scan", cmd.Env)
	// credentials must never appear on the command line
	if strings.Contains(joined, "tok.en") {
		t.Error("credentials leaked into argv")
	}
}

func TestBuildCommandBasicAndFlags(t *testing.T) {
	cred := base64.StdEncoding.EncodeToString([]byte("robot$scanner:s3:cr3t"))
	d := New(Options{InsecureTLS: true, UseHTTP: true, UpdateDB: true, CacheDir: "/tmp/trivy"})
	tt := target
	tt.Auth = "Basic " + cred
	cmd, err := d.BuildCommand(tt)
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		EnvUsername: "robot$scanner",
		EnvPassword: "s3:cr3t", // only the first colon separates
		EnvInsecure: "true",
		EnvNonSSL:   "true",
		EnvCacheDir: "/tmp/trivy",
	} {
		if v, ok := envValue(cmd.Env, key); !ok || v != want {
			t.Errorf("%s = %q (present=%v), want %q", key, v, ok, want)
		}
	}
	if v, _ := envValue(cmd.Env, EnvSkipDBUpdate); v != "false" {
		t.Errorf("%s = %q, want false when UpdateDB is set", EnvSkipDBUpdate, v)
	}
	wantQuiet(t, "basic scan", cmd.Env)
}

func TestBuildCommandAnonymousAndBadScheme(t *testing.T) {
	d := New(Options{})
	tt := target
	tt.Auth = ""
	cmd, err := d.BuildCommand(tt)
	if err != nil {
		t.Fatalf("anonymous must be allowed: %v", err)
	}
	wantQuiet(t, "anonymous scan", cmd.Env)
	if _, ok := envValue(cmd.Env, EnvUsername); ok {
		t.Error("no credentials expected")
	}
	tt.Auth = "Digest abc"
	if _, err := d.BuildCommand(tt); err == nil {
		t.Error("unknown scheme must be rejected")
	}
	tt.Auth = "Basic %%%notbase64"
	if _, err := d.BuildCommand(tt); err == nil {
		t.Error("invalid base64 must be rejected")
	}
}

func TestInfo(t *testing.T) {
	d := New(Options{})
	se := &stubExec{}
	d.Exec = se
	info, err := d.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(se.gotArgs) == 0 || se.gotArgs[0] != "version" {
		t.Fatalf("Info did not run trivy version: %v", se.gotArgs)
	}
	wantQuiet(t, "version", se.gotEnv)
	if info.Name != EngineName || info.Version != "0.68.2" {
		t.Errorf("info = %+v", info)
	}
	if info.DB == "" {
		t.Error("DB build date must be reported")
	}
	if info.Initial() != "T" {
		t.Errorf("initial = %q, want T", info.Initial())
	}
}

func TestMapSeverity(t *testing.T) {
	cases := map[string]harbor.Severity{
		"CRITICAL": harbor.SevCritical, "HIGH": harbor.SevHigh, "MEDIUM": harbor.SevMedium,
		"LOW": harbor.SevLow, "UNKNOWN": harbor.SevUnknown, "": harbor.SevUnknown,
		"critical": harbor.SevCritical, "bogus": harbor.SevUnknown,
	}
	for in, want := range cases {
		if got := MapSeverity(in); got != want {
			t.Errorf("MapSeverity(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestMapFixtureCountAndDistribution(t *testing.T) {
	items := Map(loadReport(t))
	if len(items) != 94 {
		t.Fatalf("want 94 items from the fixture, got %d", len(items))
	}
	dist := map[harbor.Severity]int{}
	for _, it := range items {
		dist[it.Severity]++
		if it.VendorAttributes[AttrSource] != EngineName {
			t.Fatalf("%s: source = %v, want trivy", it.ID, it.VendorAttributes[AttrSource])
		}
	}
	want := map[harbor.Severity]int{
		harbor.SevCritical: 1, harbor.SevHigh: 60, harbor.SevMedium: 28,
		harbor.SevLow: 2, harbor.SevUnknown: 3,
	}
	for sev, n := range want {
		if dist[sev] != n {
			t.Errorf("severity %s: got %d, want %d", sev, dist[sev], n)
		}
	}
}

func TestMapFieldsCritical(t *testing.T) {
	items := Map(loadReport(t))
	it := find(t, items, "CVE-2026-56854", "golang.org/x/crypto")
	if it.Severity != harbor.SevCritical {
		t.Errorf("severity = %s", it.Severity)
	}
	if it.Version != "v0.50.0" {
		t.Errorf("version = %q (verbatim from InstalledVersion)", it.Version)
	}
	if it.FixVersion != "0.55.0" {
		t.Errorf("fix_version = %q", it.FixVersion)
	}
	if it.Description == "" {
		t.Error("description must be filled")
	}
	if len(it.Links) < 2 || !strings.Contains(it.Links[0], "avd.aquasec.com") {
		t.Errorf("links must start with PrimaryURL, got %v", it.Links[:min(2, len(it.Links))])
	}
	if len(it.CweIDs) != 1 || it.CweIDs[0] != "CWE-863" {
		t.Errorf("cwe_ids = %v", it.CweIDs)
	}
	if it.Layer == nil || it.Layer.Digest == "" {
		t.Errorf("layer = %+v", it.Layer)
	}
	if it.PreferredCVSS == nil || it.PreferredCVSS.ScoreV3 == nil {
		t.Fatalf("preferred_cvss missing: %+v", it.PreferredCVSS)
	}
	if it.VendorAttributes[AttrPURL] == nil || it.VendorAttributes[AttrTarget] == nil {
		t.Errorf("vendor attrs = %v", it.VendorAttributes)
	}
}

func TestMapPicksHighestCVSSScore(t *testing.T) {
	rep := &Report{Results: []Result{{Target: "app", Vulnerabilities: []Vulnerability{{
		VulnerabilityID: "CVE-2020-1", PkgName: "p", InstalledVersion: "1", Severity: "HIGH",
		CVSS: map[string]CVSS{
			"redhat": {V3Vector: "low-vec", V3Score: 5.0, V2Vector: "v2-low", V2Score: 3.0},
			"nvd":    {V3Vector: "high-vec", V3Score: 9.1, V2Vector: "v2-high", V2Score: 7.5},
		},
	}}}}}
	it := Map(rep)[0]
	if it.PreferredCVSS == nil || *it.PreferredCVSS.ScoreV3 != 9.1 || it.PreferredCVSS.VectorV3 != "high-vec" {
		t.Fatalf("highest V3 must win: %+v", it.PreferredCVSS)
	}
	if it.PreferredCVSS.ScoreV2 == nil || *it.PreferredCVSS.ScoreV2 != 7.5 || it.PreferredCVSS.VectorV2 != "v2-high" {
		t.Errorf("highest V2 must win: %+v", it.PreferredCVSS)
	}
}

func TestMapNonCVEKeepsSourceID(t *testing.T) {
	items := Map(loadReport(t))
	it := find(t, items, "GHSA-w5pp-99ch-qj29", "github.com/go-git/go-git/v5")
	if it.VendorAttributes[AttrSourceID] != "GHSA-w5pp-99ch-qj29" {
		t.Errorf("non-CVE id must be preserved as source_id: %v", it.VendorAttributes)
	}
}

func TestMapEmptyAndNoFix(t *testing.T) {
	if items := Map(&Report{}); len(items) != 0 {
		t.Fatalf("empty report -> no items, got %d", len(items))
	}
	rep := &Report{Results: []Result{{Target: "app", Vulnerabilities: []Vulnerability{{
		VulnerabilityID: "CVE-2020-2", PkgName: "p", InstalledVersion: "1", Severity: "LOW", Title: "only a title",
	}}}}}
	it := Map(rep)[0]
	if it.FixVersion != "" {
		t.Errorf("missing FixedVersion must stay empty, got %q", it.FixVersion)
	}
	if it.Description != "only a title" {
		t.Errorf("Title must stand in for an empty Description, got %q", it.Description)
	}
	if it.Links == nil {
		t.Error("links must be non-nil so the report marshals as []")
	}
}

func TestScanEndToEnd(t *testing.T) {
	raw, _ := os.ReadFile("testdata/trivy-sample.json")
	se := &stubExec{stdout: raw}
	d := New(Options{Path: "/opt/trivy"})
	d.Exec = se
	items, err := d.Scan(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 94 {
		t.Fatalf("want 94 items, got %d", len(items))
	}
	if se.gotName != "/opt/trivy" {
		t.Errorf("binary path = %q", se.gotName)
	}
}

func TestScanErrors(t *testing.T) {
	d := New(Options{})
	d.Exec = &stubExec{err: errors.New("exit status 1: db is corrupt")}
	if _, err := d.Scan(context.Background(), target); err == nil || !strings.Contains(err.Error(), "db is corrupt") {
		t.Fatalf("engine error must surface: %v", err)
	}
	d.Exec = &stubExec{stdout: []byte("not json")}
	if _, err := d.Scan(context.Background(), target); err == nil {
		t.Fatal("unparseable output must be an error")
	}
}

func TestScanTimeout(t *testing.T) {
	d := New(Options{Timeout: 50 * time.Millisecond})
	d.Exec = &stubExec{stdout: []byte("{}"), delay: 2 * time.Second}
	start := time.Now()
	_, err := d.Scan(context.Background(), target)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("timeout not enforced")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Harbor's portal renders vendor_attributes.CVSS ({vendor: {V3Score, ...}})
// in its CVSS3 column. Trivy's own shape is exactly that, so every vendor
// of the report is carried over under the name Trivy gave it.
func TestMapWritesVendorCVSSForHarbor(t *testing.T) {
	rep := &Report{Results: []Result{{Target: "app", Vulnerabilities: []Vulnerability{{
		VulnerabilityID: "CVE-2020-1", PkgName: "p", InstalledVersion: "1", Severity: "HIGH",
		CVSS: map[string]CVSS{
			"nvd":     {V3Vector: "v3-nvd", V3Score: 9.1, V2Vector: "v2-nvd", V2Score: 7.5, V40Vector: "v4", V40Score: 9.9},
			"redhat":  {V3Vector: "v3-rh", V3Score: 5.0},
			"bitnami": {V2Vector: "v2-bit", V2Score: 3.0},
			"ghsa":    {V40Vector: "only-v4", V40Score: 8.0}, // no Harbor field: skipped
			"empty":   {},
		},
	}, {
		VulnerabilityID: "CVE-2020-2", PkgName: "q", InstalledVersion: "1", Severity: "LOW",
	}}}}}
	items := Map(rep)
	raw, err := json.Marshal(items[0].VendorAttributes[AttrCVSS])
	if err != nil {
		t.Fatal(err)
	}
	want := `{"bitnami":{"V2Score":3,"V2Vector":"v2-bit"},` +
		`"nvd":{"V3Score":9.1,"V3Vector":"v3-nvd","V2Score":7.5,"V2Vector":"v2-nvd"},` +
		`"redhat":{"V3Score":5,"V3Vector":"v3-rh"}}`
	if string(raw) != want {
		t.Errorf("vendor_attributes.CVSS =\n %s\nwant\n %s", raw, want)
	}
	if _, has := items[1].VendorAttributes[AttrCVSS]; has {
		t.Error("an item without scores must not carry the attribute")
	}
}

func TestMapFixtureVendorCVSS(t *testing.T) {
	items := Map(loadReport(t))
	it := find(t, items, "CVE-2026-27145", "stdlib")
	m, ok := it.VendorAttributes[AttrCVSS].(harbor.VendorCVSSMap)
	if !ok || m["redhat"].V3Score == nil || *m["redhat"].V3Score != 7.5 || m["bitnami"].V3Score == nil || *m["bitnami"].V3Score != 6.5 {
		t.Fatalf("vendor_attributes.CVSS = %#v", it.VendorAttributes[AttrCVSS])
	}
}

// recExec records every call, so that a method that runs several commands
// can be checked command by command.
type recExec struct {
	calls []execCall
	fail  map[string]error // by the flag that selects the command
}

type execCall struct {
	name string
	args []string
	env  []string
}

func (r *recExec) Run(_ context.Context, name string, args []string, env []string) ([]byte, error) {
	r.calls = append(r.calls, execCall{name, args, env})
	for _, a := range args {
		if err := r.fail[a]; err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func TestRefreshDBRunsTheInitContainerCommandsWithoutRegistryCredentials(t *testing.T) {
	re := &recExec{}
	d := New(Options{Path: "/usr/bin/trivy", CacheDir: "/cache", InsecureTLS: true, UseHTTP: true, MaxDBAge: time.Hour})
	d.Exec = re
	if err := d.RefreshDB(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(re.calls) != 2 {
		t.Fatalf("want two commands (vulnerability DB, Java DB), got %d: %+v", len(re.calls), re.calls)
	}
	wantArgs := [][]string{
		{"image", "--download-db-only", "--quiet"},
		{"image", "--download-java-db-only", "--quiet"},
	}
	for i, c := range re.calls {
		if c.name != "/usr/bin/trivy" || strings.Join(c.args, " ") != strings.Join(wantArgs[i], " ") {
			t.Errorf("call %d = %s %v, want %v", i, c.name, c.args, wantArgs[i])
		}
		for key, want := range map[string]string{
			EnvSkipDBUpdate:     "false", // an operator's skip setting must not turn the refresh into a no-op
			EnvSkipJavaDBUpdate: "false",
			EnvCacheDir:         "/cache",
			EnvNoProgress:       "true",
		} {
			if v, ok := envValue(c.env, key); !ok || v != want {
				t.Errorf("call %d: %s = %q (present=%v), want %q", i, key, v, ok, want)
			}
		}
		wantQuiet(t, fmt.Sprintf("refresh call %d", i), c.env)
		// No registry credential reaches the database registries: the
		// variables are either absent or empty (which Trivy treats as unset).
		for _, key := range []string{EnvUsername, EnvPassword, EnvToken} {
			if v, _ := envValue(c.env, key); v != "" {
				t.Errorf("call %d: %s = %q, must carry no credential", i, key, v)
			}
		}
		// The TLS relaxations belong to the Harbor registry, not to the
		// registries the databases come from.
		for _, key := range []string{EnvInsecure, EnvNonSSL} {
			if _, ok := envValue(c.env, key); ok {
				t.Errorf("call %d: %s must not apply to the database download", i, key)
			}
		}
	}
}

func TestRefreshDBTriesTheJavaDBEvenWhenTheFirstFails(t *testing.T) {
	re := &recExec{fail: map[string]error{"--download-db-only": errors.New("UNAUTHORIZED: db registry")}}
	d := New(Options{})
	d.Exec = re
	err := d.RefreshDB(context.Background())
	if err == nil || !strings.Contains(err.Error(), "UNAUTHORIZED: db registry") {
		t.Fatalf("the engine's message must surface, got %v", err)
	}
	if len(re.calls) != 2 {
		t.Fatalf("the Java DB must still be attempted, calls = %d", len(re.calls))
	}

	re = &recExec{fail: map[string]error{"--download-java-db-only": errors.New("java db down")}}
	d.Exec = re
	if err := d.RefreshDB(context.Background()); err == nil || !strings.Contains(err.Error(), "java db down") {
		t.Fatalf("a Java DB failure must surface too, got %v", err)
	}
}

func TestRefreshDBHonoursTheDeadline(t *testing.T) {
	d := New(Options{})
	d.Exec = &stubExec{delay: 2 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := d.RefreshDB(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("deadline not honoured")
	}
}

// ── the age check ─────────────────────────────────────────────────────

// dbExec answers `trivy version` with a configurable database date, counts
// those calls, and serves a scan with an empty report.
type dbExec struct {
	updatedAt  string
	versions   int
	versionErr error
	scans      int
}

func (e *dbExec) Run(_ context.Context, _ string, args []string, _ []string) ([]byte, error) {
	if len(args) > 0 && args[0] == "version" {
		e.versions++
		if e.versionErr != nil {
			return nil, e.versionErr
		}
		return []byte(`{"Version":"0.77.0","VulnerabilityDB":{"UpdatedAt":"` + e.updatedAt + `"}}`), nil
	}
	e.scans++
	return []byte(`{"Results":[]}`), nil
}

var epoch = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func ageDriver(e *dbExec, opts Options) (*CLIDriver, *time.Time) {
	now := epoch
	d := New(opts)
	d.Exec = e
	d.Now = func() time.Time { return now }
	return d, &now
}

func TestScanRefusesAStaleDatabaseNamingDateAndLimit(t *testing.T) {
	built := epoch.Add(-130 * time.Hour)
	e := &dbExec{updatedAt: built.Format(time.RFC3339)}
	d, _ := ageDriver(e, Options{MaxDBAge: 120 * time.Hour})
	_, err := d.Scan(context.Background(), target)
	if !errors.Is(err, ErrDBStale) {
		t.Fatalf("want ErrDBStale, got %v", err)
	}
	var se *DBStaleError
	if !errors.As(err, &se) || !se.Built.Equal(built) || se.MaxAge != 120*time.Hour || se.Age != 130*time.Hour {
		t.Fatalf("error details = %+v", se)
	}
	for _, want := range []string{"2026-12-06T02:00:00Z", "120h0m0s", "stale"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message %q must name %q", err.Error(), want)
		}
	}
	if e.scans != 0 {
		t.Error("a stale database must not be scanned with")
	}
}

func TestScanAcceptsADatabaseWithinTheLimit(t *testing.T) {
	e := &dbExec{updatedAt: epoch.Add(-119 * time.Hour).Format(time.RFC3339)}
	d, _ := ageDriver(e, Options{MaxDBAge: 120 * time.Hour})
	if _, err := d.Scan(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	if e.scans != 1 {
		t.Fatalf("scans = %d", e.scans)
	}
}

func TestZeroMaxDBAgeDisablesTheCheck(t *testing.T) {
	e := &dbExec{updatedAt: "2001-01-01T00:00:00Z"}
	d, _ := ageDriver(e, Options{})
	if _, err := d.Scan(context.Background(), target); err != nil {
		t.Fatalf("no limit configured, got %v", err)
	}
	if e.versions != 0 {
		t.Error("with the check off, no `trivy version` process may be started")
	}
}

// A scan that updates the database itself brings a current one; judging
// the old one first would fail scans that are about to fix themselves.
func TestAgeCheckIsSkippedWhenTheScanUpdatesTheDatabase(t *testing.T) {
	e := &dbExec{updatedAt: "2001-01-01T00:00:00Z"}
	d, _ := ageDriver(e, Options{MaxDBAge: time.Hour, UpdateDB: true})
	if _, err := d.Scan(context.Background(), target); err != nil {
		t.Fatalf("got %v", err)
	}
}

// With a limit configured, a database that cannot be dated is not trusted.
func TestUnknownDatabaseDateFailsTheScanWhenALimitIsSet(t *testing.T) {
	for name, e := range map[string]*dbExec{
		"version fails":   {versionErr: errors.New("exit status 1: no db")},
		"date is missing": {updatedAt: ""},
		"date is garbage": {updatedAt: "yesterday"},
	} {
		d, _ := ageDriver(e, Options{MaxDBAge: 120 * time.Hour})
		_, err := d.Scan(context.Background(), target)
		if err == nil || !strings.Contains(err.Error(), "cannot determine the age") {
			t.Errorf("%s: want a clear error, got %v", name, err)
		}
		if e.scans != 0 {
			t.Errorf("%s: scanned anyway", name)
		}
	}
}

// The check must not start a process per scan.
func TestDatabaseDateIsRememberedBetweenScansAndForgottenByRefresh(t *testing.T) {
	e := &dbExec{updatedAt: epoch.Add(-time.Hour).Format(time.RFC3339)}
	d, now := ageDriver(e, Options{MaxDBAge: 120 * time.Hour})
	for i := 0; i < 5; i++ {
		if _, err := d.Scan(context.Background(), target); err != nil {
			t.Fatal(err)
		}
	}
	if e.versions != 1 {
		t.Fatalf("5 scans started %d `trivy version` processes, want 1", e.versions)
	}

	*now = now.Add(dbDateTTL + time.Second) // the memory expires
	if _, err := d.Scan(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	if e.versions != 2 {
		t.Fatalf("after the TTL the date must be read again, versions = %d", e.versions)
	}

	if err := d.RefreshDB(context.Background()); err != nil { // dbExec accepts the download commands
		t.Fatal(err)
	}
	if _, err := d.Scan(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	if e.versions != 3 {
		t.Fatalf("a refresh must make the next scan read the date again, versions = %d", e.versions)
	}
}

func TestAFailedDateLookupIsNotRemembered(t *testing.T) {
	e := &dbExec{versionErr: errors.New("boom")}
	d, _ := ageDriver(e, Options{MaxDBAge: time.Hour})
	if _, err := d.Scan(context.Background(), target); err == nil {
		t.Fatal("want an error")
	}
	e.versionErr, e.updatedAt = nil, epoch.Format(time.RFC3339)
	if _, err := d.Scan(context.Background(), target); err != nil {
		t.Fatalf("the failure must not stick: %v", err)
	}
}
