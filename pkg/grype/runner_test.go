package grype

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
)

type fakeExec struct {
	stdout  []byte
	err     error
	delay   time.Duration
	gotName string
	gotArgs []string
	gotEnv  []string
	calls   int
}

func (f *fakeExec) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	f.calls++
	f.gotName, f.gotArgs, f.gotEnv = name, args, env
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return f.stdout, f.err
}

func basicReq(auth string) harbor.ScanRequest {
	return harbor.ScanRequest{
		Registry: harbor.Registry{URL: "https://harbor.example:8443/", Authorization: auth},
		Artifact: harbor.Artifact{Repository: "lib/app", Digest: "sha256:0000", MimeType: harbor.MimeTypeOCIArtifact},
	}
}

func envValue(env []string, key string) (string, bool) {
	for _, e := range env {
		if strings.HasPrefix(e, key+"=") {
			return strings.TrimPrefix(e, key+"="), true
		}
	}
	return "", false
}

func TestImageRef(t *testing.T) {
	ref, err := ImageRef(basicReq(""))
	if err != nil {
		t.Fatal(err)
	}
	if ref != "harbor.example:8443/lib/app@sha256:0000" {
		t.Fatalf("ref = %q", ref)
	}
	if _, err := ImageRef(harbor.ScanRequest{}); err == nil {
		t.Fatal("empty request must be an error")
	}
	if _, err := ImageRef(harbor.ScanRequest{Registry: harbor.Registry{URL: "http://h"}, Artifact: harbor.Artifact{Repository: "r"}}); err == nil {
		t.Fatal("missing digest must be an error")
	}
}

func TestNewCLIRunnerDefaults(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	if r.Opts.Path != "grype" || r.Opts.Timeout != 5*time.Minute || r.Exec == nil {
		t.Fatalf("defaults not applied: %+v", r.Opts)
	}
	if _, ok := r.Exec.(OSExecer); !ok {
		t.Fatalf("default Exec must be OSExecer, got %T", r.Exec)
	}
}

func TestBuildCommandBasicAuth(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	cred := base64.StdEncoding.EncodeToString([]byte("robot$scanner:s3cr3t"))
	cmd, err := r.BuildCommand(basicReq("Basic " + cred))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cmd.Args, " ") != "registry:harbor.example:8443/lib/app@sha256:0000 -o json" {
		t.Fatalf("args = %v", cmd.Args)
	}
	for key, want := range map[string]string{
		EnvAuthAuthority:  "harbor.example:8443",
		EnvAuthUsername:   "robot$scanner",
		EnvAuthPassword:   "s3cr3t",
		EnvDBAutoUpdate:   "false",
		EnvCheckAppUpdate: "false",
	} {
		if got, ok := envValue(cmd.Env, key); !ok || got != want {
			t.Errorf("%s = %q (present=%v), want %q", key, got, ok, want)
		}
	}
	if _, ok := envValue(cmd.Env, EnvAuthToken); ok {
		t.Errorf("token must not be set for Basic auth")
	}
	if _, ok := envValue(cmd.Env, EnvInsecureSkipTLS); ok {
		t.Errorf("insecure flag must be absent by default")
	}
}

func TestBuildCommandBearerAndFlags(t *testing.T) {
	r := NewCLIRunner(CLIOptions{InsecureSkipTLS: true, UseHTTP: true, DBAutoUpdate: true})
	cmd, err := r.BuildCommand(basicReq("Bearer tok.en"))
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		EnvAuthToken:       "tok.en",
		EnvInsecureSkipTLS: "true",
		EnvInsecureHTTP:    "true",
		EnvDBAutoUpdate:    "true",
	} {
		if got, ok := envValue(cmd.Env, key); !ok || got != want {
			t.Errorf("%s = %q (present=%v), want %q", key, got, ok, want)
		}
	}
	if _, ok := envValue(cmd.Env, EnvAuthUsername); ok {
		t.Errorf("username must not be set for Bearer auth")
	}
}

func TestBuildCommandAnonymousAndBadScheme(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	cmd, err := r.BuildCommand(basicReq(""))
	if err != nil {
		t.Fatalf("anonymous must be allowed: %v", err)
	}
	if _, ok := envValue(cmd.Env, EnvAuthUsername); ok {
		t.Errorf("no credentials expected")
	}
	if _, err := r.BuildCommand(basicReq("Digest abc")); err == nil {
		t.Fatal("unknown auth scheme must be rejected")
	}
	if _, err := r.BuildCommand(basicReq("Basic %%%notbase64")); err == nil {
		t.Fatal("invalid base64 must be rejected")
	}
	if _, err := r.BuildCommand(basicReq("Basic " + base64.StdEncoding.EncodeToString([]byte("nocolon")))); err == nil {
		t.Fatal("Basic credential without colon must be rejected")
	}
}

func TestScanRequestParsesDocument(t *testing.T) {
	raw, err := os.ReadFile("testdata/grype-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	fe := &fakeExec{stdout: raw}
	r := NewCLIRunner(CLIOptions{Path: "/opt/grype"})
	r.Exec = fe
	doc, err := r.ScanRequest(context.Background(), basicReq(""))
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Matches) != 4 || doc.Descriptor.Version != "0.112.0" {
		t.Fatalf("document not parsed: %d matches, version %q", len(doc.Matches), doc.Descriptor.Version)
	}
	if fe.gotName != "/opt/grype" || fe.calls != 1 {
		t.Fatalf("binary path not used: %q calls=%d", fe.gotName, fe.calls)
	}
}

func TestScanRequestErrors(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	r.Exec = &fakeExec{err: errors.New("exit status 1: db is corrupt")}
	if _, err := r.ScanRequest(context.Background(), basicReq("")); err == nil || !strings.Contains(err.Error(), "db is corrupt") {
		t.Fatalf("exec error must be wrapped with stderr, got %v", err)
	}
	r.Exec = &fakeExec{stdout: []byte("this is not json")}
	if _, err := r.ScanRequest(context.Background(), basicReq("")); err == nil {
		t.Fatal("non-JSON output must be an error")
	}
	r.Exec = &fakeExec{stdout: []byte("{}")}
	if _, err := r.ScanRequest(context.Background(), basicReq("Digest x")); err == nil {
		t.Fatal("BuildCommand errors must surface from Scan")
	}
}

func TestScanRequestTimeout(t *testing.T) {
	r := NewCLIRunner(CLIOptions{Timeout: 50 * time.Millisecond})
	r.Exec = &fakeExec{stdout: []byte("{}"), delay: 2 * time.Second}
	start := time.Now()
	_, err := r.ScanRequest(context.Background(), basicReq(""))
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("timeout not enforced")
	}
}

// Real output of grype v0.122.1 (captured with the official image).
const (
	realVersionJSON = `{"application":"grype","buildDate":"2026-11-18T14:07:06Z","compiler":"gc","gitCommit":"8f3ddeddc4a4ed6314248aaf0a7c510f98db8882","gitDescription":"v0.122.1","goVersion":"go1.27.3","platform":"linux/arm64","supportedDbSchema":6,"syftVersion":"v1.57.2","version":"0.122.1"}`
	realDBValidJSON = `{
 "schemaVersion": "v6.1.10",
 "from": "https://grype.anchore.io/databases/v6/vulnerability-db_v6.1.10_2026-12-10T00:23:01Z_1796883983.tar.zst?checksum=sha256%3A802da4e2",
 "built": "2026-12-10T06:26:23Z",
 "path": "/cache/6/vulnerability.db",
 "valid": true
}`
	// exit code 1, JSON on stdout, "[0000] ERROR database does not exist" on stderr
	realDBMissingJSON = `{
 "schemaVersion": "",
 "path": "/.cache/grype/db/6/vulnerability.db",
 "valid": false,
 "error": "database does not exist"
}`
	realDBCorruptJSON = `{
 "schemaVersion": "",
 "path": "/cache/6/vulnerability.db",
 "valid": false,
 "error": "failed to read DB description: failed to open db: unable to connect to DB: file is not a database (26)"
}`
)

// routedExec answers per grype subcommand and records every call.
type routedExec struct {
	version, db       []byte
	versionErr, dbErr error
	dbDelay           time.Duration
	calls             [][]string
	dbEnv             []string
}

func (e *routedExec) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	e.calls = append(e.calls, args)
	if len(args) > 0 && args[0] == "db" {
		e.dbEnv = env
		if e.dbDelay > 0 {
			select {
			case <-time.After(e.dbDelay):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return e.db, e.dbErr
	}
	return e.version, e.versionErr
}

func dbMissingErr() error {
	return errors.New("run grype: exit status 1: stderr: [0000] ERROR database does not exist")
}

// capture returns a logger writing to a buffer and the buffer.
func capture() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

// `grype version -o json` has never contained the database; the build time
// comes from `grype db status -o json`.
func TestVersionReadsDBDateFromDBStatus(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	fe := &routedExec{version: []byte(realVersionJSON), db: []byte(realDBValidJSON)}
	r.Exec = fe
	v, built, err := r.Version(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if v != "0.122.1" {
		t.Errorf("version = %q", v)
	}
	if !built.Equal(time.Date(2026, 12, 10, 6, 26, 23, 0, time.UTC)) {
		t.Errorf("db built = %v", built)
	}
	if len(fe.calls) != 2 || strings.Join(fe.calls[0], " ") != "version -o json" || strings.Join(fe.calls[1], " ") != "db status -o json" {
		t.Errorf("calls = %v", fe.calls)
	}
	// no network: neither a DB update nor an app update check may run
	for _, want := range []string{EnvDBAutoUpdate + "=false", EnvCheckAppUpdate + "=false"} {
		found := false
		for _, e := range fe.dbEnv {
			found = found || e == want
		}
		if !found {
			t.Errorf("db status env %v lacks %s", fe.dbEnv, want)
		}
	}
}

// A missing or invalid database, a crashing or unparsable `db status`
// must degrade to "no date" with a warning that names the reason and
// carries Grype's stderr. Version itself still succeeds.
func TestVersionDegradesWithoutDBDate(t *testing.T) {
	for name, fe := range map[string]*routedExec{
		"database missing (exit 1, JSON on stdout)": {version: []byte(realVersionJSON), db: []byte(realDBMissingJSON), dbErr: dbMissingErr()},
		"database corrupt":                          {version: []byte(realVersionJSON), db: []byte(realDBCorruptJSON), dbErr: errors.New("run grype: exit status 1: stderr: [0000] ERROR failed to read DB description")},
		"crash without output":                      {version: []byte(realVersionJSON), dbErr: errors.New("run grype: signal: killed: stderr: out of memory")},
		"garbage on stdout":                         {version: []byte(realVersionJSON), db: []byte("not json at all")},
		"valid but no build time":                   {version: []byte(realVersionJSON), db: []byte(`{"valid":true,"path":"/x"}`)},
		"unparsable build time":                     {version: []byte(realVersionJSON), db: []byte(`{"valid":true,"built":"yesterday"}`)},
	} {
		t.Run(name, func(t *testing.T) {
			log, buf := capture()
			r := NewCLIRunner(CLIOptions{Logger: log})
			r.Exec = fe
			v, built, err := r.Version(context.Background())
			if err != nil || v != "0.122.1" {
				t.Fatalf("Version must succeed without a DB date: %q %v", v, err)
			}
			if !built.IsZero() {
				t.Errorf("db built = %v, want zero", built)
			}
			out := buf.String()
			if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "grype vulnerability database date unavailable") {
				t.Errorf("a warning is expected, log = %q", out)
			}
		})
	}
	// the reason and Grype's stderr are in the message
	log, buf := capture()
	r := NewCLIRunner(CLIOptions{Logger: log})
	r.Exec = &routedExec{version: []byte(realVersionJSON), db: []byte(realDBMissingJSON), dbErr: dbMissingErr()}
	r.Version(context.Background())
	for _, want := range []string{"database does not exist", "exit status 1", "stderr: [0000] ERROR database does not exist"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("warning must include %q: %s", want, buf.String())
		}
	}
}

func TestVersionFailsOnlyOnTheVersionCommand(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	r.Exec = &routedExec{versionErr: errors.New("boom")}
	if _, _, err := r.Version(context.Background()); err == nil {
		t.Error("an unusable grype binary is an error")
	}
	r.Exec = &routedExec{version: []byte("not json")}
	if _, _, err := r.Version(context.Background()); err == nil {
		t.Error("undecodable version output is an error")
	}
}

func TestDBStatus(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	r.Exec = &routedExec{db: []byte(realDBValidJSON)}
	st, err := r.DBStatus(context.Background())
	if err != nil || !st.Valid || st.SchemaVersion != "v6.1.10" || st.Path != "/cache/6/vulnerability.db" ||
		!st.Built.Equal(time.Date(2026, 12, 10, 6, 26, 23, 0, time.UTC)) {
		t.Fatalf("valid database: %+v %v", st, err)
	}
	r.Exec = &routedExec{db: []byte(realDBMissingJSON), dbErr: dbMissingErr()}
	st, err = r.DBStatus(context.Background())
	if err == nil || st.Valid || st.Error != "database does not exist" || st.Path == "" {
		t.Fatalf("missing database: %+v %v", st, err)
	}
	if !strings.Contains(err.Error(), "database does not exist") || !strings.Contains(err.Error(), "stderr: [0000] ERROR database does not exist") {
		t.Errorf("error = %v", err)
	}
	if _, err := r.DBBuilt(context.Background()); err == nil {
		t.Error("DBBuilt must fail when the status does")
	}
}

// The status call has a timeout of its own, independent of the scan
// timeout and of the caller's context.
func TestDBStatusHasItsOwnTimeout(t *testing.T) {
	log, buf := capture()
	r := NewCLIRunner(CLIOptions{InfoTimeout: 40 * time.Millisecond, Timeout: time.Hour, Logger: log})
	r.Exec = &routedExec{version: []byte(realVersionJSON), db: []byte(realDBValidJSON), dbDelay: 5 * time.Second}
	start := time.Now()
	v, built, err := r.Version(context.Background()) // background context: no deadline of the caller
	if err != nil || v != "0.122.1" || !built.IsZero() {
		t.Fatalf("slow db status must degrade, got %q %v %v", v, built, err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("db status was not cut off: %v", time.Since(start))
	}
	if !strings.Contains(buf.String(), "deadline exceeded") {
		t.Errorf("the timeout must be named in the warning: %s", buf.String())
	}
	if d := NewCLIRunner(CLIOptions{}).Opts.InfoTimeout; d != 10*time.Second {
		t.Errorf("default info timeout = %v, want 10s", d)
	}
}

func TestInfoCarriesDBDateWhenKnown(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	r.Exec = &routedExec{version: []byte(realVersionJSON), db: []byte(realDBValidJSON)}
	info, err := r.Info(context.Background())
	if err != nil || info.DB != "2026-12-10T06:26:23Z" || info.Version != "0.122.1" {
		t.Fatalf("info = %+v %v", info, err)
	}
	log, _ := capture()
	r = NewCLIRunner(CLIOptions{Logger: log})
	r.Exec = &routedExec{version: []byte(realVersionJSON), db: []byte(realDBMissingJSON), dbErr: dbMissingErr()}
	info, err = r.Info(context.Background())
	if err != nil || info.DB != "" || info.Version != "0.122.1" {
		t.Fatalf("no database: Info must still answer, with an empty DB: %+v %v", info, err)
	}
}

// End to end through the real Execer: a stand-in for the grype binary
// that behaves like the real one with no database installed (JSON on
// stdout, message on stderr, exit code 1).
func TestDBStatusThroughRealProcess(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "grype")
	body := "#!/bin/sh\n" +
		"if [ \"$1\" = version ]; then cat <<'EOF'\n" + realVersionJSON + "\nEOF\nexit 0; fi\n" +
		"if [ \"$1\" = db ]; then cat <<'EOF'\n" + realDBMissingJSON + "\nEOF\n" +
		"echo '[0000] ERROR database does not exist' >&2; exit 1; fi\nexit 2\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	log, buf := capture()
	r := NewCLIRunner(CLIOptions{Path: script, Logger: log})
	st, err := r.DBStatus(context.Background())
	if err == nil || st.Error != "database does not exist" {
		t.Fatalf("status = %+v, err = %v: stdout of a failing exit must still be read", st, err)
	}
	if !strings.Contains(err.Error(), "[0000] ERROR database does not exist") {
		t.Errorf("stderr missing from %v", err)
	}
	v, built, err := r.Version(context.Background())
	if err != nil || v != "0.122.1" || !built.IsZero() {
		t.Fatalf("Version = %q %v %v", v, built, err)
	}
	if !strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("log = %s", buf.String())
	}
}

func TestOSExecerRealProcess(t *testing.T) {
	out, err := (OSExecer{}).Run(context.Background(), "sh", []string{"-c", "printf hello; echo $ADAPTER_TEST_ENV"}, []string{"ADAPTER_TEST_ENV=world"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != "helloworld" {
		t.Fatalf("stdout = %q", out)
	}
	_, err = (OSExecer{}).Run(context.Background(), "sh", []string{"-c", "echo boom >&2; exit 3"}, nil)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("stderr must be part of the error, got %v", err)
	}
	// a failing command's stdout is still returned (grype db status
	// reports a missing database as JSON on stdout with exit code 1)
	out, err = (OSExecer{}).Run(context.Background(), "sh", []string{"-c", `printf '{"valid":false}'; echo nope >&2; exit 1`}, nil)
	if err == nil || string(out) != `{"valid":false}` {
		t.Fatalf("stdout must survive a non-zero exit: %q %v", out, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := (OSExecer{}).Run(ctx, "sleep", []string{"5"}, nil); err == nil {
		t.Fatal("cancelled context must abort the process")
	}
}
