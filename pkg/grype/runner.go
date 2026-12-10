package grype

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/engine"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
)

// Execer runs an external command. Abstracted so tests can fake the
// Grype binary. Implementations must honour ctx cancellation and return
// stdout; on non-zero exit they return stderr inside the error and still
// return whatever the process wrote to stdout, because some Grype commands
// (db status) report a problem as JSON on stdout together with exit code 1.
type Execer interface {
	Run(ctx context.Context, name string, args []string, env []string) (stdout []byte, err error)
}

// OSExecer runs real processes via os/exec.
type OSExecer struct {
	// KillGrace is how long Run waits for the output pipes once the
	// process was killed because ctx ended; zero means five seconds.
	KillGrace time.Duration
}

// Run executes name with args, environment = os.Environ() + env.
func (e OSExecer) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	// CommandContext kills the process when ctx ends. WaitDelay bounds
	// what happens next: should the engine have left a child behind that
	// still holds its output pipes, Run gives up on them after this long
	// instead of blocking past the deadline it was given.
	cmd.WaitDelay = e.KillGrace
	if cmd.WaitDelay <= 0 {
		cmd.WaitDelay = defaultKillGrace
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("run %s: %w: stderr: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// defaultKillGrace is how long OSExecer waits for the output pipes after
// the process was killed.
const defaultKillGrace = 5 * time.Second

// Runner scans an artifact and returns Grype's Document.
type Runner interface {
	ScanRequest(ctx context.Context, req harbor.ScanRequest) (*Document, error)
	// Version returns the Grype version and the vulnerability DB build
	// time; the time is zero when it is unknown, which is not an error
	// (see CLIRunner.DBStatus for where it comes from). Used for /metadata.
	Version(ctx context.Context) (version string, dbBuilt time.Time, err error)
}

// CLIOptions configure the CLI runner.
type CLIOptions struct {
	Path            string        // grype binary, default "grype"
	Timeout         time.Duration // per scan, default 5m
	InsecureSkipTLS bool          // GRYPE_REGISTRY_INSECURE_SKIP_TLS_VERIFY
	UseHTTP         bool          // GRYPE_REGISTRY_INSECURE_USE_HTTP
	DBAutoUpdate    bool          // GRYPE_DB_AUTO_UPDATE (default false: DB is refreshed by the container/cron, not per scan)
	// InfoTimeout bounds each `grype version` and `grype db status` call,
	// default 10s: they are only metadata and must never hold up startup
	// or /metadata for long.
	InfoTimeout time.Duration
	// Logger receives the warning when the vulnerability database date
	// cannot be determined. nil means slog.Default().
	Logger *slog.Logger
	// MapperOptions steer the translation to Harbor items on the
	// engine.Driver path. A pointer, because the zero value of
	// MapperOptions is a meaningful configuration (PreferCVE=false) and
	// must be distinguishable from "not configured"; nil means
	// DefaultMapperOptions.
	MapperOptions *MapperOptions
}

// CLIRunner shells out to the grype binary.
type CLIRunner struct {
	Opts CLIOptions
	Exec Execer
}

// NewCLIRunner applies defaults (Path "grype", Timeout 5m, OSExecer).
func NewCLIRunner(opts CLIOptions) *CLIRunner {
	if opts.Path == "" {
		opts.Path = "grype"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Minute
	}
	if opts.InfoTimeout <= 0 {
		opts.InfoTimeout = 10 * time.Second
	}
	if opts.MapperOptions == nil {
		d := DefaultMapperOptions()
		opts.MapperOptions = &d
	}
	return &CLIRunner{Opts: opts, Exec: OSExecer{}}
}

// Command is what BuildCommand produces: the argv and the extra
// environment for one scan.
type Command struct {
	Args []string
	Env  []string
}

// Environment variable names understood by grype.
const (
	EnvAuthAuthority   = "GRYPE_REGISTRY_AUTH_AUTHORITY"
	EnvAuthUsername    = "GRYPE_REGISTRY_AUTH_USERNAME"
	EnvAuthPassword    = "GRYPE_REGISTRY_AUTH_PASSWORD"
	EnvAuthToken       = "GRYPE_REGISTRY_AUTH_TOKEN"
	EnvInsecureSkipTLS = "GRYPE_REGISTRY_INSECURE_SKIP_TLS_VERIFY"
	EnvInsecureHTTP    = "GRYPE_REGISTRY_INSECURE_USE_HTTP"
	EnvDBAutoUpdate    = "GRYPE_DB_AUTO_UPDATE"
	EnvCheckAppUpdate  = "GRYPE_CHECK_FOR_APP_UPDATE"
)

// registryParts returns the registry host (scheme and path stripped) and
// the full image ref "<host>/<repository>@<digest>" for a scan request.
func registryParts(req harbor.ScanRequest) (host, ref string, err error) {
	u, err := url.Parse(req.Registry.URL)
	if err != nil || u.Host == "" {
		return "", "", errors.New("scan request: registry URL must contain a host")
	}
	if req.Artifact.Repository == "" {
		return "", "", errors.New("scan request: artifact repository is required")
	}
	if req.Artifact.Digest == "" {
		return "", "", errors.New("scan request: artifact digest is required")
	}
	host = u.Host
	ref = host + "/" + req.Artifact.Repository + "@" + req.Artifact.Digest
	return host, ref, nil
}

// ImageRef builds "<host>/<repository>@<digest>" from a request. The
// registry URL's scheme is stripped; a trailing slash is ignored.
func ImageRef(req harbor.ScanRequest) (string, error) {
	_, ref, err := registryParts(req)
	return ref, err
}

// BuildCommand turns a scan request into grype argv + env:
//
//	args: registry:<ImageRef> -o json
//	env:  GRYPE_REGISTRY_AUTH_AUTHORITY=<host>
//	      Basic <b64(user:pass)> -> GRYPE_REGISTRY_AUTH_USERNAME/PASSWORD
//	      Bearer <token>         -> GRYPE_REGISTRY_AUTH_TOKEN
//	      GRYPE_DB_AUTO_UPDATE=<true|false>, GRYPE_CHECK_FOR_APP_UPDATE=false
//	      GRYPE_REGISTRY_INSECURE_SKIP_TLS_VERIFY=true if InsecureSkipTLS
//	      GRYPE_REGISTRY_INSECURE_USE_HTTP=true if UseHTTP
//
// An empty Authorization is allowed (anonymous pull). Any other scheme
// is an error.
func (r *CLIRunner) BuildCommand(req harbor.ScanRequest) (Command, error) {
	host, ref, err := registryParts(req)
	if err != nil {
		return Command{}, err
	}
	cmd := Command{Args: []string{"registry:" + ref, "-o", "json"}}
	env := []string{
		EnvAuthAuthority + "=" + host,
		EnvDBAutoUpdate + "=" + strconv.FormatBool(r.Opts.DBAutoUpdate),
		EnvCheckAppUpdate + "=false",
	}
	switch scheme, credential := splitAuth(req.Registry.Authorization); strings.ToLower(scheme) {
	case "": // anonymous pull, no credential env
	case "basic":
		userPass, err := base64.StdEncoding.DecodeString(credential)
		if err != nil {
			return Command{}, fmt.Errorf("scan request: invalid Basic credential: %w", err)
		}
		user, pass, ok := strings.Cut(string(userPass), ":")
		if !ok {
			return Command{}, errors.New("scan request: Basic credential must be <user>:<password>")
		}
		env = append(env, EnvAuthUsername+"="+user, EnvAuthPassword+"="+pass)
	case "bearer":
		env = append(env, EnvAuthToken+"="+credential)
	default:
		return Command{}, fmt.Errorf("scan request: unsupported authorization scheme %q", scheme)
	}
	if r.Opts.InsecureSkipTLS {
		env = append(env, EnvInsecureSkipTLS+"=true")
	}
	if r.Opts.UseHTTP {
		env = append(env, EnvInsecureHTTP+"=true")
	}
	cmd.Env = env
	return cmd, nil
}

// splitAuth splits an HTTP Authorization header value into its scheme and
// credential ("Basic abc" -> "Basic", "abc"); an empty value yields "".
func splitAuth(auth string) (scheme, credential string) {
	if i := strings.IndexByte(auth, ' '); i >= 0 {
		return auth[:i], auth[i+1:]
	}
	return auth, ""
}

// ScanRequest runs grype for a raw Harbor ScanRequest and returns the
// parsed document. Kept as the low-level entry point; engine.Driver's
// Scan builds on it.
func (r *CLIRunner) ScanRequest(ctx context.Context, req harbor.ScanRequest) (*Document, error) {
	cmd, err := r.BuildCommand(req)
	if err != nil {
		return nil, err
	}
	scanCtx := ctx
	if r.Opts.Timeout > 0 {
		var cancel context.CancelFunc
		scanCtx, cancel = context.WithTimeout(ctx, r.Opts.Timeout)
		defer cancel()
	}
	out, err := r.Exec.Run(scanCtx, r.Opts.Path, cmd.Args, cmd.Env)
	if err != nil {
		return nil, fmt.Errorf("grype scan: %w", err)
	}
	var doc Document
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("grype scan: decode output: %w", err)
	}
	return &doc, nil
}

// versionOutput is the subset of `grype version -o json` we consume.
// That command has never contained the vulnerability database; its build
// time is read with `grype db status` (see DBStatus).
type versionOutput struct {
	Version string `json:"version"`
}

// Version runs `grype version -o json` and returns the version and the
// vulnerability DB build time. The DB time is best effort: a missing or
// invalid database, a failed or slow `grype db status` yields the zero
// time and a warning in the log, never an error, so startup and /metadata
// do not depend on it.
func (r *CLIRunner) Version(ctx context.Context) (string, time.Time, error) {
	vctx, cancel := context.WithTimeout(ctx, r.Opts.InfoTimeout)
	defer cancel()
	out, err := r.Exec.Run(vctx, r.Opts.Path, []string{"version", "-o", "json"}, nil)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("grype version: %w", err)
	}
	var vo versionOutput
	if err := json.Unmarshal(out, &vo); err != nil {
		return "", time.Time{}, fmt.Errorf("grype version: decode output: %w", err)
	}
	return vo.Version, r.dbBuiltOrZero(ctx), nil
}

// DBStatus is what `grype db status -o json` reports about the installed
// vulnerability database.
type DBStatus struct {
	Built         time.Time // zero when absent or unparsable
	Valid         bool
	Error         string // Grype's own explanation when the DB is missing or invalid
	SchemaVersion string
	Path          string
}

// dbStatusOutput is `grype db status -o json`. Grype exits with code 1
// and still prints this document on stdout when the database is missing or
// invalid ({"valid": false, "error": "database does not exist", ...}).
type dbStatusOutput struct {
	Built         string `json:"built"`
	Valid         bool   `json:"valid"`
	Error         string `json:"error"`
	SchemaVersion string `json:"schemaVersion"`
	Path          string `json:"path"`
}

// DBStatus runs `grype db status -o json` under its own InfoTimeout and
// reports the installed vulnerability database. It never touches the
// network (the database auto-update is switched off for the call).
//
// The returned error is non-nil whenever there is no usable build time:
// the command could not run or timed out, its output could not be read,
// or the database is missing or invalid. The error then carries Grype's
// own reason and its stderr, and the DBStatus holds whatever could be read.
func (r *CLIRunner) DBStatus(ctx context.Context) (DBStatus, error) {
	dctx, cancel := context.WithTimeout(ctx, r.Opts.InfoTimeout)
	defer cancel()
	env := []string{EnvCheckAppUpdate + "=false", EnvDBAutoUpdate + "=false"}
	out, runErr := r.Exec.Run(dctx, r.Opts.Path, []string{"db", "status", "-o", "json"}, env)
	var raw dbStatusOutput
	if err := json.Unmarshal(out, &raw); err != nil {
		if runErr != nil {
			return DBStatus{}, fmt.Errorf("grype db status: %w", runErr)
		}
		return DBStatus{}, fmt.Errorf("grype db status: decode output: %w", err)
	}
	st := DBStatus{Valid: raw.Valid, Error: raw.Error, SchemaVersion: raw.SchemaVersion, Path: raw.Path}
	if t, err := time.Parse(time.RFC3339, raw.Built); err == nil {
		st.Built = t
	}
	switch {
	case !st.Valid:
		reason := st.Error
		if reason == "" {
			reason = "database is not valid"
		}
		if runErr != nil {
			return st, fmt.Errorf("grype db status: %s: %w", reason, runErr)
		}
		return st, fmt.Errorf("grype db status: %s", reason)
	case st.Built.IsZero():
		return st, errors.New("grype db status: the database reports no build time")
	}
	return st, nil
}

// DBBuilt is the build time of the installed vulnerability database; see
// DBStatus for when it fails.
func (r *CLIRunner) DBBuilt(ctx context.Context) (time.Time, error) {
	st, err := r.DBStatus(ctx)
	if err != nil {
		return time.Time{}, err
	}
	return st.Built, nil
}

// dbBuiltOrZero is DBBuilt that degrades to the zero time and a warning.
func (r *CLIRunner) dbBuiltOrZero(ctx context.Context) time.Time {
	built, err := r.DBBuilt(ctx)
	if err != nil {
		log := r.Opts.Logger
		if log == nil {
			log = slog.Default()
		}
		log.Warn("grype vulnerability database date unavailable", "error", err.Error())
		return time.Time{}
	}
	return built
}

// EngineName is the registry name and provenance source of this driver.
const EngineName = "grype"

var _ engine.DBRefresher = (*CLIRunner)(nil)

// RefreshDB implements engine.DBRefresher with `grype db update`. The
// command needs no registry credential and is given none: Grype fetches
// its database over plain HTTPS from its own listing, and the explicit
// command works whatever GRYPE_DB_AUTO_UPDATE says. The caller bounds it
// with ctx and keeps scans away while it runs: Grype replaces the
// database by deleting the old directory and renaming the new one into
// place, so a scan that starts in between finds no database at all.
func (r *CLIRunner) RefreshDB(ctx context.Context) error {
	_, err := r.Exec.Run(ctx, r.Opts.Path, []string{"db", "update"}, []string{EnvCheckAppUpdate + "=false"})
	if err != nil {
		return fmt.Errorf("grype db update: %w", err)
	}
	return nil
}

// Info implements engine.Driver: the Grype version and the DB build date
// (RFC 3339, empty when the date is unavailable). The date is read afresh
// on every call, so the owner of the call (pkg/api caches it for
// /metadata) decides how current it is.
func (r *CLIRunner) Info(ctx context.Context) (engine.Info, error) {
	version, built, err := r.Version(ctx)
	if err != nil {
		return engine.Info{}, err
	}
	db := ""
	if !built.IsZero() {
		db = built.UTC().Format(time.RFC3339)
	}
	return engine.Info{Name: EngineName, Version: version, DB: db}, nil
}

// Scan implements engine.Driver: it runs Grype against the target and
// returns mapped Harbor items, each carrying
// vendor_attributes["source"]="grype" (and "source_id" when the item is
// reported under a canonical CVE rather than Grype's own identifier).
func (r *CLIRunner) Scan(ctx context.Context, t engine.Target) ([]harbor.VulnerabilityItem, error) {
	req := harbor.ScanRequest{
		Registry: harbor.Registry{URL: t.Registry, Authorization: t.Auth},
		Artifact: harbor.Artifact{Repository: t.Repository, Digest: t.Digest},
	}
	doc, err := r.ScanRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	mapper := NewMapper(harbor.Scanner{Name: EngineName})
	if r.Opts.MapperOptions != nil {
		mapper.Options = *r.Opts.MapperOptions
	}
	items := mapper.Map(doc, req.Artifact).Vulnerabilities
	for i := range items {
		items[i].VendorAttributes[AttrSource] = EngineName
		// Map keeps the engine's original id under AttrGrypeID only when
		// the item was reported under a canonical CVE instead; that is
		// exactly when the merge needs it as source_id.
		if orig, ok := items[i].VendorAttributes[AttrGrypeID].(string); ok {
			items[i].VendorAttributes[AttrSourceID] = orig
		}
	}
	return items, nil
}
