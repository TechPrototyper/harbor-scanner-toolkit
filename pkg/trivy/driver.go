package trivy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/engine"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
)

// EngineName is the registry name and provenance source of this driver.
const EngineName = "trivy"

// Vendor attribute keys written by Map (shared vocabulary with pkg/grype).
const (
	AttrSource   = "source"
	AttrSourceID = "source_id"
	AttrPURL     = "purl"
	AttrTarget   = "target"    // the Trivy result target the finding came from
	AttrFixState = "fix_state" // Trivy's Status field
	AttrDataSrc  = "data_source"
	// AttrCVSS carries the per-source CVSS scores in the shape Harbor's
	// portal renders (see harbor.VendorCVSS). Trivy's own report uses
	// that shape natively: one entry per vendor.
	AttrCVSS = harbor.AttrCVSS
)

// Environment variables Trivy reads for registry credentials. They are
// passed to the child process only, never on the command line.
const (
	EnvUsername     = "TRIVY_USERNAME"
	EnvPassword     = "TRIVY_PASSWORD"
	EnvToken        = "TRIVY_REGISTRY_TOKEN"
	EnvInsecure     = "TRIVY_INSECURE"
	EnvNonSSL       = "TRIVY_NON_SSL"
	EnvNoProgress   = "TRIVY_NO_PROGRESS"
	EnvSkipDBUpdate = "TRIVY_SKIP_DB_UPDATE"
	// EnvSkipJavaDBUpdate is the Java index database's counterpart of
	// EnvSkipDBUpdate. Trivy opens that database lazily, the first time
	// it meets a JAR, and downloads it then unless told not to; see
	// Options.UpdateDB.
	EnvSkipJavaDBUpdate = "TRIVY_SKIP_JAVA_DB_UPDATE"
	EnvCacheDir         = "TRIVY_CACHE_DIR"
	// EnvSkipVersionCheck stops Trivy from asking check.trivy.dev for a
	// newer release and for announcements; EnvDisableTelemetry stops it
	// from sending anonymous usage data there. The driver sets both on
	// every Trivy process it starts: the adapter runs unattended, and
	// neither is wanted.
	EnvSkipVersionCheck = "TRIVY_SKIP_VERSION_CHECK"
	EnvDisableTelemetry = "TRIVY_DISABLE_TELEMETRY"
)

// quietEnv is what every Trivy invocation carries, whatever its command:
// no version check and no telemetry.
func quietEnv() []string {
	return []string{
		EnvSkipVersionCheck + "=true",
		EnvDisableTelemetry + "=true",
	}
}

// Execer runs an external command; the same contract as pkg/grype's.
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
		return nil, fmt.Errorf("run %s: %w: stderr: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// defaultKillGrace is how long OSExecer waits for the output pipes after
// the process was killed.
const defaultKillGrace = 5 * time.Second

// Options configure the CLI driver.
type Options struct {
	Path        string        // trivy binary, default "trivy"
	Timeout     time.Duration // per scan, default 5m
	InsecureTLS bool          // TRIVY_INSECURE
	UseHTTP     bool          // TRIVY_NON_SSL
	CacheDir    string        // TRIVY_CACHE_DIR

	// UpdateDB lets Trivy download its vulnerability database and its
	// Java index database while it scans. The default, false, runs every
	// scan with TRIVY_SKIP_DB_UPDATE=true and TRIVY_SKIP_JAVA_DB_UPDATE=true:
	// the databases are put in place before (init container) and between
	// scans (RefreshDB), never during one.
	//
	// The field is deliberately the inverse of what the Trivy flag says,
	// so that its zero value is the safe choice. It used to be
	// SkipDBUpdate, whose documented default (true) could not be applied
	// to a struct that sets any other field, and so every real caller got
	// false. Why a scan must not update: Trivy hands the registry
	// credential of the image pull (TRIVY_REGISTRY_TOKEN) to the registry
	// that serves its databases as well, which answers UNAUTHORIZED, and
	// Trivy does not retry that; it surfaced as every scan failing about
	// a day after the databases were fetched.
	UpdateDB bool

	// MaxDBAge, when positive, makes Scan fail with ErrDBStale if the
	// vulnerability database was built longer ago than this. Trivy itself
	// accepts a database of any age once its update is skipped. Ignored
	// while UpdateDB is set, because then the scan brings its own.
	MaxDBAge time.Duration
}

// CLIDriver shells out to the trivy binary.
type CLIDriver struct {
	Opts Options
	Exec Execer
	// Now is the clock of the database age check; nil means time.Now.
	Now func() time.Time

	// The database build date, remembered so that the age check does not
	// start a process per scan.
	dbMu      sync.Mutex
	dbBuiltAt time.Time
	dbFetched time.Time
}

// New returns a CLIDriver with defaults applied (Path "trivy",
// Timeout 5m, OSExecer). A scan never updates the databases unless
// Options.UpdateDB says so.
func New(opts Options) *CLIDriver {
	if opts.Path == "" {
		opts.Path = "trivy"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Minute
	}
	return &CLIDriver{Opts: opts, Exec: OSExecer{}}
}

// Command is the argv and extra environment for one invocation.
type Command struct {
	Args []string
	Env  []string
}

// ImageRef builds "<host>/<repository>@<digest>" from a target; the
// registry URL's scheme and any trailing slash are stripped.
func ImageRef(t engine.Target) (string, error) {
	u, err := url.Parse(t.Registry)
	if err != nil || u.Host == "" {
		return "", errors.New("trivy: registry URL must contain a host")
	}
	if t.Repository == "" {
		return "", errors.New("trivy: repository is required")
	}
	if t.Digest == "" {
		return "", errors.New("trivy: digest is required")
	}
	return u.Host + "/" + t.Repository + "@" + t.Digest, nil
}

// splitAuth splits an HTTP Authorization header value into its scheme and
// credential ("Basic abc" -> "Basic", "abc"); an empty value yields "".
func splitAuth(auth string) (scheme, credential string) {
	if i := strings.IndexByte(auth, ' '); i >= 0 {
		return auth[:i], auth[i+1:]
	}
	return auth, ""
}

// BuildCommand turns a target into trivy argv + env:
//
//	args: image --format json --quiet --scanners vuln <ImageRef>
//	env:  Basic <b64(user:pass)> -> TRIVY_USERNAME/TRIVY_PASSWORD
//	      Bearer <token>         -> TRIVY_REGISTRY_TOKEN
//	      TRIVY_NO_PROGRESS=true,
//	      TRIVY_SKIP_VERSION_CHECK=true and TRIVY_DISABLE_TELEMETRY=true,
//	      TRIVY_SKIP_DB_UPDATE and TRIVY_SKIP_JAVA_DB_UPDATE, both true
//	      unless Options.UpdateDB,
//	      TRIVY_INSECURE / TRIVY_NON_SSL when configured,
//	      TRIVY_CACHE_DIR when set
//
// An empty Auth is allowed (anonymous pull); any other scheme is an error.
func (d *CLIDriver) BuildCommand(t engine.Target) (Command, error) {
	ref, err := ImageRef(t)
	if err != nil {
		return Command{}, err
	}
	cmd := Command{Args: []string{"image", "--format", "json", "--quiet", "--scanners", "vuln", ref}}
	env := append(quietEnv(),
		EnvNoProgress+"=true",
		EnvSkipDBUpdate+"="+strconv.FormatBool(!d.Opts.UpdateDB),
		EnvSkipJavaDBUpdate+"="+strconv.FormatBool(!d.Opts.UpdateDB),
	)
	switch scheme, credential := splitAuth(t.Auth); strings.ToLower(scheme) {
	case "": // anonymous pull, no credential env
	case "basic":
		userPass, err := base64.StdEncoding.DecodeString(credential)
		if err != nil {
			return Command{}, fmt.Errorf("trivy: invalid Basic credential: %w", err)
		}
		user, pass, ok := strings.Cut(string(userPass), ":")
		if !ok {
			return Command{}, errors.New("trivy: Basic credential must be <user>:<password>")
		}
		env = append(env, EnvUsername+"="+user, EnvPassword+"="+pass)
	case "bearer":
		env = append(env, EnvToken+"="+credential)
	default:
		return Command{}, fmt.Errorf("trivy: unsupported authorization scheme %q", scheme)
	}
	if d.Opts.InsecureTLS {
		env = append(env, EnvInsecure+"=true")
	}
	if d.Opts.UseHTTP {
		env = append(env, EnvNonSSL+"=true")
	}
	if d.Opts.CacheDir != "" {
		env = append(env, EnvCacheDir+"="+d.Opts.CacheDir)
	}
	cmd.Env = env
	return cmd, nil
}

var _ engine.DBRefresher = (*CLIDriver)(nil)

// refreshEnv is the environment of the database download commands, on top
// of the process environment. Unlike a scan it carries no registry
// credential, and says so explicitly: the databases come from public
// registries, which reject the token of an unrelated registry (that is the
// failure UpdateDB=false avoids), and an operator's TRIVY_USERNAME,
// TRIVY_PASSWORD or TRIVY_REGISTRY_TOKEN must not be sent there either. An
// empty value counts as unset for Trivy. The TLS options of the scan
// registry (TRIVY_INSECURE, TRIVY_NON_SSL) do not apply to the database
// registries and are left out as well. Like every Trivy process of the
// driver it runs with the version check and telemetry off
// (TRIVY_SKIP_VERSION_CHECK, TRIVY_DISABLE_TELEMETRY).
func (d *CLIDriver) refreshEnv() []string {
	env := append(quietEnv(),
		EnvNoProgress+"=true",
		EnvSkipDBUpdate+"=false",
		EnvSkipJavaDBUpdate+"=false",
		EnvUsername+"=",
		EnvPassword+"=",
		EnvToken+"=",
	)
	if d.Opts.CacheDir != "" {
		env = append(env, EnvCacheDir+"="+d.Opts.CacheDir)
	}
	return env
}

// RefreshDB implements engine.DBRefresher: it runs the commands that
// download the vulnerability database and the Java index database, the
// same two the init containers of the Helm chart run:
//
//	trivy image --download-db-only --quiet
//	trivy image --download-java-db-only --quiet
//
// They are two commands because Trivy stops after the first of the two
// flags it meets. Each one only downloads when the database it has is due
// (Trivy compares the NextUpdate date in the database's metadata, so a
// short refresh interval does not make Trivy fetch more often than that).
// The Java database is tried even when the first command failed, so one
// outage does not starve the other database; the error then names both.
func (d *CLIDriver) RefreshDB(ctx context.Context) error {
	env := d.refreshEnv()
	var errs []error
	for _, step := range []struct{ what, flag string }{
		{"vulnerability database", "--download-db-only"},
		{"Java index database", "--download-java-db-only"},
	} {
		if _, err := d.Exec.Run(ctx, d.Opts.Path, []string{"image", step.flag, "--quiet"}, env); err != nil {
			errs = append(errs, fmt.Errorf("trivy image %s (%s): %w", step.flag, step.what, err))
		}
	}
	d.forgetDBBuilt() // whichever of the two moved, the remembered date may be out of date
	return errors.Join(errs...)
}

// forgetDBBuilt drops the remembered database build date.
func (d *CLIDriver) forgetDBBuilt() {
	d.dbMu.Lock()
	d.dbFetched = time.Time{}
	d.dbMu.Unlock()
}

// versionOutput is the subset of `trivy version --format json` we consume.
type versionOutput struct {
	Version         string `json:"Version"`
	VulnerabilityDB struct {
		UpdatedAt string `json:"UpdatedAt"`
	} `json:"VulnerabilityDB"`
}

// readVersion runs `trivy version --format json`, with the version check
// and telemetry off like every other Trivy process of the driver.
func (d *CLIDriver) readVersion(ctx context.Context) (versionOutput, error) {
	out, err := d.Exec.Run(ctx, d.Opts.Path, []string{"version", "--format", "json"}, quietEnv())
	if err != nil {
		return versionOutput{}, fmt.Errorf("trivy version: %w", err)
	}
	var vo versionOutput
	if err := json.Unmarshal(out, &vo); err != nil {
		return versionOutput{}, fmt.Errorf("trivy version: decode output: %w", err)
	}
	return vo, nil
}

// Info implements engine.Driver: version and DB build date from
// `trivy version --format json`.
func (d *CLIDriver) Info(ctx context.Context) (engine.Info, error) {
	vo, err := d.readVersion(ctx)
	if err != nil {
		return engine.Info{}, err
	}
	db := ""
	if t, err := time.Parse(time.RFC3339, vo.VulnerabilityDB.UpdatedAt); err == nil {
		db = t.UTC().Format(time.RFC3339)
	}
	return engine.Info{Name: EngineName, Version: vo.Version, DB: db}, nil
}

// ErrDBStale is what a DBStaleError matches with errors.Is.
var ErrDBStale = errors.New("trivy: vulnerability database is stale")

// DBStaleError is returned by Scan when Options.MaxDBAge is set and the
// vulnerability database is older than that.
type DBStaleError struct {
	Built  time.Time     // build date of the database (metadata UpdatedAt)
	Age    time.Duration // its age when the scan was refused
	MaxAge time.Duration // the limit
}

func (e *DBStaleError) Error() string {
	return fmt.Sprintf("the vulnerability database is stale: it was built %s (%s ago), the limit is %s (SCANNER_DB_MAX_AGE); "+
		"not scanning with it. The adapter refreshes it on its schedule, so look for failed refreshes in the log; restarting the pod fetches a new one",
		e.Built.UTC().Format(time.RFC3339), e.Age.Round(time.Minute), e.MaxAge)
}

// Is makes errors.Is(err, ErrDBStale) true.
func (e *DBStaleError) Is(target error) bool { return target == ErrDBStale }

// dbDateTTL is how long the database build date is remembered between
// scans. The date only ever moves forward, by RefreshDB (which forgets it)
// or by Trivy itself, so remembering it cannot make a database look
// younger than it is, and the age check costs no process per scan.
const dbDateTTL = 5 * time.Minute

// infoTimeout bounds the `trivy version` call behind the age check.
const infoTimeout = 30 * time.Second

func (d *CLIDriver) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// dbBuilt returns the build date of the vulnerability database, from the
// memory of an earlier call when that is recent enough.
func (d *CLIDriver) dbBuilt(ctx context.Context) (time.Time, error) {
	d.dbMu.Lock()
	defer d.dbMu.Unlock()
	if !d.dbFetched.IsZero() && d.now().Sub(d.dbFetched) < dbDateTTL {
		return d.dbBuiltAt, nil
	}
	vctx, cancel := context.WithTimeout(ctx, infoTimeout)
	defer cancel()
	vo, err := d.readVersion(vctx)
	if err != nil {
		return time.Time{}, err
	}
	built, err := time.Parse(time.RFC3339, vo.VulnerabilityDB.UpdatedAt)
	if err != nil {
		return time.Time{}, fmt.Errorf("trivy version: no usable vulnerability database build date (%q)", vo.VulnerabilityDB.UpdatedAt)
	}
	d.dbBuiltAt, d.dbFetched = built, d.now()
	return built, nil
}

// checkDBAge enforces Options.MaxDBAge. With the scan-time update skipped
// Trivy takes a database of any age, so a refresh that quietly stopped
// working would otherwise end in scans that look fine and miss everything
// published since. An unknown build date counts as a failure: with a limit
// configured, a database that cannot be dated is not a database to rely on.
func (d *CLIDriver) checkDBAge(ctx context.Context) error {
	if d.Opts.MaxDBAge <= 0 || d.Opts.UpdateDB {
		return nil
	}
	built, err := d.dbBuilt(ctx)
	if err != nil {
		return fmt.Errorf("cannot determine the age of the vulnerability database, and a maximum age of %s is configured: %w", d.Opts.MaxDBAge, err)
	}
	if age := d.now().Sub(built); age > d.Opts.MaxDBAge {
		return &DBStaleError{Built: built, Age: age, MaxAge: d.Opts.MaxDBAge}
	}
	return nil
}

// Scan implements engine.Driver: run Trivy, parse the report, map it.
func (d *CLIDriver) Scan(ctx context.Context, t engine.Target) ([]harbor.VulnerabilityItem, error) {
	cmd, err := d.BuildCommand(t)
	if err != nil {
		return nil, err
	}
	scanCtx := ctx
	if d.Opts.Timeout > 0 {
		var cancel context.CancelFunc
		scanCtx, cancel = context.WithTimeout(ctx, d.Opts.Timeout)
		defer cancel()
	}
	if err := d.checkDBAge(scanCtx); err != nil {
		return nil, err
	}
	out, err := d.Exec.Run(scanCtx, d.Opts.Path, cmd.Args, cmd.Env)
	if err != nil {
		return nil, fmt.Errorf("trivy scan: %w", err)
	}
	var rep Report
	if err := json.Unmarshal(out, &rep); err != nil {
		return nil, fmt.Errorf("trivy scan: decode output: %w", err)
	}
	return Map(&rep), nil
}

// MapSeverity converts a Trivy severity (upper case) to Harbor's.
// Unknown or empty input becomes SevUnknown.
func MapSeverity(s string) harbor.Severity {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return harbor.SevCritical
	case "HIGH":
		return harbor.SevHigh
	case "MEDIUM":
		return harbor.SevMedium
	case "LOW":
		return harbor.SevLow
	default:
		return harbor.SevUnknown
	}
}

// Map converts a parsed report into Harbor items. Rules:
//   - one item per vulnerability entry, across all Results
//   - severity via MapSeverity
//   - fix_version = FixedVersion verbatim
//   - description = Description, or Title when Description is empty
//   - links = PrimaryURL first, then References, deduplicated
//   - layer from Layer.Digest / Layer.DiffID
//   - preferred_cvss = the highest V3Score among all vendors (its vector
//     comes with it); highest V2Score likewise
//   - cwe_ids = CweIDs
//   - vendor_attributes: source=trivy, purl, target, fix_state,
//     data_source, CVSS (every vendor's V3/V2 scores, keyed by vendor as
//     Trivy names it) and source_id when the entry's id is not a CVE
func Map(rep *Report) []harbor.VulnerabilityItem {
	items := make([]harbor.VulnerabilityItem, 0)
	for _, res := range rep.Results {
		for _, v := range res.Vulnerabilities {
			items = append(items, mapVulnerability(res.Target, v))
		}
	}
	return items
}

// mapVulnerability translates one finding of one result target into a
// Harbor item.
func mapVulnerability(target string, v Vulnerability) harbor.VulnerabilityItem {
	description := v.Description
	if description == "" {
		description = v.Title
	}
	item := harbor.VulnerabilityItem{
		ID:          v.VulnerabilityID,
		Pkg:         v.PkgName,
		Version:     v.InstalledVersion,
		FixVersion:  v.FixedVersion,
		Severity:    MapSeverity(v.Severity),
		Description: description,
		// non-nil even when empty so the report marshals as []
		Links:  make([]string, 0, 1+len(v.References)),
		CweIDs: v.CweIDs,
		VendorAttributes: map[string]any{
			AttrSource: EngineName,
		},
	}
	item.Links = appendLinks(item.Links, v.PrimaryURL, v.References)
	if v.Layer.Digest != "" || v.Layer.DiffID != "" {
		item.Layer = &harbor.Layer{Digest: v.Layer.Digest, DiffID: v.Layer.DiffID}
	}
	if cvss := preferredCVSS(v.CVSS); cvss != nil {
		item.PreferredCVSS = cvss
	}
	if c := vendorCVSS(v.CVSS); c != nil {
		item.VendorAttributes[AttrCVSS] = c
	}
	if v.PkgIdentifier.PURL != "" {
		item.VendorAttributes[AttrPURL] = v.PkgIdentifier.PURL
	}
	if target != "" {
		item.VendorAttributes[AttrTarget] = target
	}
	if v.Status != "" {
		item.VendorAttributes[AttrFixState] = v.Status
	}
	if v.DataSource != nil && v.DataSource.ID != "" {
		item.VendorAttributes[AttrDataSrc] = v.DataSource.ID
	}
	if !strings.HasPrefix(v.VulnerabilityID, "CVE-") {
		item.VendorAttributes[AttrSourceID] = v.VulnerabilityID
	}
	return item
}

// appendLinks returns primaryURL first, then refs, skipping empty and
// already-seen URLs.
func appendLinks(links []string, primaryURL string, refs []string) []string {
	seen := make(map[string]bool, 1+len(refs))
	for _, u := range append([]string{primaryURL}, refs...) {
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		links = append(links, u)
	}
	return links
}

// preferredCVSS picks the highest V3 and V2 scores across all vendors
// (each with its own vector). Vendors are walked in sorted order so the
// result is deterministic for a given report; a tie keeps the first
// vendor. Returns nil when no V2/V3 score is present.
func preferredCVSS(cvss map[string]CVSS) *harbor.CVSSDetails {
	if len(cvss) == 0 {
		return nil
	}
	keys := make([]string, 0, len(cvss))
	for k := range cvss {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out harbor.CVSSDetails
	for _, k := range keys {
		c := cvss[k]
		if c.V3Score > 0 && (out.ScoreV3 == nil || c.V3Score > *out.ScoreV3) {
			score := c.V3Score
			out.ScoreV3 = &score
			out.VectorV3 = c.V3Vector
		}
		if c.V2Score > 0 && (out.ScoreV2 == nil || c.V2Score > *out.ScoreV2) {
			score := c.V2Score
			out.ScoreV2 = &score
			out.VectorV2 = c.V2Vector
		}
	}
	if out.ScoreV3 == nil && out.ScoreV2 == nil {
		return nil
	}
	return &out
}

// vendorCVSS turns Trivy's per-vendor CVSS map into
// vendor_attributes["CVSS"]: the vendor keys are kept as Trivy names them
// ("nvd", "redhat", "ghsa", "bitnami", ...), each entry holds that
// vendor's V3 and V2 score and vector. Scores of zero count as absent (as
// in Trivy's own JSON), CVSS 4.0 has no Harbor field and is left out;
// vendors without a V3 or V2 score are skipped, and the result is nil when
// no vendor remains.
func vendorCVSS(cvss map[string]CVSS) harbor.VendorCVSSMap {
	out := harbor.VendorCVSSMap{}
	for vendor, c := range cvss {
		var e harbor.VendorCVSS
		if c.V3Score > 0 {
			score := c.V3Score
			e.V3Score, e.V3Vector = &score, c.V3Vector
		}
		if c.V2Score > 0 {
			score := c.V2Score
			e.V2Score, e.V2Vector = &score, c.V2Vector
		}
		if !e.Empty() {
			out[vendor] = e
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
