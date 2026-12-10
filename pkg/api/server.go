// Package api implements the HTTP surface of the Harbor Pluggable
// Scanner Adapter API v1.0 on top of job.Store and grype.Runner.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/engine"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/grype"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/job"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/merge"
)

// BasePath is the prefix Harbor calls.
const BasePath = "/api/v1"

// maxBodyBytes bounds POST /scan request bodies (1 MiB).
const maxBodyBytes = 1 << 20

// Options for the server.
type Options struct {
	Scanner      harbor.Scanner // name/vendor/version reported in metadata and reports
	RefreshAfter int            // seconds for the Refresh-After header on 302 (default 15)
	// DBUpdatedAt supplies the harbor.scanner-adapter/vulnerability-
	// database-updated-at property. It is called on every /metadata
	// request, so it may return a current value. Left nil, or when it
	// returns the zero time, the property is derived from the engines'
	// own Info().DB dates (the oldest one: the report is only as current
	// as the stalest database), which are refreshed every EngineInfoTTL;
	// it is omitted when no engine knows its date.
	DBUpdatedAt   func() time.Time
	MapperOptions grype.MapperOptions
	Logger        *slog.Logger // nil -> slog.Default()

	// Multi-engine wiring (docs/ARCHITECTURE-multi.md § 6). When Engines
	// is non-empty the server runs them through engine.RunAll and folds
	// the results with merge.Merge; Runner is then unused.
	Engines []engine.Named
	// EngineTimeout caps each engine individually.
	EngineTimeout time.Duration
	// AllowPartial keeps a scan successful when an engine failed. Off by
	// default: a silently degraded gate is worse than a visible error.
	AllowPartial bool
	// MergeOptions steer canonicalisation and provenance.
	MergeOptions merge.Options
	// EngineInfoTTL caches the engines' Info() answers for /metadata,
	// which Harbor polls; zero means the default of 10 minutes.
	EngineInfoTTL time.Duration
}

// Server wires handlers, store and runner. Scans run in goroutines:
// POST /scan creates a Pending job, starts the scan, and returns 202.
type Server struct {
	opts   Options
	store  job.Store
	runner grype.Runner
	mux    *http.ServeMux

	// Multi-engine Info cache for /metadata: Harbor polls the endpoint
	// often, so the engines' Info() (which shells out) is only re-run
	// when the cache is older than EngineInfoTTL.
	infoMu sync.Mutex
	info   []engine.Info
	infoAt time.Time
}

// New builds a Server. Routes (all under BasePath):
//
//	GET  /metadata          -> 200 MimeTypeMetadata
//	POST /scan              -> 202 MimeTypeScanResponse | 400 bad json | 422 unsupported artifact mime
//	GET  /scan/{id}/report  -> 302 (+Location, Refresh-After) while Pending/Running
//	                           200 report (Content-Type = negotiated) when Finished
//	                           500 MimeTypeError when Failed
//	                           404 MimeTypeError when unknown
//	                           400 MimeTypeError when Accept is unsupported
//
// and GET /healthz -> 200 "ok" (outside BasePath). Accept negotiation:
// "", "*/*" and MimeTypeSecurityVulnReport -> MimeTypeSecurityVulnReport;
// MimeTypeLegacyVulnReport -> MimeTypeLegacyVulnReport; anything else -> 400.
// Multiple comma-separated Accept values: first supported one wins.
func New(opts Options, store job.Store, runner grype.Runner) *Server {
	if opts.RefreshAfter <= 0 {
		opts.RefreshAfter = 15
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	s := &Server{opts: opts, store: store, runner: runner, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET "+BasePath+"/metadata", s.handleMetadata)
	s.mux.HandleFunc("POST "+BasePath+"/scan", s.handleScan)
	s.mux.HandleFunc("GET "+BasePath+"/scan/{id}/report", s.handleReport)
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	return s
}

// ServeHTTP makes Server an http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// enginePropPrefix is the metadata property prefix for per-engine
// version information (§ 6: engine and DB versions, no process in the
// request path).
const enginePropPrefix = "harbor.scanner-adapter/engine."

// Metadata assembles the /metadata document.
func (s *Server) Metadata() harbor.ScannerAdapterMetadata {
	props := map[string]string{
		harbor.PropScannerType:               harbor.ScannerTypeOSPackageVuln,
		harbor.PropRegistryAuthorizationType: "Bearer",
	}
	var dbAt time.Time
	if s.opts.DBUpdatedAt != nil {
		dbAt = s.opts.DBUpdatedAt()
	}
	if s.multiEngine() {
		infos := s.engineInfos(context.Background())
		for _, info := range infos {
			key := enginePropPrefix + info.Name
			if info.Version != "" {
				props[key] = info.Version
			}
			if info.DB != "" {
				props[key+".db"] = info.DB
			}
		}
		if dbAt.IsZero() {
			dbAt = oldestDB(infos)
		}
	} else if dbAt.IsZero() {
		// The legacy single-runner path has no engine properties, but when
		// its runner can describe itself the date comes from there.
		if _, ok := s.runner.(engine.Driver); ok {
			dbAt = oldestDB(s.engineInfos(context.Background()))
		}
	}
	if !dbAt.IsZero() {
		props[harbor.PropVulnDBUpdatedAt] = dbAt.UTC().Format(time.RFC3339)
	}
	return harbor.ScannerAdapterMetadata{
		Scanner: s.opts.Scanner,
		Capabilities: []harbor.Capability{{
			ConsumesMimeTypes: []string{harbor.MimeTypeOCIArtifact, harbor.MimeTypeDockerArtifact},
			ProducesMimeTypes: []string{harbor.MimeTypeSecurityVulnReport, harbor.MimeTypeLegacyVulnReport},
		}},
		Properties: props,
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, "ok")
}

func (s *Server) handleMetadata(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, harbor.MimeTypeMetadata, s.Metadata())
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "read scan request: "+err.Error())
		return
	}
	if len(data) > maxBodyBytes {
		s.writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("scan request body exceeds %d bytes", maxBodyBytes))
		return
	}
	var req harbor.ScanRequest
	if err := json.Unmarshal(data, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "scan request: "+err.Error())
		return
	}
	mime := req.Artifact.MimeType
	if mime == "" {
		mime = harbor.MimeTypeOCIArtifact // Harbor sometimes omits it
	}
	if mime != harbor.MimeTypeOCIArtifact && mime != harbor.MimeTypeDockerArtifact {
		s.writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("unsupported artifact mime type %q", req.Artifact.MimeType))
		return
	}
	if req.Artifact.Repository == "" || req.Artifact.Digest == "" {
		s.writeError(w, http.StatusUnprocessableEntity, "scan request: artifact repository and digest are required")
		return
	}
	j, err := s.store.Create(req)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "create job: "+err.Error())
		return
	}
	go s.runScan(j)
	writeJSON(w, http.StatusAccepted, harbor.MimeTypeScanResponse, harbor.ScanResponse{ID: j.ID})
}

// runScan drives one job to Finished or Failed. It runs in its own
// goroutine; panics are recovered and stored as job errors.
func (s *Server) runScan(j *job.Job) {
	defer func() {
		if p := recover(); p != nil {
			_ = s.store.SetError(j.ID, fmt.Sprintf("scan panicked: %v", p))
		}
	}()
	if err := s.store.SetRunning(j.ID); err != nil {
		return // the job was cleaned up before the scan started
	}
	log := s.opts.Logger.With("job", j.ID, "repository", j.Request.Artifact.Repository, "digest", j.Request.Artifact.Digest)
	log.Info("scan started")
	start := time.Now()
	report, err := s.scanJob(context.Background(), j)
	if err != nil {
		log.Error("scan failed", "error", err.Error(), "duration", time.Since(start).String())
		_ = s.store.SetError(j.ID, err.Error())
		return
	}
	_ = s.store.SetReport(j.ID, report)
	log.Info("scan finished", "severity", string(report.Severity), "findings", len(report.Vulnerabilities),
		"duration", time.Since(start).String())
}

// scanJob produces the job's report: the merged multi-engine report
// when Engines are configured, the legacy single-runner report
// otherwise (which must keep behaving exactly as before).
func (s *Server) scanJob(ctx context.Context, j *job.Job) (*harbor.ScanReport, error) {
	if s.multiEngine() {
		items, err := s.runEngines(ctx, j)
		if err != nil {
			return nil, err
		}
		return &harbor.ScanReport{
			GeneratedAt:     time.Now(),
			Artifact:        j.Request.Artifact,
			Scanner:         s.opts.Scanner,
			Severity:        merge.ReportSeverity(items),
			Vulnerabilities: items,
		}, nil
	}
	doc, err := s.runner.ScanRequest(ctx, j.Request)
	if err != nil {
		return nil, err
	}
	mapper := &grype.Mapper{Options: s.opts.MapperOptions, Scanner: s.opts.Scanner, Now: time.Now}
	return mapper.Map(doc, j.Request.Artifact), nil
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	j, err := s.store.Get(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, job.ErrNotFound) {
			s.writeError(w, http.StatusNotFound, "scan job not found")
			return
		}
		s.writeError(w, http.StatusInternalServerError, "read job: "+err.Error())
		return
	}
	switch j.Status {
	case job.StatusPending, job.StatusRunning:
		w.Header().Set("Location", r.URL.Path)
		w.Header().Set("Refresh-After", strconv.Itoa(s.opts.RefreshAfter))
		w.WriteHeader(http.StatusFound)
		return
	case job.StatusFailed:
		msg := j.Error
		if msg == "" {
			msg = "scan failed"
		}
		s.writeError(w, http.StatusInternalServerError, msg)
		return
	}
	mime, ok := negotiateReportMime(r.Header.Get("Accept"))
	if !ok {
		s.writeError(w, http.StatusBadRequest, "unsupported Accept header: "+r.Header.Get("Accept"))
		return
	}
	writeJSON(w, http.StatusOK, mime, j.Report)
}

// negotiateReportMime picks the report MIME type for an Accept header:
// "" and "*/*" default to the v1.1 security report; among several
// comma-separated values the first supported one wins.
func negotiateReportMime(accept string) (string, bool) {
	if accept == "" || accept == "*/*" {
		return harbor.MimeTypeSecurityVulnReport, true
	}
	for _, part := range strings.Split(accept, ",") {
		part = strings.TrimSpace(part)
		switch part { // the canonical constants include their "; version=..." parameter
		case harbor.MimeTypeSecurityVulnReport:
			return harbor.MimeTypeSecurityVulnReport, true
		case harbor.MimeTypeLegacyVulnReport:
			return harbor.MimeTypeLegacyVulnReport, true
		}
		if i := strings.IndexByte(part, ';'); i >= 0 { // also match on the base type
			part = strings.TrimSpace(part[:i])
		}
		if part == "*/*" {
			return harbor.MimeTypeSecurityVulnReport, true
		}
	}
	return "", false
}

// writeError answers with a MimeTypeError envelope.
func (s *Server) writeError(w http.ResponseWriter, code int, message string) {
	writeJSON(w, code, harbor.MimeTypeError, harbor.ErrorResponse{Error: harbor.Error{Message: message}})
}

func writeJSON(w http.ResponseWriter, code int, contentType string, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(code)
	_, _ = w.Write(data)
	_, _ = w.Write([]byte{'\n'})
}

// multiEngine reports whether the server was configured with engines.
func (s *Server) multiEngine() bool { return len(s.opts.Engines) > 0 }

// runEngines scans the job's artifact with every configured engine and
// folds the results. It returns the merged items or an error when an
// engine failed and AllowPartial is off. The error names every failed
// engine so the operator sees which one to fix.
func (s *Server) runEngines(ctx context.Context, j *job.Job) ([]harbor.VulnerabilityItem, error) {
	target := engine.Target{
		Repository: j.Request.Artifact.Repository,
		Digest:     j.Request.Artifact.Digest,
		Registry:   j.Request.Registry.URL,
		Auth:       j.Request.Registry.Authorization,
	}
	results := engine.RunAll(ctx, s.opts.Engines, target, s.opts.EngineTimeout)
	if failed := engine.Errors(results); len(failed) > 0 && !s.opts.AllowPartial {
		var parts []string
		for _, r := range failed {
			parts = append(parts, fmt.Sprintf("%s: %v", r.Engine, r.Err))
		}
		return nil, fmt.Errorf("scan failed: %s", strings.Join(parts, "; "))
	}
	return merge.Merge(results, s.opts.MergeOptions), nil
}

// infoDrivers are the drivers whose Info() feeds /metadata: the
// configured engines, or on the legacy single-runner path the runner
// itself when it is a driver (CLIRunner is).
func (s *Server) infoDrivers() []engine.Named {
	if s.multiEngine() {
		return s.opts.Engines
	}
	if d, ok := s.runner.(engine.Driver); ok {
		return []engine.Named{{Name: "runner", Driver: d}}
	}
	return nil
}

// oldestDB is the oldest parseable DB date among infos (RFC 3339, or a
// plain date), the zero time when none is known. The oldest, because the
// findings are only as current as the stalest database that took part.
func oldestDB(infos []engine.Info) time.Time {
	var oldest time.Time
	for _, info := range infos {
		t, err := time.Parse(time.RFC3339, info.DB)
		if err != nil {
			t, err = time.Parse("2006-01-02", info.DB)
		}
		if err != nil || t.IsZero() {
			continue
		}
		if oldest.IsZero() || t.Before(oldest) {
			oldest = t
		}
	}
	return oldest
}

// engineInfos returns the cached Info() of every configured engine,
// refreshing the cache when it is older than EngineInfoTTL. It never
// starts a process while the cache is warm: Harbor polls /metadata.
// A driver that cannot answer (binary missing, startup still running)
// yields an Info with the engine name only; the cache still expires,
// so the next poll retries.
func (s *Server) engineInfos(ctx context.Context) []engine.Info {
	ttl := s.opts.EngineInfoTTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	s.infoMu.Lock()
	defer s.infoMu.Unlock()
	if s.infoAt.IsZero() || time.Since(s.infoAt) >= ttl {
		drivers := s.infoDrivers()
		infos := make([]engine.Info, 0, len(drivers))
		for _, n := range drivers {
			info, err := n.Driver.Info(ctx)
			if err != nil {
				s.opts.Logger.Warn("engine info unavailable", "engine", n.Name, "error", err.Error())
				info = engine.Info{Name: n.Name}
			}
			infos = append(infos, info)
		}
		s.info = infos
		s.infoAt = time.Now()
	}
	return s.info
}

// ScannerName is the scanner name reported in /metadata for a set of
// engines: the engine names joined with "+", in configured order, or
// "grype" for the legacy single-runner setup.
func ScannerName(names []string) string {
	if len(names) == 0 {
		return "grype"
	}
	return strings.Join(names, "+")
}
