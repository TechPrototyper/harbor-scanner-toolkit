package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/engine"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/job"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/merge"
)

// fakeEngine is a driver whose answers the test controls.
type fakeEngine struct {
	name      string
	items     []harbor.VulnerabilityItem
	scanErr   error
	delay     time.Duration
	infoCalls int32
	scanCalls int32
	version   string
}

func (f *fakeEngine) Info(ctx context.Context) (engine.Info, error) {
	atomic.AddInt32(&f.infoCalls, 1)
	v := f.version
	if v == "" {
		v = "1.0"
	}
	return engine.Info{Name: f.name, Version: v, DB: "2026-09-07"}, nil
}

func (f *fakeEngine) Scan(ctx context.Context, t engine.Target) ([]harbor.VulnerabilityItem, error) {
	atomic.AddInt32(&f.scanCalls, 1)
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return f.items, f.scanErr
}

func vuln(id string, sev harbor.Severity, src string) harbor.VulnerabilityItem {
	return harbor.VulnerabilityItem{
		ID: id, Pkg: "p", Version: "1", Severity: sev, Description: "d",
		Links:            []string{},
		VendorAttributes: map[string]any{merge.AttrSource: src},
	}
}

func multiServer(t *testing.T, engines []engine.Named, tweak func(*Options)) *Server {
	t.Helper()
	opts := Options{
		Scanner:       harbor.Scanner{Name: "grype+trivy", Vendor: "Anchore, Aqua Security", Version: "0.2.0"},
		Engines:       engines,
		EngineTimeout: time.Minute,
		MergeOptions:  merge.NewOptions(),
	}
	if tweak != nil {
		tweak(&opts)
	}
	return New(opts, job.NewMemoryStore(), nil)
}

func runScanTo(t *testing.T, s *Server) (int, []byte) {
	t.Helper()
	id := postScan(t, s)
	rr := waitFinished(t, s, id)
	return rr.Code, rr.Body.Bytes()
}

func TestScannerName(t *testing.T) {
	for in, want := range map[string]string{
		"grype":       "grype",
		"grype,trivy": "grype+trivy",
		"trivy,grype": "trivy+grype",
		"":            "grype",
	} {
		var names []string
		if in != "" {
			names = strings.Split(in, ",")
		}
		if got := ScannerName(names); got != want {
			t.Errorf("ScannerName(%v) = %q, want %q", names, got, want)
		}
	}
}

func TestMultiEngineScanMergesBothEngines(t *testing.T) {
	g := &fakeEngine{name: "grype", items: []harbor.VulnerabilityItem{
		vuln("CVE-1", harbor.SevMedium, "grype"), vuln("CVE-2", harbor.SevHigh, "grype")}}
	tr := &fakeEngine{name: "trivy", items: []harbor.VulnerabilityItem{
		vuln("CVE-1", harbor.SevCritical, "trivy")}}
	s := multiServer(t, []engine.Named{{Name: "grype", Driver: g}, {Name: "trivy", Driver: tr}}, nil)

	code, body := runScanTo(t, s)
	if code != http.StatusOK {
		t.Fatalf("scan = %d: %s", code, body)
	}
	var rep harbor.ScanReport
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Vulnerabilities) != 2 {
		t.Fatalf("want 2 merged items, got %d", len(rep.Vulnerabilities))
	}
	if rep.Severity != harbor.SevCritical {
		t.Errorf("report severity = %s, want the highest of both engines", rep.Severity)
	}
	for _, v := range rep.Vulnerabilities {
		if v.ID == "CVE-1" {
			if v.Severity != harbor.SevCritical {
				t.Errorf("CVE-1 severity = %s, want Critical from trivy", v.Severity)
			}
			if !strings.HasPrefix(v.Description, "(*)") {
				t.Errorf("CVE-1 description = %q, want the (*) prefix", v.Description)
			}
		}
		if v.ID == "CVE-2" && !strings.HasPrefix(v.Description, "(G)") {
			t.Errorf("CVE-2 description = %q, want the (G) prefix", v.Description)
		}
	}
	if atomic.LoadInt32(&g.scanCalls) != 1 || atomic.LoadInt32(&tr.scanCalls) != 1 {
		t.Errorf("each engine must be asked exactly once: grype %d trivy %d", g.scanCalls, tr.scanCalls)
	}
}

func TestMultiEngineFailureFailsTheScan(t *testing.T) {
	g := &fakeEngine{name: "grype", items: []harbor.VulnerabilityItem{vuln("CVE-1", harbor.SevHigh, "grype")}}
	tr := &fakeEngine{name: "trivy", scanErr: errors.New("trivy: db corrupt")}
	s := multiServer(t, []engine.Named{{Name: "grype", Driver: g}, {Name: "trivy", Driver: tr}}, nil)

	code, body := runScanTo(t, s)
	if code != http.StatusInternalServerError {
		t.Fatalf("a failed engine must fail the scan, got %d: %s", code, body)
	}
	var e harbor.ErrorResponse
	_ = json.Unmarshal(body, &e)
	if !strings.Contains(e.Error.Message, "trivy") || !strings.Contains(e.Error.Message, "db corrupt") {
		t.Errorf("the error must name the failed engine and its cause: %q", e.Error.Message)
	}
}

func TestMultiEngineAllowPartial(t *testing.T) {
	g := &fakeEngine{name: "grype", items: []harbor.VulnerabilityItem{vuln("CVE-1", harbor.SevHigh, "grype")}}
	tr := &fakeEngine{name: "trivy", scanErr: errors.New("trivy: db corrupt")}
	s := multiServer(t, []engine.Named{{Name: "grype", Driver: g}, {Name: "trivy", Driver: tr}},
		func(o *Options) { o.AllowPartial = true })

	code, body := runScanTo(t, s)
	if code != http.StatusOK {
		t.Fatalf("AllowPartial must keep the scan successful, got %d: %s", code, body)
	}
	var rep harbor.ScanReport
	_ = json.Unmarshal(body, &rep)
	if len(rep.Vulnerabilities) != 1 {
		t.Fatalf("the surviving engine's findings must be reported: %d", len(rep.Vulnerabilities))
	}
	// only grype ran successfully, so its findings are complete for this scan
	if !strings.HasPrefix(rep.Vulnerabilities[0].Description, "(*)") {
		t.Errorf("description = %q, want (*): trivy never delivered", rep.Vulnerabilities[0].Description)
	}
}

func TestMultiEngineTimeoutIsPerEngine(t *testing.T) {
	g := &fakeEngine{name: "grype", items: []harbor.VulnerabilityItem{vuln("CVE-1", harbor.SevHigh, "grype")}}
	tr := &fakeEngine{name: "trivy", delay: 3 * time.Second}
	s := multiServer(t, []engine.Named{{Name: "grype", Driver: g}, {Name: "trivy", Driver: tr}},
		func(o *Options) { o.EngineTimeout = 80 * time.Millisecond; o.AllowPartial = true })

	start := time.Now()
	code, _ := runScanTo(t, s)
	if time.Since(start) > 2*time.Second {
		t.Fatalf("the per-engine timeout must cut the slow engine short, took %v", time.Since(start))
	}
	if code != http.StatusOK {
		t.Errorf("with AllowPartial the scan still succeeds, got %d", code)
	}
}

func TestMetadataListsEnginesAndCaches(t *testing.T) {
	g := &fakeEngine{name: "grype", version: "0.112.0"}
	tr := &fakeEngine{name: "trivy", version: "0.68.2"}
	s := multiServer(t, []engine.Named{{Name: "grype", Driver: g}, {Name: "trivy", Driver: tr}}, nil)

	for i := 0; i < 5; i++ {
		rr := do(s, http.MethodGet, BasePath+"/metadata", nil, "")
		if rr.Code != http.StatusOK {
			t.Fatalf("metadata = %d", rr.Code)
		}
		var md harbor.ScannerAdapterMetadata
		if err := json.Unmarshal(rr.Body.Bytes(), &md); err != nil {
			t.Fatal(err)
		}
		if md.Scanner.Name != "grype+trivy" {
			t.Fatalf("scanner name = %q, want grype+trivy", md.Scanner.Name)
		}
		props := strings.Join([]string{md.Properties["harbor.scanner-adapter/engine.grype"],
			md.Properties["harbor.scanner-adapter/engine.trivy"]}, "|")
		if !strings.Contains(props, "0.112.0") || !strings.Contains(props, "0.68.2") {
			t.Fatalf("engine versions must appear in the metadata properties: %v", md.Properties)
		}
	}
	// Harbor polls /metadata; the engines must not be started per request.
	if c := atomic.LoadInt32(&g.infoCalls); c > 1 {
		t.Errorf("grype Info called %d times, want at most once (cached)", c)
	}
}

func TestSingleEngineStillUsesTheLegacyRunner(t *testing.T) {
	// Without Engines the server must behave exactly as before.
	s := newServer(t, &fakeRunner{doc: fixtureDoc(t)})
	code, body := runScanTo(t, s)
	if code != http.StatusOK {
		t.Fatalf("legacy path broken: %d %s", code, body)
	}
	var rep harbor.ScanReport
	_ = json.Unmarshal(body, &rep)
	if len(rep.Vulnerabilities) != 3 {
		t.Errorf("legacy report changed: %d items", len(rep.Vulnerabilities))
	}
	for _, v := range rep.Vulnerabilities {
		if strings.HasPrefix(v.Description, "(") {
			t.Errorf("the single-runner path must not add provenance prefixes: %q", v.Description)
		}
	}
}
