package grype

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/engine"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
)

// CLIRunner must satisfy engine.Driver so the multi-engine runner can
// treat Grype like any other engine.
var _ engine.Driver = (*CLIRunner)(nil)

func fixtureRunner(t *testing.T, stdout []byte, err error) *CLIRunner {
	t.Helper()
	r := NewCLIRunner(CLIOptions{})
	r.Exec = &stubExec{stdout: stdout, err: err}
	return r
}

type stubExec struct {
	stdout  []byte
	err     error
	gotArgs []string
}

func (s *stubExec) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	s.gotArgs = args
	if len(args) > 0 && args[0] == "version" {
		return []byte(`{"version":"0.112.0"}`), nil
	}
	if len(args) > 1 && args[0] == "db" && args[1] == "status" {
		return []byte(`{"valid":true,"built":"2026-09-06T01:31:12Z","schemaVersion":"v6.0.2","path":"/db"}`), nil
	}
	return s.stdout, s.err
}

var driverTarget = engine.Target{
	Repository: "platform/app",
	Digest:     "sha256:0000",
	Registry:   "https://harbor.example",
	Auth:       "Bearer tok",
}

func TestDriverInfo(t *testing.T) {
	info, err := fixtureRunner(t, nil, nil).Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "grype" {
		t.Errorf("name = %q, want grype (lower case, stable)", info.Name)
	}
	if info.Version != "0.112.0" {
		t.Errorf("version = %q", info.Version)
	}
	if info.DB == "" {
		t.Error("DB must carry the vulnerability database build date")
	}
	if info.Initial() != "G" {
		t.Errorf("initial = %q, want G", info.Initial())
	}
}

func TestDriverScanReturnsHarborItems(t *testing.T) {
	raw, err := os.ReadFile("testdata/grype-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	items, err := fixtureRunner(t, raw, nil).Scan(context.Background(), driverTarget)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("want the 3 mapped items of the fixture, got %d", len(items))
	}
	for _, it := range items {
		if it.VendorAttributes[AttrSource] != "grype" {
			t.Errorf("%s: vendor_attributes[source] = %v, want grype", it.ID, it.VendorAttributes[AttrSource])
		}
	}
	// The GHSA finding is reported under its CVE; the original id stays
	// addressable for the merge via source_id.
	var found bool
	for _, it := range items {
		if it.ID == "CVE-2024-24790" {
			found = true
			if it.VendorAttributes[AttrSourceID] != "GHSA-8jgm-h7xq-8rr6" {
				t.Errorf("source_id = %v, want the original GHSA id", it.VendorAttributes[AttrSourceID])
			}
		}
	}
	if !found {
		t.Error("canonical CVE id missing from the driver output")
	}
}

func TestDriverScanIDsWithoutRewriteCarryNoSourceID(t *testing.T) {
	raw, _ := os.ReadFile("testdata/grype-sample.json")
	items, err := fixtureRunner(t, raw, nil).Scan(context.Background(), driverTarget)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.ID == "CVE-2023-45853" {
			if _, ok := it.VendorAttributes[AttrSourceID]; ok {
				t.Errorf("source_id must be absent when the id was not rewritten: %v", it.VendorAttributes)
			}
		}
	}
}

func TestDriverScanUsesTargetAndAuth(t *testing.T) {
	raw, _ := os.ReadFile("testdata/grype-sample.json")
	se := &stubExec{stdout: raw}
	r := NewCLIRunner(CLIOptions{})
	r.Exec = se
	if _, err := r.Scan(context.Background(), driverTarget); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(se.gotArgs, " ")
	if !strings.Contains(joined, "registry:harbor.example/platform/app@sha256:0000") {
		t.Errorf("target not passed through to grype: %q", joined)
	}
}

func TestDriverScanPropagatesErrors(t *testing.T) {
	r := fixtureRunner(t, nil, errors.New("grype: registry unauthorized"))
	if _, err := r.Scan(context.Background(), driverTarget); err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("engine errors must surface, got %v", err)
	}
}

func TestDriverScanHonoursContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := NewCLIRunner(CLIOptions{Timeout: time.Minute})
	r.Exec = &cancelAwareExec{}
	if _, err := r.Scan(ctx, driverTarget); err == nil {
		t.Fatal("a cancelled context must abort the scan")
	}
}

type cancelAwareExec struct{}

func (cancelAwareExec) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// The legacy ScanRequest path stays intact: the driver is an additional
// entry point, not a replacement.
func TestLegacyScanRequestStillWorks(t *testing.T) {
	raw, _ := os.ReadFile("testdata/grype-sample.json")
	r := fixtureRunner(t, raw, nil)
	doc, err := r.ScanRequest(context.Background(), harbor.ScanRequest{
		Registry: harbor.Registry{URL: "https://harbor.example", Authorization: "Bearer tok"},
		Artifact: harbor.Artifact{Repository: "platform/app", Digest: "sha256:0000"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Matches) != 4 {
		t.Fatalf("raw document must stay available, got %d matches", len(doc.Matches))
	}
}

// Review after M2: the driver built its mapper with hardcoded defaults,
// so SCANNER_PREFER_CVE=false was silently ignored on the engine path
// while the legacy path honoured it.
func TestDriverHonoursMapperOptions(t *testing.T) {
	raw, _ := os.ReadFile("testdata/grype-sample.json")
	r := NewCLIRunner(CLIOptions{MapperOptions: &MapperOptions{PreferCVE: false}})
	r.Exec = &stubExec{stdout: raw}
	items, err := r.Scan(context.Background(), driverTarget)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	for _, id := range ids {
		if id == "GHSA-8jgm-h7xq-8rr6" {
			return // PreferCVE disabled: the original id survives
		}
	}
	t.Errorf("PreferCVE=false must keep the GHSA id, got %v", ids)
}
