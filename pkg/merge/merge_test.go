package merge

import (
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/engine"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/grype"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/trivy"
)

// ── golden fixtures: the two real reports of the same image ──────────

func goldenResults(t *testing.T) []engine.Result {
	t.Helper()
	raw, err := os.ReadFile("testdata/grype.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc grype.Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	m := grype.NewMapper(harbor.Scanner{Name: "grype"})
	gitems := m.Map(&doc, harbor.Artifact{Repository: "platform/harbor-scanner-toolkit", Digest: "sha256:e443"}).Vulnerabilities
	for i := range gitems {
		gitems[i].VendorAttributes[AttrSource] = "grype"
	}

	raw2, err := os.ReadFile("testdata/trivy.json")
	if err != nil {
		t.Fatal(err)
	}
	var rep trivy.Report
	if err := json.Unmarshal(raw2, &rep); err != nil {
		t.Fatal(err)
	}
	titems := trivy.Map(&rep)

	if len(doc.Matches) != 163 || len(gitems) != 115 || len(titems) != 94 {
		t.Fatalf("fixture sanity: grype %d matches -> %d items, trivy %d items",
			len(doc.Matches), len(gitems), len(titems))
	}
	return []engine.Result{
		{Engine: "grype", Items: gitems},
		{Engine: "trivy", Items: titems},
	}
}

func testOptions() Options {
	o := NewOptions()
	o.Initials = map[string]string{"grype": "G", "trivy": "T"}
	return o
}

func sourcesOf(it harbor.VulnerabilityItem) []string {
	v, _ := it.VendorAttributes[AttrSources].([]string)
	return v
}

// ── unit rules ──────────────────────────────────────────────────────

func TestCanonicalID(t *testing.T) {
	for in, want := range map[string]string{
		"CVE-2026-1234":       "CVE-2026-1234",
		"GHSA-8jgm-h7xq-8rr6": "GHSA-8jgm-h7xq-8rr6",
		"":                    "",
	} {
		if got := CanonicalID(in); got != want {
			t.Errorf("CanonicalID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeVersion(t *testing.T) {
	for in, want := range map[string]string{
		"go1.24.13": "1.24.13", // grype
		"v1.24.13":  "1.24.13", // trivy
		"1.24.13":   "1.24.13",
		"v0.50.0":   "0.50.0",
		"":          "",
		"golang":    "lang", // documented consequence of the prefix rule
	} {
		if got := NormalizeVersion(in); got != want {
			t.Errorf("NormalizeVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKeyOfUsesNormalizedVersion(t *testing.T) {
	g := harbor.VulnerabilityItem{ID: "CVE-1", Pkg: "stdlib", Version: "go1.24.13"}
	tr := harbor.VulnerabilityItem{ID: "CVE-1", Pkg: "stdlib", Version: "v1.24.13"}
	if KeyOf(g, testOptions()) != KeyOf(tr, testOptions()) {
		t.Fatalf("go/v prefixes must collapse: %+v vs %+v", KeyOf(g, testOptions()), KeyOf(tr, testOptions()))
	}
}

func TestKeyOfPackageNormalizationHook(t *testing.T) {
	o := testOptions()
	o.NormalizePackage = strings.ToLower
	k := KeyOf(harbor.VulnerabilityItem{ID: "CVE-1", Pkg: "StdLib", Version: "1"}, o)
	if k.Package != "stdlib" {
		t.Errorf("package hook not applied: %+v", k)
	}
}

// ── golden merge over the real reports ───────────────────────────────

func TestMergeGoldenCounts(t *testing.T) {
	items := Merge(goldenResults(t), testOptions())
	if len(items) != 115 {
		t.Fatalf("merged report must hold the union: got %d, want 115", len(items))
	}
	var both, gOnly, tOnly int
	for _, it := range items {
		switch s := sourcesOf(it); {
		case len(s) == 2:
			both++
		case len(s) == 1 && s[0] == "grype":
			gOnly++
		case len(s) == 1 && s[0] == "trivy":
			tOnly++
		default:
			t.Fatalf("%s: unusable sources %v", it.ID, s)
		}
	}
	if both != 94 || gOnly != 21 || tOnly != 0 {
		t.Errorf("provenance split = both %d, grype-only %d, trivy-only %d; want 94/21/0", both, gOnly, tOnly)
	}
}

func TestMergeSeverityHighestWins(t *testing.T) {
	items := Merge(goldenResults(t), testOptions())
	dist := map[harbor.Severity]int{}
	for _, it := range items {
		dist[it.Severity]++
	}
	want := map[harbor.Severity]int{
		harbor.SevCritical: 9, harbor.SevHigh: 69, harbor.SevMedium: 32,
		harbor.SevLow: 3, harbor.SevUnknown: 2,
	}
	if !reflect.DeepEqual(dist, want) {
		t.Errorf("merged severity distribution = %v, want %v", dist, want)
	}
	// the two findings named in the architecture: Trivy High, Grype Medium
	for _, id := range []string{"CVE-2026-56858", "CVE-2026-56860"} {
		var seen int
		for _, it := range items {
			if it.ID == id {
				seen++
				if it.Severity != harbor.SevHigh {
					t.Errorf("%s (%s): severity %s, want High", id, it.Version, it.Severity)
				}
				bySrc, _ := it.VendorAttributes[AttrSeverityBySrc].(map[string]string)
				if bySrc["trivy"] != "High" || bySrc["grype"] != "Medium" {
					t.Errorf("%s: severity_by_source = %v", id, bySrc)
				}
			}
		}
		if seen == 0 {
			t.Errorf("%s missing from the merged report", id)
		}
	}
}

func TestMergeIsDeterministic(t *testing.T) {
	a := Merge(goldenResults(t), testOptions())
	b := Merge(goldenResults(t), testOptions())
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatal("two runs over the same input must be byte-identical")
	}
	// swapping the engine order must not change the result
	res := goldenResults(t)
	swapped := []engine.Result{res[1], res[0]}
	jc, _ := json.Marshal(Merge(swapped, testOptions()))
	if string(ja) != string(jc) {
		t.Fatal("engine order must not change the merged report")
	}
}

func TestMergeSortOrder(t *testing.T) {
	items := Merge(goldenResults(t), testOptions())
	for i := 1; i < len(items); i++ {
		p, c := items[i-1], items[i]
		if p.Severity.Rank() < c.Severity.Rank() {
			t.Fatalf("not sorted by severity at %d: %s before %s", i, p.Severity, c.Severity)
		}
		if p.Severity == c.Severity && p.ID > c.ID {
			t.Fatalf("not sorted by id within severity at %d: %s before %s", i, p.ID, c.ID)
		}
		if p.Severity == c.Severity && p.ID == c.ID && p.Pkg > c.Pkg {
			t.Fatalf("not sorted by package at %d: %s before %s", i, p.Pkg, c.Pkg)
		}
	}
	if ReportSeverity(items) != harbor.SevCritical {
		t.Errorf("report severity = %s, want Critical", ReportSeverity(items))
	}
	if ReportSeverity(nil) != harbor.SevUnknown {
		t.Errorf("empty report severity must be Unknown")
	}
}

// ── field rules on constructed input ─────────────────────────────────

func mk(engineName, id, pkg, version string, sev harbor.Severity, mods ...func(*harbor.VulnerabilityItem)) harbor.VulnerabilityItem {
	it := harbor.VulnerabilityItem{
		ID: id, Pkg: pkg, Version: version, Severity: sev,
		Links:            []string{},
		VendorAttributes: map[string]any{AttrSource: engineName},
	}
	for _, m := range mods {
		m(&it)
	}
	return it
}

func two(a, b harbor.VulnerabilityItem) []engine.Result {
	return []engine.Result{
		{Engine: "grype", Items: []harbor.VulnerabilityItem{a}},
		{Engine: "trivy", Items: []harbor.VulnerabilityItem{b}},
	}
}

func TestMergeFixVersionUnion(t *testing.T) {
	g := mk("grype", "CVE-1", "stdlib", "go1.24.13", harbor.SevHigh, func(i *harbor.VulnerabilityItem) { i.FixVersion = "1.25.8,1.26.1" })
	tr := mk("trivy", "CVE-1", "stdlib", "v1.24.13", harbor.SevHigh, func(i *harbor.VulnerabilityItem) { i.FixVersion = "1.26.1, 1.27.0" })
	it := Merge(two(g, tr), testOptions())[0]
	if it.FixVersion != "1.25.8,1.26.1,1.27.0" {
		t.Errorf("fix_version = %q, want the deduplicated sorted union without spaces", it.FixVersion)
	}
	fixBySrc, _ := it.VendorAttributes[AttrFixBySrc].(map[string]string)
	if fixBySrc["grype"] != "1.25.8,1.26.1" || fixBySrc["trivy"] != "1.26.1, 1.27.0" {
		t.Errorf("fix_by_source must keep the originals verbatim: %v", fixBySrc)
	}
}

func TestMergeDescriptionLinksCWELayer(t *testing.T) {
	g := mk("grype", "CVE-1", "p", "1", harbor.SevLow, func(i *harbor.VulnerabilityItem) {
		i.Description = "short"
		i.Links = []string{"https://a", "https://b"}
		i.CweIDs = []string{"CWE-79"}
	})
	tr := mk("trivy", "CVE-1", "p", "1", harbor.SevLow, func(i *harbor.VulnerabilityItem) {
		i.Description = "a considerably longer description"
		i.Links = []string{"https://b", "https://c"}
		i.CweIDs = []string{"CWE-22", "CWE-79"}
		i.Layer = &harbor.Layer{Digest: "sha256:layer"}
	})
	it := Merge(two(g, tr), testOptions())[0]
	if !strings.HasSuffix(it.Description, "a considerably longer description") {
		t.Errorf("longest description must win: %q", it.Description)
	}
	if strings.Join(it.Links, ",") != "https://a,https://b,https://c" {
		t.Errorf("links = %v, want the deduplicated union in stable order", it.Links)
	}
	if strings.Join(it.CweIDs, ",") != "CWE-22,CWE-79" {
		t.Errorf("cwe_ids = %v, want the sorted union", it.CweIDs)
	}
	if it.Layer == nil || it.Layer.Digest != "sha256:layer" {
		t.Errorf("layer = %+v, want the first non-empty one", it.Layer)
	}
}

func TestMergeCVSSHighestScore(t *testing.T) {
	f := func(x float64) *float64 { return &x }
	g := mk("grype", "CVE-1", "p", "1", harbor.SevHigh, func(i *harbor.VulnerabilityItem) {
		i.PreferredCVSS = &harbor.CVSSDetails{ScoreV3: f(7.5), VectorV3: "low"}
	})
	tr := mk("trivy", "CVE-1", "p", "1", harbor.SevHigh, func(i *harbor.VulnerabilityItem) {
		i.PreferredCVSS = &harbor.CVSSDetails{ScoreV3: f(9.8), VectorV3: "high", ScoreV2: f(6.0), VectorV2: "v2"}
	})
	it := Merge(two(g, tr), testOptions())[0]
	if it.PreferredCVSS == nil || *it.PreferredCVSS.ScoreV3 != 9.8 || it.PreferredCVSS.VectorV3 != "high" {
		t.Fatalf("highest v3 must win: %+v", it.PreferredCVSS)
	}
	if it.PreferredCVSS.ScoreV2 == nil || *it.PreferredCVSS.ScoreV2 != 6.0 {
		t.Errorf("v2 from the other engine must survive: %+v", it.PreferredCVSS)
	}
}

func TestMergeIDsBySource(t *testing.T) {
	g := mk("grype", "CVE-1", "p", "1", harbor.SevHigh, func(i *harbor.VulnerabilityItem) {
		i.VendorAttributes[AttrSourceID] = "GHSA-xxxx"
	})
	tr := mk("trivy", "CVE-1", "p", "1", harbor.SevHigh)
	it := Merge(two(g, tr), testOptions())[0]
	ids, _ := it.VendorAttributes[AttrIDsBySrc].(map[string]string)
	if ids["grype"] != "GHSA-xxxx" {
		t.Errorf("ids_by_source[grype] = %q, want the engine's own identifier", ids["grype"])
	}
	if ids["trivy"] != "CVE-1" {
		t.Errorf("ids_by_source[trivy] = %q, want the canonical id when the engine used it", ids["trivy"])
	}
}

func TestMergeDeduplicatesWithinOneEngine(t *testing.T) {
	a := mk("grype", "CVE-1", "p", "1", harbor.SevLow, func(i *harbor.VulnerabilityItem) { i.Links = []string{"https://a"} })
	b := mk("grype", "CVE-1", "p", "1", harbor.SevHigh, func(i *harbor.VulnerabilityItem) { i.Links = []string{"https://b"} })
	items := Merge([]engine.Result{{Engine: "grype", Items: []harbor.VulnerabilityItem{a, b}}}, testOptions())
	if len(items) != 1 {
		t.Fatalf("duplicates inside one engine must fold: got %d", len(items))
	}
	if items[0].Severity != harbor.SevHigh {
		t.Errorf("severity = %s, want High", items[0].Severity)
	}
	if len(items[0].Links) != 2 {
		t.Errorf("links must be unioned within the engine too: %v", items[0].Links)
	}
	if s := sourcesOf(items[0]); len(s) != 1 || s[0] != "grype" {
		t.Errorf("sources = %v, want [grype] once", s)
	}
}

func TestMergeIgnoresFailedResults(t *testing.T) {
	ok := engine.Result{Engine: "grype", Items: []harbor.VulnerabilityItem{mk("grype", "CVE-1", "p", "1", harbor.SevHigh)}}
	bad := engine.Result{Engine: "trivy", Err: os.ErrDeadlineExceeded,
		Items: []harbor.VulnerabilityItem{mk("trivy", "CVE-9", "q", "1", harbor.SevCritical)}}
	items := Merge([]engine.Result{ok, bad}, testOptions())
	if len(items) != 1 || items[0].ID != "CVE-1" {
		t.Fatalf("items of a failed engine must not enter the report: %+v", items)
	}
	if s := sourcesOf(items[0]); !reflect.DeepEqual(s, []string{"grype"}) {
		t.Errorf("sources = %v", s)
	}
}

func TestMergeEmpty(t *testing.T) {
	items := Merge(nil, testOptions())
	if items == nil || len(items) != 0 {
		t.Fatalf("no results -> empty non-nil slice, got %#v", items)
	}
	raw, err := json.Marshal(items)
	if err != nil || string(raw) != "[]" {
		t.Fatalf("empty merge must marshal as [], got %q %v", raw, err)
	}
}

func TestMergeSourcesSorted(t *testing.T) {
	items := Merge(goldenResults(t), testOptions())
	for _, it := range items {
		s := sourcesOf(it)
		if !sort.StringsAreSorted(s) {
			t.Fatalf("%s: sources not sorted: %v", it.ID, s)
		}
	}
}

// Review after M4: the flat union of vendor_attributes let the
// alphabetically later engine win the per-engine keys, so a finding
// reported by both engines ended up claiming source="trivy" while
// sources=[grype trivy]. Measured on the golden data: 94 of 115 items
// carried a misleading singular source. The per-engine keys belong in
// the *_by_source maps only.
func TestMergeDropsPerEngineKeysFromTheUnion(t *testing.T) {
	g := mk("grype", "CVE-1", "p", "1", harbor.SevCritical, func(i *harbor.VulnerabilityItem) {
		i.VendorAttributes[AttrSourceID] = "GHSA-xxxx"
		i.VendorAttributes["purl"] = "pkg:golang/p@1"
	})
	tr := mk("trivy", "CVE-1", "p", "1", harbor.SevHigh)
	it := Merge(two(g, tr), testOptions())[0]

	if _, ok := it.VendorAttributes[AttrSource]; ok {
		t.Errorf("singular source must not survive a merge: %v", it.VendorAttributes[AttrSource])
	}
	if _, ok := it.VendorAttributes[AttrSourceID]; ok {
		t.Errorf("singular source_id must not survive a merge: %v", it.VendorAttributes[AttrSourceID])
	}
	if it.VendorAttributes["purl"] != "pkg:golang/p@1" {
		t.Errorf("engine-neutral attributes must still be unioned: %v", it.VendorAttributes["purl"])
	}
	ids, _ := it.VendorAttributes[AttrIDsBySrc].(map[string]string)
	if ids["grype"] != "GHSA-xxxx" {
		t.Errorf("the engine's own id must survive in ids_by_source: %v", ids)
	}
}

func TestMergeGoldenHasNoSingularSource(t *testing.T) {
	for _, it := range Merge(goldenResults(t), testOptions()) {
		if _, ok := it.VendorAttributes[AttrSource]; ok {
			t.Fatalf("%s still carries a singular source: %v", it.ID, it.VendorAttributes[AttrSource])
		}
	}
}

// Review after M4: the prefix was only prepended when a description
// existed, so a finding without one silently lost its provenance in
// Harbor's UI - the one place where the prefix is the only visible
// marker. Every item carries exactly one prefix.
func TestMergePrefixOnEmptyDescription(t *testing.T) {
	g := mk("grype", "CVE-1", "p", "1", harbor.SevHigh)
	tr := mk("trivy", "CVE-1", "p", "1", harbor.SevHigh)
	if got := Merge(two(g, tr), testOptions())[0].Description; got != "(*)" {
		t.Errorf("description = %q, want the bare prefix", got)
	}
	only := Merge([]engine.Result{
		{Engine: "grype", Items: []harbor.VulnerabilityItem{g}},
		{Engine: "trivy", Items: nil},
	}, testOptions())
	if got := only[0].Description; got != "(G)" {
		t.Errorf("single-engine finding without description = %q, want (G)", got)
	}
}

func TestMergeGoldenEveryItemHasExactlyOnePrefix(t *testing.T) {
	items := Merge(goldenResults(t), testOptions())
	counts := map[string]int{}
	for _, it := range items {
		open := strings.Index(it.Description, ")")
		if !strings.HasPrefix(it.Description, "(") || open < 0 {
			t.Fatalf("%s: description carries no prefix: %q", it.ID, it.Description)
		}
		counts[it.Description[:open+1]]++
		if strings.Count(it.Description, "(*)")+strings.Count(it.Description[:open+1], "(G)")+strings.Count(it.Description[:open+1], "(T)") > 1 {
			t.Fatalf("%s: more than one prefix: %q", it.ID, it.Description)
		}
	}
	if counts["(*)"] != 94 || counts["(G)"] != 21 || counts["(T)"] != 0 {
		t.Errorf("prefix distribution = %v, want (*) 94, (G) 21, (T) 0", counts)
	}
	if counts["(*)"]+counts["(G)"]+counts["(T)"] != len(items) {
		t.Errorf("prefixes must account for every item: %v of %d", counts, len(items))
	}
}

func TestMergeProvenancePrefixDisabled(t *testing.T) {
	o := testOptions()
	o.ProvenancePrefix = false
	items := Merge(goldenResults(t), o)
	for _, it := range items {
		// Only the provenance markers must be gone. A description may
		// legitimately start with a parenthesis of its own - one of the
		// golden findings opens with "(*x509.Certificate)".
		for _, marker := range []string{"(*) ", "(G) ", "(T) ", "(GT) ", "(*)", "(G)", "(T)"} {
			if it.Description == strings.TrimSuffix(marker, " ") || strings.HasPrefix(it.Description, marker) {
				t.Fatalf("%s: provenance marker %q must be absent when disabled: %q", it.ID, marker, it.Description)
			}
		}
		if len(sourcesOf(it)) == 0 {
			t.Fatalf("%s: vendor attributes must stay regardless of the prefix", it.ID)
		}
	}
}

// M5: "(*)" means "every engine that actually ran reported this". When
// an engine failed, the remaining engine's findings are complete as far
// as the scan goes, so they carry (*) - not (G).
func TestMergePrefixCountsOnlySuccessfulEngines(t *testing.T) {
	g := mk("grype", "CVE-1", "p", "1", harbor.SevHigh, func(i *harbor.VulnerabilityItem) { i.Description = "d" })
	results := []engine.Result{
		{Engine: "grype", Items: []harbor.VulnerabilityItem{g}},
		{Engine: "trivy", Err: os.ErrDeadlineExceeded},
	}
	it := Merge(results, testOptions())[0]
	if !strings.HasPrefix(it.Description, "(*) ") {
		t.Errorf("description = %q, want the (*) prefix: trivy never ran", it.Description)
	}
	if s := sourcesOf(it); !reflect.DeepEqual(s, []string{"grype"}) {
		t.Errorf("sources = %v, want [grype]", s)
	}
}

// M5: with more than two engines a partial hit shows the sorted
// initials of the engines that reported it.
func TestMergePrefixThreeEngines(t *testing.T) {
	o := testOptions()
	o.Initials = map[string]string{"grype": "G", "trivy": "T", "vex": "V"}
	found := mk("grype", "CVE-1", "p", "1", harbor.SevHigh, func(i *harbor.VulnerabilityItem) { i.Description = "d" })
	alsoFound := mk("trivy", "CVE-1", "p", "1", harbor.SevLow, func(i *harbor.VulnerabilityItem) { i.Description = "d" })
	results := []engine.Result{
		{Engine: "trivy", Items: []harbor.VulnerabilityItem{alsoFound}},
		{Engine: "grype", Items: []harbor.VulnerabilityItem{found}},
		{Engine: "vex", Items: nil}, // ran, found nothing
	}
	it := Merge(results, o)[0]
	if !strings.HasPrefix(it.Description, "(GT) ") {
		t.Errorf("description = %q, want the sorted initials (GT)", it.Description)
	}
}

// M5: an engine whose name shares no initial with the registry falls
// back to its own first letter, so the prefix never comes out empty.
func TestMergePrefixFallsBackToEngineName(t *testing.T) {
	o := NewOptions() // no Initials map at all
	g := mk("grype", "CVE-1", "p", "1", harbor.SevHigh, func(i *harbor.VulnerabilityItem) { i.Description = "d" })
	results := []engine.Result{
		{Engine: "grype", Items: []harbor.VulnerabilityItem{g}},
		{Engine: "trivy", Items: nil},
	}
	it := Merge(results, o)[0]
	if !strings.HasPrefix(it.Description, "(G) ") {
		t.Errorf("description = %q, want (G) derived from the engine name", it.Description)
	}
}

// Trivy reports several release branches as one comma-separated string,
// Grype (since it uses suggestedVersion) a single version. The merge must
// split, trim and deduplicate, and the result must not depend on which
// engine said what or on the order the engines are given in.
func TestMergeFixVersionSplitsAndDeduplicates(t *testing.T) {
	fix := func(v string) func(*harbor.VulnerabilityItem) {
		return func(i *harbor.VulnerabilityItem) { i.FixVersion = v }
	}
	cases := []struct {
		name, grype, trivy, want string
	}{
		{"branch list contains grype's suggestion", "21.0.13.1", "17.0.21.1, 21.0.13.1", "17.0.21.1,21.0.13.1"},
		{"identical single versions", "1.3.1", "1.3.1", "1.3.1"},
		{"disjoint versions", "1.3.1", "2.0.0", "1.3.1,2.0.0"},
		{"stray spaces and empty parts", " 1.2 ", "1.2,, 1.3 ,", "1.2,1.3"},
		{"only one engine has a fix", "", "4.5.6", "4.5.6"},
		{"neither has a fix", "", "", ""},
		{"documented order is byte-wise", "1.9.0", "1.10.0", "1.10.0,1.9.0"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := mk("grype", "CVE-1", "p", "1", harbor.SevHigh, fix(c.grype))
			tr := mk("trivy", "CVE-1", "p", "1", harbor.SevHigh, fix(c.trivy))
			res := two(g, tr)
			got := Merge(res, testOptions())[0].FixVersion
			if got != c.want {
				t.Errorf("fix_version = %q, want %q", got, c.want)
			}
			swapped := Merge([]engine.Result{res[1], res[0]}, testOptions())[0].FixVersion
			if swapped != got {
				t.Errorf("engine order changed the result: %q vs %q", swapped, got)
			}
		})
	}
}

// On the golden data: no merged fix_version repeats a version, and every
// version Grype suggests is one of the versions Trivy lists for the same
// finding, so the union adds nothing twice. Since Grype's suggestedVersion
// is used, fix_by_source[grype] names the branch the installed package is
// on: stdlib 1.26.2 is told 1.26.3, not the older branch's 1.25.10.
func TestMergeGoldenFixVersions(t *testing.T) {
	items := Merge(goldenResults(t), testOptions())
	var checked int
	for _, it := range items {
		parts := strings.Split(it.FixVersion, ",")
		seen := map[string]bool{}
		for _, p := range parts {
			if p != "" && seen[p] {
				t.Errorf("%s %s: fix_version %q repeats %q", it.ID, it.Pkg, it.FixVersion, p)
			}
			seen[p] = true
		}
		by, _ := it.VendorAttributes[AttrFixBySrc].(map[string]string)
		if by["grype"] == "" || by["trivy"] == "" {
			continue
		}
		checked++
		trivyList := map[string]bool{}
		for _, p := range strings.Split(by["trivy"], ",") {
			trivyList[strings.TrimSpace(p)] = true
		}
		if !trivyList[by["grype"]] {
			t.Errorf("%s %s: grype suggests %q, trivy lists %q", it.ID, it.Pkg, by["grype"], by["trivy"])
		}
	}
	if checked == 0 {
		t.Fatal("no finding carries a fix from both engines; the check proved nothing")
	}
	for _, c := range []struct{ id, pkg, version, merged, grype string }{
		{"CVE-2026-33811", "stdlib", "1.26.2", "1.25.10,1.26.3", "1.26.3"},
		{"CVE-2026-33818", "stdlib", "1.26.2", "1.25.13,1.26.6,1.27.0-rc.3", "1.26.6"},
		{"CVE-2026-39817", "stdlib", "1.26.2", "1.26.3", "1.26.3"}, // grype only; was 1.25.10
		{"CVE-2026-41178", "go.opentelemetry.io/otel", "1.43.0", "1.44.0", "1.44.0"},
	} {
		var found bool
		for _, it := range items {
			if it.ID != c.id || it.Pkg != c.pkg || it.Version != c.version {
				continue
			}
			found = true
			by, _ := it.VendorAttributes[AttrFixBySrc].(map[string]string)
			if it.FixVersion != c.merged || by["grype"] != c.grype {
				t.Errorf("%s: fix_version %q (want %q), fix_by_source[grype] %q (want %q)",
					c.id, it.FixVersion, c.merged, by["grype"], c.grype)
			}
		}
		if !found {
			t.Errorf("%s %s %s not in the merged report", c.id, c.pkg, c.version)
		}
	}
}

// Grype writes cwes as {cve, cwe, source, type}; the model used to decode
// a field named "id" and every Grype-side CWE was lost, so the merged
// cwe_ids were Trivy's alone. Measured on the golden data: 88 of 115
// merged findings carried a CWE then, 107 now.
func TestMergeGoldenCWEIDsIncludeGrype(t *testing.T) {
	res := goldenResults(t)
	items := Merge(res, testOptions())
	withCWE := 0
	for _, it := range items {
		if len(it.CweIDs) > 0 {
			withCWE++
		}
		if !sort.StringsAreSorted(it.CweIDs) {
			t.Errorf("%s: cwe_ids not sorted: %v", it.ID, it.CweIDs)
		}
	}
	if withCWE != 107 {
		t.Errorf("findings with cwe_ids = %d, want 107 (88 before Grype's CWEs were decoded)", withCWE)
	}
	// every CWE either engine reported survives the merge
	merged := map[Key]map[string]bool{}
	for _, it := range items {
		set := map[string]bool{}
		for _, c := range it.CweIDs {
			set[c] = true
		}
		merged[KeyOf(it, testOptions())] = set
	}
	for _, r := range res {
		for _, it := range r.Items {
			for _, c := range it.CweIDs {
				if !merged[KeyOf(it, testOptions())][c] {
					t.Errorf("%s %s (%s): %s lost in the merge", it.ID, it.Pkg, r.Engine, c)
				}
			}
		}
	}
	// the finding that named the gap: only Grype knows CWE-288 for it
	for _, it := range items {
		if it.ID == "CVE-2026-34040" && it.Pkg == "github.com/docker/docker" {
			if strings.Join(it.CweIDs, ",") != "CWE-288" {
				t.Errorf("CVE-2026-34040: cwe_ids = %v, want [CWE-288]", it.CweIDs)
			}
		}
	}
}

// ── vendor_attributes.CVSS ───────────────────────────────────────────

func f64(x float64) *float64 { return &x }

func withCVSS(m harbor.VendorCVSSMap) func(*harbor.VulnerabilityItem) {
	return func(i *harbor.VulnerabilityItem) { i.VendorAttributes[harbor.AttrCVSS] = m }
}

func cvssOf(t *testing.T, it harbor.VulnerabilityItem) harbor.VendorCVSSMap {
	t.Helper()
	m, ok := it.VendorAttributes[harbor.AttrCVSS].(harbor.VendorCVSSMap)
	if !ok {
		t.Fatalf("%s: vendor_attributes.CVSS = %#v", it.ID, it.VendorAttributes[harbor.AttrCVSS])
	}
	return m
}

// Both engines now write vendor_attributes.CVSS. In the flat union of
// vendor attributes the later engine's map would have replaced the
// earlier one's; the merged item carries one map holding every scoring
// source either engine knows.
func TestMergeVendorCVSSUnionPerSource(t *testing.T) {
	g := mk("grype", "CVE-1", "p", "1", harbor.SevHigh, withCVSS(harbor.VendorCVSSMap{
		"nvd":  {V3Score: f64(9.8), V3Vector: "g-nvd"},
		"ghsa": {V3Score: f64(7.0), V3Vector: "g-ghsa"},
	}))
	tr := mk("trivy", "CVE-1", "p", "1", harbor.SevHigh, withCVSS(harbor.VendorCVSSMap{
		"nvd":    {V3Score: f64(9.1), V3Vector: "t-nvd", V2Score: f64(7.5), V2Vector: "t-nvd-2"},
		"redhat": {V3Score: f64(7.5), V3Vector: "t-rh"},
	}))
	it := Merge(two(g, tr), testOptions())[0]
	got := cvssOf(t, it)
	if len(got) != 3 {
		t.Fatalf("want the union nvd, ghsa, redhat: %v", got)
	}
	if e := got["nvd"]; *e.V3Score != 9.8 || e.V3Vector != "g-nvd" || e.V2Score != nil {
		t.Errorf("same source: the higher V3Score wins as a whole entry (grype 9.8): %+v", e)
	}
	if got["ghsa"].V3Vector != "g-ghsa" || got["redhat"].V3Vector != "t-rh" {
		t.Errorf("sources known to one engine only must survive: %v", got)
	}
	// one key, one map: nothing nested twice
	raw, _ := json.Marshal(it.VendorAttributes)
	if strings.Count(string(raw), `"CVSS"`) != 1 {
		t.Errorf("CVSS must appear exactly once: %s", raw)
	}
	// Harbor renders "key: value.V3Score" for every key
	var holder struct {
		CVSS map[string]map[string]any `json:"CVSS"`
	}
	if err := json.Unmarshal(raw, &holder); err != nil || holder.CVSS["redhat"]["V3Score"] != 7.5 {
		t.Errorf("portal read failed: %v %s", err, raw)
	}
}

func TestMergeVendorCVSSTieBreaks(t *testing.T) {
	entry := func(v3, v2 float64, tag string) harbor.VendorCVSS {
		e := harbor.VendorCVSS{V3Vector: tag}
		if v3 > 0 {
			e.V3Score = f64(v3)
		}
		if v2 > 0 {
			e.V2Score = f64(v2)
		}
		return e
	}
	for name, c := range map[string]struct {
		g, tr harbor.VendorCVSS
		want  string
	}{
		"higher v3 from trivy":         {entry(7, 0, "g"), entry(8, 0, "t"), "t"},
		"higher v3 from grype":         {entry(8, 0, "g"), entry(7, 0, "t"), "g"},
		"v3 tie: higher v2":            {entry(8, 4, "g"), entry(8, 6, "t"), "t"},
		"v3 tie, v2 tie: engine order": {entry(8, 5, "g"), entry(8, 5, "t"), "g"},
		"a v3 beats none":              {entry(0, 9, "g"), entry(1, 0, "t"), "t"},
		"both without v3: higher v2":   {entry(0, 3, "g"), entry(0, 4, "t"), "t"},
	} {
		g := mk("grype", "CVE-1", "p", "1", harbor.SevHigh, withCVSS(harbor.VendorCVSSMap{"nvd": c.g}))
		tr := mk("trivy", "CVE-1", "p", "1", harbor.SevHigh, withCVSS(harbor.VendorCVSSMap{"nvd": c.tr}))
		res := two(g, tr)
		got := cvssOf(t, Merge(res, testOptions())[0])["nvd"]
		if got.V3Vector != c.want {
			t.Errorf("%s: kept %q, want %q", name, got.V3Vector, c.want)
		}
		// the engine order in the input slice must not matter
		got = cvssOf(t, Merge([]engine.Result{res[1], res[0]}, testOptions())[0])["nvd"]
		if got.V3Vector != c.want {
			t.Errorf("%s (swapped input): kept %q, want %q", name, got.V3Vector, c.want)
		}
	}
}

func TestMergeVendorCVSSOneEngineOnly(t *testing.T) {
	m := harbor.VendorCVSSMap{"nvd": {V3Score: f64(5), V3Vector: "x"}}
	// only the later engine in sorted order has it: it must not be lost
	tr := mk("trivy", "CVE-1", "p", "1", harbor.SevHigh, withCVSS(m))
	g := mk("grype", "CVE-1", "p", "1", harbor.SevHigh)
	if got := cvssOf(t, Merge(two(g, tr), testOptions())[0]); got["nvd"].V3Vector != "x" {
		t.Errorf("trivy-only CVSS lost: %v", got)
	}
	// only the earlier engine has it: the later engine's absence must not erase it
	g2 := mk("grype", "CVE-2", "p", "1", harbor.SevHigh, withCVSS(m))
	tr2 := mk("trivy", "CVE-2", "p", "1", harbor.SevHigh)
	if got := cvssOf(t, Merge(two(g2, tr2), testOptions())[0]); got["nvd"].V3Vector != "x" {
		t.Errorf("grype-only CVSS lost: %v", got)
	}
	// neither has one: no attribute
	n := Merge(two(mk("grype", "CVE-3", "p", "1", harbor.SevLow), mk("trivy", "CVE-3", "p", "1", harbor.SevLow)), testOptions())[0]
	if _, has := n.VendorAttributes[harbor.AttrCVSS]; has {
		t.Errorf("no scores anywhere: no attribute, got %v", n.VendorAttributes[harbor.AttrCVSS])
	}
}

// A third-party driver may build the attribute as plain maps, and a
// report that went through JSON comes back as map[string]any.
func TestMergeVendorCVSSAcceptsGenericMaps(t *testing.T) {
	generic := map[string]any{
		"nvd":    map[string]any{"V3Score": 6.0, "V3Vector": "gen"},
		"skip":   map[string]any{"V3Vector": "no score at all"},
		"broken": "not a map",
	}
	g := mk("grype", "CVE-1", "p", "1", harbor.SevHigh, func(i *harbor.VulnerabilityItem) { i.VendorAttributes[harbor.AttrCVSS] = generic })
	tr := mk("trivy", "CVE-1", "p", "1", harbor.SevHigh, withCVSS(harbor.VendorCVSSMap{"redhat": {V3Score: f64(5), V3Vector: "t"}}))
	got := cvssOf(t, Merge(two(g, tr), testOptions())[0])
	if len(got) != 2 || got["nvd"].V3Vector != "gen" || got["redhat"].V3Vector != "t" {
		t.Errorf("merged = %v", got)
	}
}

func TestMergeVendorCVSSDoesNotAliasInput(t *testing.T) {
	in := harbor.VendorCVSSMap{"nvd": {V3Score: f64(5), V3Vector: "x"}}
	g := mk("grype", "CVE-1", "p", "1", harbor.SevHigh, withCVSS(in))
	out := Merge([]engine.Result{{Engine: "grype", Items: []harbor.VulnerabilityItem{g}}}, testOptions())[0]
	*cvssOf(t, out)["nvd"].V3Score = 99
	if *in["nvd"].V3Score != 5 {
		t.Error("merging must not hand out the driver's score pointers")
	}
}

// On the golden data (two real reports, 115 findings): every source key
// of either engine is in the merged map, each key holds the better of the
// two engines' entries, and the attribute appears once per item. Neither
// engine wrote the attribute before; now 111 of the 115 merged findings
// carry it (the other four are unscored in both reports).
func TestMergeGoldenVendorCVSS(t *testing.T) {
	res := goldenResults(t)
	items := Merge(res, testOptions())
	opts := testOptions()
	perKey := map[Key]map[string]harbor.VendorCVSS{} // best entry per source key, by hand
	keysOf := map[Key]map[string]bool{}
	for _, r := range res { // engines sorted: grype, trivy
		for _, it := range r.Items {
			k := KeyOf(it, opts)
			if perKey[k] == nil {
				perKey[k], keysOf[k] = map[string]harbor.VendorCVSS{}, map[string]bool{}
			}
			for src, e := range harbor.ParseVendorCVSS(it.VendorAttributes[harbor.AttrCVSS]) {
				keysOf[k][src] = true
				if cur, ok := perKey[k][src]; !ok || betterCVSS(e, cur) {
					perKey[k][src] = e
				}
			}
		}
	}
	var with int
	for _, it := range items {
		want := perKey[KeyOf(it, opts)]
		raw, present := it.VendorAttributes[harbor.AttrCVSS]
		if len(want) == 0 {
			if present {
				t.Errorf("%s %s: attribute without any source score: %v", it.ID, it.Pkg, raw)
			}
			continue
		}
		with++
		got := cvssOf(t, it)
		if len(got) != len(want) {
			t.Errorf("%s %s: sources %d, want %d", it.ID, it.Pkg, len(got), len(want))
		}
		for src, e := range want {
			if !reflect.DeepEqual(got[src], e) {
				t.Errorf("%s %s [%s]: %+v, want %+v", it.ID, it.Pkg, src, got[src], e)
			}
		}
	}
	if with != 111 {
		t.Errorf("findings with vendor_attributes.CVSS = %d, want 111", with)
	}
	// both engines contribute source names: Trivy's nvd/redhat/ghsa/bitnami and Grype's
	seen := map[string]bool{}
	for _, it := range items {
		for src := range cvssOf0(it) {
			seen[src] = true
		}
	}
	for _, src := range []string{"nvd", "redhat", "ghsa", "bitnami"} {
		if !seen[src] {
			t.Errorf("source %q missing from the golden report", src)
		}
	}
}

func cvssOf0(it harbor.VulnerabilityItem) harbor.VendorCVSSMap {
	m, _ := it.VendorAttributes[harbor.AttrCVSS].(harbor.VendorCVSSMap)
	return m
}
