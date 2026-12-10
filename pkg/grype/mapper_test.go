package grype

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
)

func loadFixture(t *testing.T) *Document {
	t.Helper()
	raw, err := os.ReadFile("testdata/grype-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("fixture must parse: %v", err)
	}
	if len(doc.Matches) != 4 {
		t.Fatalf("fixture sanity: want 4 matches, got %d", len(doc.Matches))
	}
	return &doc
}

var testArtifact = harbor.Artifact{Repository: "lib/app", Digest: "sha256:0000", Tag: "1.0", MimeType: harbor.MimeTypeOCIArtifact}

func newTestMapper() *Mapper {
	m := NewMapper(harbor.Scanner{Name: "Grype", Vendor: "Anchore", Version: "0.112.0"})
	m.Now = func() time.Time { return time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC) }
	return m
}

func mustMap(t *testing.T, m *Mapper, doc *Document) *harbor.ScanReport {
	t.Helper()
	rep := m.Map(doc, testArtifact)
	if rep == nil {
		t.Fatal("Map returned nil")
	}
	return rep
}

func findItem(t *testing.T, rep *harbor.ScanReport, id string) harbor.VulnerabilityItem {
	t.Helper()
	for _, v := range rep.Vulnerabilities {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("item %s not in report (have %v)", id, ids(rep))
	return harbor.VulnerabilityItem{}
}

func ids(rep *harbor.ScanReport) []string {
	out := []string{}
	for _, v := range rep.Vulnerabilities {
		out = append(out, v.ID)
	}
	return out
}

func TestMapSeverity(t *testing.T) {
	cases := map[string]harbor.Severity{
		"Critical": harbor.SevCritical, "critical": harbor.SevCritical,
		"High": harbor.SevHigh, "Medium": harbor.SevMedium, "Low": harbor.SevLow,
		"Negligible": harbor.SevNegligible, "Unknown": harbor.SevUnknown,
		"": harbor.SevUnknown, "bogus": harbor.SevUnknown,
	}
	for in, want := range cases {
		if got := MapSeverity(in); got != want {
			t.Errorf("MapSeverity(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestMapEnvelope(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadFixture(t))
	if rep.Artifact != testArtifact {
		t.Errorf("artifact must be echoed, got %+v", rep.Artifact)
	}
	if rep.Scanner.Name != "Grype" || rep.Scanner.Version != "0.112.0" {
		t.Errorf("scanner info wrong: %+v", rep.Scanner)
	}
	if !rep.GeneratedAt.Equal(time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("generated_at must come from Now(), got %v", rep.GeneratedAt)
	}
	if rep.Severity != harbor.SevCritical {
		t.Errorf("report severity must be the max (Critical), got %s", rep.Severity)
	}
}

func TestMapDeduplicatesAndCounts(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadFixture(t))
	if len(rep.Vulnerabilities) != 3 {
		t.Fatalf("want 3 items (duplicate zlib merged), got %d: %v", len(rep.Vulnerabilities), ids(rep))
	}
	z := findItem(t, rep, "CVE-2023-45853")
	// links: dataSource first, then urls, deduplicated across both matches
	wantLinks := []string{
		"https://nvd.nist.gov/vuln/detail/CVE-2023-45853",
		"https://github.com/madler/zlib/pull/843",
	}
	if len(z.Links) != len(wantLinks) {
		t.Fatalf("zlib links = %v, want %v", z.Links, wantLinks)
	}
	for i := range wantLinks {
		if z.Links[i] != wantLinks[i] {
			t.Fatalf("zlib links = %v, want %v", z.Links, wantLinks)
		}
	}
	if z.Layer == nil || z.Layer.Digest != "sha256:aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111" {
		t.Errorf("first match's layer must win, got %+v", z.Layer)
	}
}

func TestMapFieldsCritical(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadFixture(t))
	z := findItem(t, rep, "CVE-2023-45853")
	if z.Pkg != "zlib" || z.Version != "1.2.13-r1" {
		t.Errorf("package/version wrong: %s %s", z.Pkg, z.Version)
	}
	if z.FixVersion != "1.3.1" {
		t.Errorf("fix_version = %q, want 1.3.1", z.FixVersion)
	}
	if z.Severity != harbor.SevCritical {
		t.Errorf("severity = %s", z.Severity)
	}
	if z.Description == "" {
		t.Errorf("description must be copied")
	}
	if z.PreferredCVSS == nil || z.PreferredCVSS.ScoreV3 == nil || *z.PreferredCVSS.ScoreV3 != 9.8 {
		t.Fatalf("preferred_cvss.score_v3 = %+v, want 9.8", z.PreferredCVSS)
	}
	if z.PreferredCVSS.VectorV3 != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("vector_v3 = %q", z.PreferredCVSS.VectorV3)
	}
	if z.PreferredCVSS.ScoreV2 == nil || *z.PreferredCVSS.ScoreV2 != 7.5 || z.PreferredCVSS.VectorV2 != "AV:N/AC:L/Au:N/C:P/I:P/A:P" {
		t.Errorf("cvss v2 = %+v", z.PreferredCVSS)
	}
	if len(z.CweIDs) != 1 || z.CweIDs[0] != "CWE-190" {
		t.Errorf("cwe_ids = %v", z.CweIDs)
	}
	if z.VendorAttributes[AttrPURL] != "pkg:apk/alpine/zlib@1.2.13-r1?arch=x86_64&distro=alpine-3.18" {
		t.Errorf("vendor purl = %v", z.VendorAttributes[AttrPURL])
	}
	if z.VendorAttributes[AttrNamespace] != "nvd:cpe" || z.VendorAttributes[AttrMatcher] != "apk-matcher" {
		t.Errorf("vendor attrs = %v", z.VendorAttributes)
	}
	if z.VendorAttributes[AttrFixState] != "fixed" {
		t.Errorf("fix_state = %v", z.VendorAttributes[AttrFixState])
	}
}

func TestMapPrefersCVEOverGHSA(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadFixture(t))
	g := findItem(t, rep, "CVE-2024-24790")
	if g.Pkg != "stdlib" || g.Version != "go1.21.5" {
		t.Errorf("package wrong: %+v", g)
	}
	if g.VendorAttributes[AttrGrypeID] != "GHSA-8jgm-h7xq-8rr6" {
		t.Errorf("original GHSA id must be kept in vendor_attributes, got %v", g.VendorAttributes)
	}
	// severity stays the one Grype assigned to the match, not the related CVE's
	if g.Severity != harbor.SevHigh {
		t.Errorf("severity = %s, want High", g.Severity)
	}
	if g.FixVersion != "" {
		t.Errorf("not-fixed must give empty fix_version, got %q", g.FixVersion)
	}
	// links carry both the GHSA and the CVE sources
	has := func(s string) bool {
		for _, l := range g.Links {
			if l == s {
				return true
			}
		}
		return false
	}
	if !has("https://github.com/advisories/GHSA-8jgm-h7xq-8rr6") || !has("https://nvd.nist.gov/vuln/detail/CVE-2024-24790") {
		t.Errorf("links = %v", g.Links)
	}
	// the match carries no CVSS of its own; the related record with the
	// reported ID (CVE-2024-24790, nvd:cpe) does
	if g.PreferredCVSS == nil || g.PreferredCVSS.ScoreV3 == nil || *g.PreferredCVSS.ScoreV3 != 9.8 {
		t.Errorf("preferred_cvss must come from the related CVE record: %+v", g.PreferredCVSS)
	}
}

func TestMapPreferCVEDisabled(t *testing.T) {
	m := newTestMapper()
	m.Options.PreferCVE = false
	rep := mustMap(t, m, loadFixture(t))
	g := findItem(t, rep, "GHSA-8jgm-h7xq-8rr6")
	if _, ok := g.VendorAttributes[AttrGrypeID]; ok {
		t.Errorf("grype_id must not be set when the id is unchanged")
	}
}

func TestMapNegligibleAndEmpty(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadFixture(t))
	n := findItem(t, rep, "CVE-2022-1234")
	if n.Severity != harbor.SevNegligible {
		t.Errorf("severity = %s, want Negligible", n.Severity)
	}
	if n.Links == nil || len(n.Links) != 1 || n.Links[0] != "https://security-tracker.debian.org/tracker/CVE-2022-1234" {
		t.Errorf("links must be non-nil and contain dataSource, got %v", n.Links)
	}
	if n.PreferredCVSS != nil || len(n.CweIDs) != 0 {
		t.Errorf("no cvss/cwe expected: %+v %v", n.PreferredCVSS, n.CweIDs)
	}
}

func TestMapOrdering(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadFixture(t))
	want := []string{"CVE-2023-45853", "CVE-2024-24790", "CVE-2022-1234"}
	got := ids(rep)
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order = %v, want %v (severity desc, id asc)", got, want)
		}
	}
}

func TestMapEmptyDocument(t *testing.T) {
	rep := newTestMapper().Map(&Document{}, testArtifact)
	if rep == nil || rep.Vulnerabilities == nil || len(rep.Vulnerabilities) != 0 {
		t.Fatalf("empty doc must give empty non-nil slice, got %+v", rep)
	}
	if rep.Severity != harbor.SevUnknown {
		t.Errorf("empty report severity = %s, want Unknown", rep.Severity)
	}
	raw, _ := json.Marshal(rep)
	if string(raw) == "" || !json.Valid(raw) {
		t.Fatal("report must marshal")
	}
}

// Regression (review after WP2): the first CVSS 3.x and the first CVSS
// 2.x entry must win, and a v2-only entry must never land in the v3 slot.
func TestPreferredCVSSFirstOfEachVersion(t *testing.T) {
	doc := &Document{Matches: []Match{{
		Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{
			ID: "CVE-2020-0001", Severity: "High",
			Cvss: []Cvss{
				{Version: "2.0", Vector: "v2-first", Metrics: CvssMetrics{BaseScore: 5.0}},
				{Version: "3.1", Vector: "v3-first", Metrics: CvssMetrics{BaseScore: 8.1}},
				{Version: "3.0", Vector: "v3-second", Metrics: CvssMetrics{BaseScore: 9.9}},
				{Version: "2.0", Vector: "v2-second", Metrics: CvssMetrics{BaseScore: 6.0}},
			},
		}},
		Artifact: Package{Name: "p", Version: "1"},
	}, {
		Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{
			ID: "CVE-2020-0002", Severity: "Low",
			Cvss: []Cvss{{Version: "2.0", Vector: "only-v2", Metrics: CvssMetrics{BaseScore: 4.4}}},
		}},
		Artifact: Package{Name: "q", Version: "1"},
	}}}
	rep := mustMap(t, newTestMapper(), doc)
	a := findItem(t, rep, "CVE-2020-0001")
	if a.PreferredCVSS == nil || a.PreferredCVSS.VectorV3 != "v3-first" || *a.PreferredCVSS.ScoreV3 != 8.1 {
		t.Errorf("first v3 must win: %+v", a.PreferredCVSS)
	}
	if a.PreferredCVSS.VectorV2 != "v2-first" || *a.PreferredCVSS.ScoreV2 != 5.0 {
		t.Errorf("first v2 must win: %+v", a.PreferredCVSS)
	}
	b := findItem(t, rep, "CVE-2020-0002")
	if b.PreferredCVSS == nil || b.PreferredCVSS.ScoreV3 != nil || b.PreferredCVSS.VectorV2 != "only-v2" {
		t.Errorf("v2-only entry must fill the v2 slot only: %+v", b.PreferredCVSS)
	}
}

// Grype lists fix.versions ascending, so for a package with several
// release branches versions[0] is the oldest branch's fix. Grype itself
// names the right one since v0.89: matchDetails[].fix.suggestedVersion,
// the smallest fix above the installed version, computed with its own
// per-ecosystem comparator.
func TestFixVersionTable(t *testing.T) {
	sug := func(v string) MatchDetails { return MatchDetails{Fix: &FixDetails{SuggestedVersion: v}} }
	cases := []struct {
		name     string
		versions []string
		details  []MatchDetails
		want     string
	}{
		{
			// real shape: an openjdk 21 package must not be told to move to the Java 17 fix
			name:     "multi-branch, suggestion picks the matching branch",
			versions: []string{"17.0.21.1", "21.0.13.1"},
			details:  []MatchDetails{sug("21.0.13.1")},
			want:     "21.0.13.1",
		},
		{
			name:     "go stdlib 1.26.2: oldest listed fix 1.25.10 is below the installed version",
			versions: []string{"1.25.10", "1.26.3"},
			details:  []MatchDetails{sug("1.26.3")},
			want:     "1.26.3",
		},
		{
			name:     "no suggestion: falls back to the first listed version",
			versions: []string{"1.3.1", "2.0.0"},
			details:  []MatchDetails{{Matcher: "apk-matcher"}},
			want:     "1.3.1",
		},
		{
			name:     "no matchDetails at all: falls back",
			versions: []string{"1.3.1"},
			want:     "1.3.1",
		},
		{
			name:     "empty and blank suggestions count as none",
			versions: []string{"4.5.6"},
			details:  []MatchDetails{sug(""), sug("  ")},
			want:     "4.5.6",
		},
		{
			name:     "first non-empty suggestion across matchDetails wins, in order",
			versions: []string{"1.0.0"},
			details:  []MatchDetails{{Matcher: "x"}, sug("2.0.0"), sug("3.0.0")},
			want:     "2.0.0",
		},
		{
			name:     "suggestion without any fix.versions is still reported",
			versions: nil,
			details:  []MatchDetails{sug("7.1")},
			want:     "7.1",
		},
		{
			name: "no fix at all",
			want: "",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := &Document{Matches: []Match{{
				Vulnerability: Vulnerability{
					VulnerabilityMetadata: VulnerabilityMetadata{ID: "CVE-2026-0100", Severity: "High"},
					Fix:                   Fix{Versions: c.versions},
				},
				MatchDetails: c.details,
				Artifact:     Package{Name: "p", Version: "1"},
			}}}
			if got := mustMap(t, newTestMapper(), doc).Vulnerabilities[0].FixVersion; got != c.want {
				t.Errorf("fix_version = %q, want %q", got, c.want)
			}
		})
	}
}

// Two matches for the same finding fold into one item. A suggestion that
// only the later duplicate carries must not be lost behind the first
// duplicate's fix.versions fallback; an earlier suggestion is never
// replaced by a later one.
func TestFixVersionAcrossDuplicateMatches(t *testing.T) {
	mk := func(id string, versions []string, suggestion string) Match {
		m := Match{
			Vulnerability: Vulnerability{
				VulnerabilityMetadata: VulnerabilityMetadata{ID: id, Severity: "High"},
				Fix:                   Fix{Versions: versions},
			},
			Artifact: Package{Name: "stdlib", Version: "go1.26.2"},
		}
		if suggestion != "" {
			m.MatchDetails = []MatchDetails{{Fix: &FixDetails{SuggestedVersion: suggestion}}}
		}
		return m
	}
	doc := &Document{Matches: []Match{
		mk("CVE-2026-1", []string{"1.25.10", "1.26.3"}, ""),
		mk("CVE-2026-1", []string{"1.25.10", "1.26.3"}, "1.26.3"),
		mk("CVE-2026-2", []string{"1.25.10", "1.26.3"}, "1.26.3"),
		mk("CVE-2026-2", []string{"1.25.10", "1.26.3"}, "1.27.0"),
	}}
	rep := mustMap(t, newTestMapper(), doc)
	if got := findItem(t, rep, "CVE-2026-1").FixVersion; got != "1.26.3" {
		t.Errorf("later duplicate's suggestion must replace the fallback, got %q", got)
	}
	if got := findItem(t, rep, "CVE-2026-2").FixVersion; got != "1.26.3" {
		t.Errorf("an existing suggestion must stay, got %q", got)
	}
}

func loadDistroFixture(t *testing.T) *Document {
	t.Helper()
	raw, err := os.ReadFile("testdata/grype-distro.json") // excerpt of real Grype output
	if err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return &doc
}

// Real Grype output (v0.101+) writes cwes as {cve, cwe, source, type}.
// Decoding "id" instead of "cwe" left every item without CWE IDs.
func TestMapCWEIDsFromRealOutput(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadDistroFixture(t))
	for id, want := range map[string]string{"CVE-2026-4738": "CWE-119", "CVE-2026-121758": "CWE-126"} {
		if got := findItem(t, rep, id).CweIDs; len(got) != 1 || got[0] != want {
			t.Errorf("%s: cwe_ids = %q, want [%s]", id, got, want)
		}
	}
	if got := findItem(t, rep, "CVE-2026-107364").CweIDs; len(got) != 0 {
		t.Errorf("no cwes in the record: cwe_ids = %q, want empty", got)
	}
}

func TestDecodeCWEObject(t *testing.T) {
	var c CWE
	raw := `{"cve":"CVE-2026-1","cwe":"CWE-79","source":"nvd@nist.gov","type":"Primary"}`
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	if c.ID != "CWE-79" || c.CVE != "CVE-2026-1" || c.Source != "nvd@nist.gov" || c.Type != "Primary" {
		t.Errorf("decoded %+v", c)
	}
}

func TestMapSampleCWE(t *testing.T) {
	z := findItem(t, mustMap(t, newTestMapper(), loadFixture(t)), "CVE-2023-45853")
	if len(z.CweIDs) != 1 || z.CweIDs[0] != "CWE-190" {
		t.Errorf("cwe_ids = %v", z.CweIDs)
	}
}

func TestCWEIDsDropEmptyAndDeduplicate(t *testing.T) {
	for name, tc := range map[string]struct {
		in   []CWE
		want []string
	}{
		"nil":                  {nil, []string{}},
		"all empty":            {[]CWE{{ID: ""}, {ID: "  "}}, []string{}},
		"empty dropped":        {[]CWE{{ID: ""}, {ID: "CWE-79"}, {ID: ""}}, []string{"CWE-79"}},
		"repeats from sources": {[]CWE{{ID: "CWE-79", Source: "nvd@nist.gov"}, {ID: "CWE-79", Source: "security@ubuntu.com"}, {ID: "CWE-20"}}, []string{"CWE-79", "CWE-20"}},
		"first-seen order":     {[]CWE{{ID: "CWE-770"}, {ID: "CWE-20"}, {ID: "CWE-770"}, {ID: "CWE-1"}}, []string{"CWE-770", "CWE-20", "CWE-1"}},
	} {
		got := cweIDs(tc.in)
		if got == nil || len(got) != len(tc.want) {
			t.Errorf("%s: cweIDs = %#v, want %#v", name, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s: cweIDs = %#v, want %#v", name, got, tc.want)
				break
			}
		}
	}
}
