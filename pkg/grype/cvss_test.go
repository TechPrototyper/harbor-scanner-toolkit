package grype

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
)

func score(version, vector string, base float64, source string) Cvss {
	return Cvss{Source: source, Version: version, Vector: vector, Metrics: CvssMetrics{BaseScore: base}}
}

func rel(id, ns string, desc string, cvss ...Cvss) VulnerabilityMetadata {
	return VulnerabilityMetadata{ID: id, Namespace: ns, Description: desc, Cvss: cvss}
}

// matchOf builds a one-match document and maps it.
func mapMatch(t *testing.T, mutate func(*Mapper), own VulnerabilityMetadata, related ...VulnerabilityMetadata) harbor.VulnerabilityItem {
	t.Helper()
	m := newTestMapper()
	if mutate != nil {
		mutate(m)
	}
	doc := &Document{Matches: []Match{{
		Vulnerability:          Vulnerability{VulnerabilityMetadata: own},
		RelatedVulnerabilities: related,
		Artifact:               Package{Name: "pkg", Version: "1"},
	}}}
	return mustMap(t, m, doc).Vulnerabilities[0]
}

func v3(t *testing.T, it harbor.VulnerabilityItem) float64 {
	t.Helper()
	if it.PreferredCVSS == nil || it.PreferredCVSS.ScoreV3 == nil {
		t.Fatalf("%s: no v3 score: %+v", it.ID, it.PreferredCVSS)
	}
	return *it.PreferredCVSS.ScoreV3
}

func cvssAttr(t *testing.T, it harbor.VulnerabilityItem) harbor.VendorCVSSMap {
	t.Helper()
	m, ok := it.VendorAttributes[AttrCVSS].(harbor.VendorCVSSMap)
	if !ok {
		t.Fatalf("%s: vendor_attributes[CVSS] = %#v", it.ID, it.VendorAttributes[AttrCVSS])
	}
	return m
}

func TestCVSSSourceKey(t *testing.T) {
	for _, c := range []struct{ source, ns, want string }{
		// NVD, however it is spelled
		{"nvd@nist.gov", "nvd:cpe", "nvd"},
		{"NVD@nist.gov", "", "nvd"},
		{"nvd", "ubuntu:distro:ubuntu:26.04", "nvd"},
		// a non-empty source keeps its name, whatever the namespace says
		{"secalert_us@oracle.com", "nvd:cpe", "secalert_us@oracle.com"},
		{"security-advisories@github.com", "nvd:cpe", "security-advisories@github.com"},
		{"134c704f-9b21-4f2e-91b3-4a467353bcc0", "nvd:cpe", "134c704f-9b21-4f2e-91b3-4a467353bcc0"},
		{"cna@a.example", "", "cna@a.example"},
		{"cna@b.example", "", "cna@b.example"},
		// an empty source is never NVD by default: the record's namespace names it
		{"", "nvd:cpe", "nvd"},
		{"", "github:language:go", "ghsa"},
		{"", "github:language:java", "ghsa"},
		{"", "ubuntu:distro:ubuntu:26.04", "ubuntu"},
		{"", "debian:distro:debian:12", "debian"},
		{"", "alpine:distro:alpine:3.24", "alpine"},
		{"", "rhel:distro:redhat:9", "redhat"},
		{"", "redhat:distro:redhat:9", "redhat"},
		{"", "sles:distro:sles:15.5", "sles"},
		{"", "Ubuntu:distro:ubuntu:22.04", "ubuntu"},
		// anything else, or nothing, is grype
		{"", "govulndb:language:go", "grype"},
		{"", "unknown", "grype"},
		{"", "", "grype"},
		{"  ", "", "grype"},
	} {
		if got := cvssSourceKey(c.source, c.ns); got != c.want {
			t.Errorf("cvssSourceKey(%q, %q) = %q, want %q", c.source, c.ns, got, c.want)
		}
	}
}

// Harbor's portal iterates every key of vendor_attributes.CVSS and prints
// "key: value.V3Score". The JSON must therefore have exactly this shape,
// with absent fields omitted.
func TestVendorCVSSShapeForHarbor(t *testing.T) {
	it := mapMatch(t, nil, VulnerabilityMetadata{
		ID: "CVE-2026-1", Severity: "High", Namespace: "nvd:cpe",
		Cvss: []Cvss{
			score("3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "nvd@nist.gov"),
			score("2.0", "AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5, "nvd@nist.gov"),
			score("3.1", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, "secalert_us@oracle.com"),
			score("4.0", "CVSS:4.0/AV:N", 9.3, "nvd@nist.gov"), // no Harbor field: left out
		},
	})
	raw, err := json.Marshal(it.VendorAttributes[AttrCVSS])
	if err != nil {
		t.Fatal(err)
	}
	want := `{"nvd":{"V3Score":9.8,"V3Vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","V2Score":7.5,"V2Vector":"AV:N/AC:L/Au:N/C:P/I:P/A:P"},` +
		`"secalert_us@oracle.com":{"V3Score":6.5,"V3Vector":"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"}}`
	if string(raw) != want {
		t.Errorf("vendor_attributes.CVSS =\n %s\nwant\n %s", raw, want)
	}
	// and the way the portal reads it
	var back map[string]map[string]any
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back["nvd"]["V3Score"] != 9.8 {
		t.Errorf("portal read: %v", back)
	}
	if _, ok := back["secalert_us@oracle.com"]["V2Score"]; ok {
		t.Error("absent fields must be omitted, not zero")
	}
}

func TestVendorCVSSKeysAndCollisions(t *testing.T) {
	it := mapMatch(t, nil, VulnerabilityMetadata{
		ID: "CVE-2026-2", Severity: "High", Namespace: "ubuntu:distro:ubuntu:26.04",
		Cvss: []Cvss{
			score("3.1", "empty-source-low", 5.0, ""),                 // ubuntu
			score("3.1", "empty-source-high", 8.0, ""),                // ubuntu, higher: wins
			score("3.1", "empty-source-high-too", 8.0, ""),            // tie: first seen stays
			score("3.0", "nvd-primary", 7.0, "nvd@nist.gov"),          // nvd
			score("2.0", "nvd-v2-low", 4.0, "nvd@nist.gov"),           // nvd v2
			score("2.0", "nvd-v2-high", 6.0, "nvd@nist.gov"),          // higher v2 wins
			score("3.1", "cna-a", 9.0, "cna@a.example"),               // distinct sources
			score("3.1", "cna-b", 3.0, "cna@b.example"),               // never merged
			score("2.0", "only-v2-source", 2.0, "legacy@vendor.test"), // v2-only entry
		},
	})
	got := cvssAttr(t, it)
	if len(got) != 5 {
		t.Fatalf("want ubuntu, nvd, cna@a, cna@b, legacy: %v", got)
	}
	if e := got["ubuntu"]; *e.V3Score != 8.0 || e.V3Vector != "empty-source-high" {
		t.Errorf("same key: highest v3 wins, first on a tie: %+v", e)
	}
	if e := got["nvd"]; *e.V3Score != 7.0 || *e.V2Score != 6.0 || e.V2Vector != "nvd-v2-high" {
		t.Errorf("nvd: %+v", e)
	}
	if *got["cna@a.example"].V3Score != 9.0 || *got["cna@b.example"].V3Score != 3.0 {
		t.Errorf("distinct sources must stay distinct: %v", got)
	}
	if e := got["legacy@vendor.test"]; e.V3Score != nil || *e.V2Score != 2.0 {
		t.Errorf("v2-only source: %+v", e)
	}
	// the key never reads "nvd" for the empty source of a non-NVD record
	if _, ok := got["nvd"]; !ok {
		t.Error("explicit NVD entries still map to nvd")
	}
}

func TestVendorCVSSEmptySourceIsNotNVD(t *testing.T) {
	// GitHub advisory score with empty source, no NVD entry at all
	it := mapMatch(t, nil, VulnerabilityMetadata{
		ID: "GHSA-aaaa-bbbb-cccc", Namespace: "github:language:go", Severity: "High",
		Cvss: []Cvss{score("3.1", "CVSS:3.1/x", 7.2, "")},
	})
	got := cvssAttr(t, it)
	if _, bad := got["nvd"]; bad {
		t.Fatalf("an empty source must not be filed under nvd: %v", got)
	}
	if got["ghsa"].V3Score == nil || *got["ghsa"].V3Score != 7.2 {
		t.Errorf("want a ghsa entry: %v", got)
	}
}

func TestVendorCVSSIsDeterministic(t *testing.T) {
	own := VulnerabilityMetadata{ID: "CVE-2026-3", Severity: "High", Namespace: "nvd:cpe"}
	for i := 0; i < 20; i++ {
		own.Cvss = append(own.Cvss, score("3.1", "v", float64(i%7), "src"+string(rune('a'+i%9))+"@x.test"))
	}
	a, _ := json.Marshal(mapMatch(t, nil, own).VendorAttributes)
	for i := 0; i < 20; i++ {
		b, _ := json.Marshal(mapMatch(t, nil, own).VendorAttributes)
		if string(a) != string(b) {
			t.Fatalf("run %d differs:\n%s\n%s", i, a, b)
		}
	}
}

// ── fallback to the related records ──────────────────────────────────

func TestCVSSOwnScoreWinsOverRelated(t *testing.T) {
	it := mapMatch(t, nil,
		VulnerabilityMetadata{ID: "CVE-2026-4", Severity: "High", Namespace: "debian:distro:debian:12",
			Cvss: []Cvss{score("3.1", "own", 5.0, "")}},
		rel("CVE-2026-4", "nvd:cpe", "", score("3.1", "nvd", 9.8, "nvd@nist.gov")))
	if v3(t, it) != 5.0 || it.PreferredCVSS.VectorV3 != "own" {
		t.Errorf("own score must win: %+v", it.PreferredCVSS)
	}
	if got := cvssAttr(t, it); len(got) != 1 || got["debian"].V3Score == nil {
		t.Errorf("attribute must come from the own list only: %v", got)
	}
}

func TestCVSSFallbackPrefersTheReportedID(t *testing.T) {
	// an advisory that covers two CVEs; PreferCVE reports it under the first
	// related CVE, whose score is the low one. The 9.8 belongs to the other.
	own := VulnerabilityMetadata{ID: "ALAS-2026-100", Severity: "High", Namespace: "amazon:distro:amazonlinux:2023"}
	first := rel("CVE-2026-10", "nvd:cpe", "text of CVE-10", score("3.1", "first", 3.1, "nvd@nist.gov"))
	second := rel("CVE-2026-11", "nvd:cpe", "text of CVE-11", score("3.1", "second", 9.8, "nvd@nist.gov"))

	it := mapMatch(t, nil, own, first, second)
	if it.ID != "CVE-2026-10" {
		t.Fatalf("PreferCVE must report the first related CVE, got %s", it.ID)
	}
	if v3(t, it) != 3.1 {
		t.Errorf("reported ID CVE-2026-10: score must be its own 3.1, got %v", v3(t, it))
	}
	if it.Description != "text of CVE-10" {
		t.Errorf("description must be the reported CVE's, got %q", it.Description)
	}

	// without canonicalisation the item stays ALAS-...: no record has that
	// ID, so the highest v3 among the related records is used for the score
	// and the description (two candidates) stays empty
	it = mapMatch(t, func(m *Mapper) { m.Options.PreferCVE = false }, own, first, second)
	if it.ID != "ALAS-2026-100" {
		t.Fatalf("id = %s", it.ID)
	}
	if v3(t, it) != 9.8 {
		t.Errorf("highest v3 among related expected, got %v", v3(t, it))
	}
	if it.Description != "" {
		t.Errorf("several related records: description must stay empty, got %q", it.Description)
	}
}

func TestCVSSFallbackSameIDPrefersNVD(t *testing.T) {
	own := VulnerabilityMetadata{ID: "CVE-2026-5", Severity: "High", Namespace: "ubuntu:distro:ubuntu:26.04"}
	it := mapMatch(t, nil, own,
		rel("CVE-2026-5", "github:language:go", "gh text", score("3.1", "gh", 9.9, "")),
		rel("CVE-2026-5", "nvd:cpe", "nvd text", score("3.1", "nvd", 6.1, "nvd@nist.gov")))
	if v3(t, it) != 6.1 {
		t.Errorf("nvd:cpe must be preferred over a higher github score for the same ID, got %v", v3(t, it))
	}
	if it.Description != "nvd text" {
		t.Errorf("description must prefer nvd:cpe too, got %q", it.Description)
	}
	// nvd:cpe record without a score: the other same-ID record is used
	it = mapMatch(t, nil, own,
		rel("CVE-2026-5", "nvd:cpe", "", Cvss{Version: "4.0", Metrics: CvssMetrics{BaseScore: 9}}),
		rel("CVE-2026-5", "github:language:go", "gh text", score("3.1", "gh", 7.7, "")))
	if v3(t, it) != 7.7 {
		t.Errorf("unscored nvd record: the scored same-ID record must serve, got %+v", it.PreferredCVSS)
	}
	if got := cvssAttr(t, it); got["ghsa"].V3Score == nil {
		t.Errorf("source key must come from the related record's namespace: %v", got)
	}
}

func TestCVSSSameIDWithoutScoreDoesNotBorrow(t *testing.T) {
	own := VulnerabilityMetadata{ID: "CVE-2026-6", Severity: "High", Namespace: "ubuntu:distro:ubuntu:26.04"}
	it := mapMatch(t, nil, own,
		rel("CVE-2026-6", "nvd:cpe", ""), // same ID, no score
		rel("CVE-2026-7", "nvd:cpe", "", score("3.1", "other", 9.8, "nvd@nist.gov")))
	if it.PreferredCVSS != nil {
		t.Errorf("another vulnerability's score must not be attached: %+v", it.PreferredCVSS)
	}
	if _, ok := it.VendorAttributes[AttrCVSS]; ok {
		t.Error("no CVSS attribute expected")
	}
}

func TestCVSSFallbackHighestV3Rules(t *testing.T) {
	own := VulnerabilityMetadata{ID: "RHSA-2026:1", Severity: "High", Namespace: "rhel:distro:redhat:9"}
	for name, tc := range map[string]struct {
		related []VulnerabilityMetadata
		want    float64
		vector  string
	}{
		"highest wins over order": {
			[]VulnerabilityMetadata{
				rel("CVE-A", "nvd:cpe", "", score("3.1", "a", 3.1, "nvd@nist.gov")),
				rel("CVE-B", "nvd:cpe", "", score("3.1", "b", 9.8, "nvd@nist.gov")),
				rel("CVE-C", "nvd:cpe", "", score("3.1", "c", 7.0, "nvd@nist.gov")),
			}, 9.8, "b"},
		"nvd:cpe is the candidate set when scored, even if github scores higher": {
			[]VulnerabilityMetadata{
				rel("CVE-A", "github:language:go", "", score("3.1", "gh", 9.9, "")),
				rel("CVE-B", "nvd:cpe", "", score("3.1", "nvd", 5.0, "nvd@nist.gov")),
			}, 5.0, "nvd"},
		"without a scored nvd:cpe record the others compete": {
			[]VulnerabilityMetadata{
				rel("CVE-A", "nvd:cpe", ""),
				rel("CVE-B", "github:language:go", "", score("3.1", "gh-low", 4.0, "")),
				rel("CVE-C", "debian:distro:debian:12", "", score("3.1", "deb-high", 6.0, "")),
			}, 6.0, "deb-high"},
		"tie goes to the lower ID, not to the order": {
			[]VulnerabilityMetadata{
				rel("CVE-Z", "nvd:cpe", "", score("3.1", "z", 8.0, "nvd@nist.gov")),
				rel("CVE-M", "nvd:cpe", "", score("3.1", "m", 8.0, "nvd@nist.gov")),
				rel("CVE-X", "nvd:cpe", "", score("3.1", "x", 8.0, "nvd@nist.gov")),
			}, 8.0, "m"},
		"v2 breaks a v3 tie": {
			[]VulnerabilityMetadata{
				rel("CVE-A", "nvd:cpe", "", score("3.1", "a", 8.0, "nvd@nist.gov"), score("2.0", "a2", 4.0, "nvd@nist.gov")),
				rel("CVE-B", "nvd:cpe", "", score("3.1", "b", 8.0, "nvd@nist.gov"), score("2.0", "b2", 6.0, "nvd@nist.gov")),
			}, 8.0, "b"},
	} {
		it := mapMatch(t, func(m *Mapper) { m.Options.PreferCVE = false }, own, tc.related...)
		if v3(t, it) != tc.want || it.PreferredCVSS.VectorV3 != tc.vector {
			t.Errorf("%s: got %+v, want %v (%s)", name, it.PreferredCVSS, tc.want, tc.vector)
		}
		// the result must not depend on the order of the related records
		rev := make([]VulnerabilityMetadata, len(tc.related))
		for i, r := range tc.related {
			rev[len(rev)-1-i] = r
		}
		it2 := mapMatch(t, func(m *Mapper) { m.Options.PreferCVE = false }, own, rev...)
		if it2.PreferredCVSS.VectorV3 != tc.vector {
			t.Errorf("%s: related order changed the choice: %s vs %s", name, it2.PreferredCVSS.VectorV3, tc.vector)
		}
	}
}

func TestCVSSFallbackV2OnlyRelated(t *testing.T) {
	own := VulnerabilityMetadata{ID: "CVE-2026-8", Severity: "Low", Namespace: "debian:distro:debian:12"}
	it := mapMatch(t, nil, own, rel("CVE-2026-8", "nvd:cpe", "", score("2.0", "legacy", 5.0, "nvd@nist.gov")))
	if it.PreferredCVSS == nil || it.PreferredCVSS.ScoreV3 != nil || *it.PreferredCVSS.ScoreV2 != 5.0 {
		t.Errorf("v2-only related record: %+v", it.PreferredCVSS)
	}
}

// Harbor's model has no CVSS 4.0 field: a v4-only finding stays unscored,
// both when its own list and the related records only carry v4.
func TestCVSSV4OnlyStaysUnscored(t *testing.T) {
	v4 := Cvss{Source: "cve_disclosure@tech.gov.sg", Version: "4.0", Vector: "CVSS:4.0/AV:N", Metrics: CvssMetrics{BaseScore: 9.4}}
	it := mapMatch(t, nil,
		VulnerabilityMetadata{ID: "CVE-2026-9", Severity: "Critical", Namespace: "alpine:distro:alpine:3.24", Cvss: []Cvss{v4}},
		rel("CVE-2026-9", "nvd:cpe", "", v4))
	if it.PreferredCVSS != nil {
		t.Errorf("v4 must not fill v3/v2: %+v", it.PreferredCVSS)
	}
	if _, has := it.VendorAttributes[AttrCVSS]; has {
		t.Errorf("v4-only must not produce a CVSS attribute: %v", it.VendorAttributes[AttrCVSS])
	}
	// an additional v3 score is used, the v4 one stays out
	it = mapMatch(t, nil,
		VulnerabilityMetadata{ID: "CVE-2026-9", Severity: "Critical", Namespace: "nvd:cpe", Cvss: []Cvss{v4, score("3.1", "v3", 8.8, "nvd@nist.gov")}})
	if v3(t, it) != 8.8 {
		t.Errorf("v3 next to v4: %+v", it.PreferredCVSS)
	}
	raw, _ := json.Marshal(it.VendorAttributes[AttrCVSS])
	if strings.Contains(string(raw), "9.4") {
		t.Errorf("v4 score leaked into the attribute: %s", raw)
	}
}

// ── descriptions ─────────────────────────────────────────────────────

func TestEffectiveDescriptionRules(t *testing.T) {
	own := func(desc string) VulnerabilityMetadata {
		return VulnerabilityMetadata{ID: "CVE-1", Description: desc, Namespace: "ubuntu:distro:ubuntu:26.04"}
	}
	match := func(o VulnerabilityMetadata, rels ...VulnerabilityMetadata) Match {
		return Match{Vulnerability: Vulnerability{VulnerabilityMetadata: o}, RelatedVulnerabilities: rels}
	}
	for name, tc := range map[string]struct {
		m    Match
		want string
	}{
		"own wins":                        {match(own("mine"), rel("CVE-1", "nvd:cpe", "theirs")), "mine"},
		"blank own falls back":            {match(own("  "), rel("CVE-1", "nvd:cpe", "theirs")), "theirs"},
		"same id, nvd first":              {match(own(""), rel("CVE-1", "github:x", "gh"), rel("CVE-1", "nvd:cpe", "nvd")), "nvd"},
		"same id, other if nvd is blank":  {match(own(""), rel("CVE-1", "nvd:cpe", ""), rel("CVE-1", "github:x", "gh")), "gh"},
		"exactly one related, other id":   {match(own(""), rel("CVE-2", "nvd:cpe", "only")), "only"},
		"several related, none the id":    {match(own(""), rel("CVE-2", "nvd:cpe", "a"), rel("CVE-3", "nvd:cpe", "b")), ""},
		"same id without text: no borrow": {match(own(""), rel("CVE-1", "nvd:cpe", ""), rel("CVE-2", "nvd:cpe", "other")), ""},
		"nothing related":                 {match(own("")), ""},
		"one related, blank":              {match(own(""), rel("CVE-2", "nvd:cpe", "")), ""},
	} {
		if got := effectiveDescription(tc.m, "CVE-1"); got != tc.want {
			t.Errorf("%s: description = %q, want %q", name, got, tc.want)
		}
	}
}

// ── real Grype output ────────────────────────────────────────────────

func loadFile(t *testing.T, name string) *Document {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return &doc
}

// Excerpt of a real Ubuntu scan: the vulnerability record has an empty cvss
// list, the related nvd:cpe record carries the red hat score.
func TestMapRealUbuntuRelatedCVSS(t *testing.T) {
	doc := loadFile(t, "grype-related-cvss.json")
	if len(doc.Matches[0].Vulnerability.Cvss) != 0 {
		t.Fatal("fixture must have an empty own cvss list")
	}
	it := mustMap(t, newTestMapper(), doc).Vulnerabilities[0]
	if v3(t, it) != 7.5 {
		t.Fatalf("preferred_cvss = %+v, want v3 7.5", it.PreferredCVSS)
	}
	got := cvssAttr(t, it)
	if e, ok := got["secalert@redhat.com"]; !ok || *e.V3Score != 7.5 {
		t.Errorf("the entry keeps its own source name: %v", got)
	}
	if it.Description == "" {
		t.Error("description must come from the related nvd:cpe record")
	}
}

func TestMapRealDistroFixture(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadFile(t, "grype-distro.json"))
	// own description empty, related record with the same ID has text
	for _, id := range []string{"CVE-2026-4738", "CVE-2026-121758"} {
		if findItem(t, rep, id).Description == "" {
			t.Errorf("%s: description must come from the related nvd:cpe record", id)
		}
	}
	// no description anywhere stays empty
	if d := findItem(t, rep, "CVE-2026-107364").Description; d != "" {
		t.Errorf("CVE-2026-107364: got %q", d)
	}
	// v4 only: no score, no attribute
	v4 := findItem(t, rep, "CVE-2026-4738")
	if v4.PreferredCVSS != nil || v4.VendorAttributes[AttrCVSS] != nil {
		t.Errorf("v4-only finding must stay unscored: %+v %v", v4.PreferredCVSS, v4.VendorAttributes[AttrCVSS])
	}
	// the related record's source is a UUID: kept as it is, never nvd
	u := findItem(t, rep, "CVE-2026-121758")
	got := cvssAttr(t, u)
	if e, ok := got["3ff69d7a-14f2-4f67-a097-88dee7810d18"]; !ok || *e.V3Score != 5.9 {
		t.Errorf("CVE-2026-121758: %v", got)
	}
	if !reflect.DeepEqual(u.CweIDs, []string{"CWE-126"}) {
		t.Errorf("cwe_ids = %v", u.CweIDs)
	}
}
