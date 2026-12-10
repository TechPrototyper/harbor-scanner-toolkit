package grype

import (
	"sort"
	"strings"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
)

// MapperOptions tune the translation from a Grype Document to a Harbor
// ScanReport.
type MapperOptions struct {
	// PreferCVE replaces non-CVE identifiers (e.g. GHSA-...) with the
	// first related CVE so Harbor CVE allowlists apply. The original ID is
	// kept in vendor_attributes["grype_id"]. Default true.
	PreferCVE bool
}

// DefaultMapperOptions returns the recommended options.
func DefaultMapperOptions() MapperOptions { return MapperOptions{PreferCVE: true} }

// Mapper converts Grype output into Harbor reports.
type Mapper struct {
	Options MapperOptions
	Scanner harbor.Scanner // reported in every ScanReport
	Now     func() time.Time
}

// NewMapper builds a Mapper with DefaultMapperOptions and time.Now.
func NewMapper(scanner harbor.Scanner) *Mapper {
	return &Mapper{Options: DefaultMapperOptions(), Scanner: scanner, Now: time.Now}
}

// Vendor attribute keys written by Map.
const (
	AttrPURL      = "purl"
	AttrNamespace = "namespace"
	AttrMatcher   = "matcher"
	AttrGrypeID   = "grype_id"
	AttrFixState  = "fix_state"
	// AttrSource names the engine that produced an item; AttrSourceID
	// keeps the engine's original identifier when the item is reported
	// under a canonical CVE instead (both consumed by pkg/merge).
	AttrSource   = "source"
	AttrSourceID = "source_id"
	// AttrCVSS carries the per-source CVSS scores in the shape Harbor's
	// portal renders (see harbor.VendorCVSS).
	AttrCVSS = harbor.AttrCVSS
)

// Map translates doc into a ScanReport for artifact. Rules (see
// docs/ARCHITECTURE.md, "Mapping"):
//   - one item per (id, package, version); duplicates are merged, links
//     unioned, first layer kept
//   - severity mapped 1:1 (Critical/High/Medium/Low/Negligible/Unknown)
//   - fix_version = the first non-empty matchDetails[].fix.suggestedVersion
//     (Grype's own "smallest fix above the installed version", computed with
//     its comparator for every ecosystem, available since v0.89); without
//     one, the first fix.versions entry, which is the oldest branch's fix
//     because Grype sorts that list ascending; empty if there is no fix
//   - links = dataSource first, then urls, deduplicated, in order
//   - description: the vulnerability's own; when that is empty (distro
//     namespaces carry none), the matching related record's, see
//     effectiveDescription
//   - preferred_cvss from the first CVSS 3.x and first CVSS 2.x entry of
//     the effective CVSS list: the vulnerability's own, or, when it has no
//     3.x/2.x score, that of one related record, see effectiveCVSS
//   - vendor_attributes["CVSS"]: the same list in the shape Harbor's portal
//     renders, one entry per scoring source, see vendorCVSS
//   - cwe_ids from cwes[].cwe, empty IDs dropped, repeats removed, first-seen order
//   - report.Severity = highest item severity, SevUnknown if no items
//   - items sorted by severity (desc), then id (asc), then package
func (m *Mapper) Map(doc *Document, artifact harbor.Artifact) *harbor.ScanReport {
	items := make([]harbor.VulnerabilityItem, 0, len(doc.Matches))
	index := make(map[itemKey]int, len(doc.Matches))
	// suggested[i] records that items[i].FixVersion came from Grype's
	// suggestedVersion, which outranks the fix.versions fallback.
	suggested := make([]bool, 0, len(doc.Matches))
	for _, match := range doc.Matches {
		id := pickID(match, m.Options.PreferCVE)
		key := itemKey{ID: id, Pkg: match.Artifact.Name, Version: match.Artifact.Version}
		if i, ok := index[key]; ok {
			items[i].Links = unionLinks(items[i].Links, matchLinks(match))
			// Duplicates of one finding (e.g. a distro match and a CPE
			// match) fold into the first; a suggestion found only on a
			// later duplicate must not be lost behind the fallback.
			if !suggested[i] {
				if v := suggestedVersion(match); v != "" {
					items[i].FixVersion, suggested[i] = v, true
				}
			}
			continue
		}
		index[key] = len(items)
		items = append(items, newItem(match, id))
		suggested = append(suggested, suggestedVersion(match) != "")
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Severity.Rank() != items[j].Severity.Rank() {
			return items[i].Severity.Rank() > items[j].Severity.Rank()
		}
		if items[i].ID != items[j].ID {
			return items[i].ID < items[j].ID
		}
		return items[i].Pkg < items[j].Pkg
	})
	severity := harbor.SevUnknown
	for _, item := range items {
		if item.Severity.Rank() > severity.Rank() {
			severity = item.Severity
		}
	}
	return &harbor.ScanReport{
		GeneratedAt:     m.Now(),
		Artifact:        artifact,
		Scanner:         m.Scanner,
		Severity:        severity,
		Vulnerabilities: items,
	}
}

// MapSeverity converts a Grype severity string to Harbor's Severity.
// Matching is case-insensitive; anything unknown becomes SevUnknown.
func MapSeverity(s string) harbor.Severity {
	switch strings.ToLower(s) {
	case "critical":
		return harbor.SevCritical
	case "high":
		return harbor.SevHigh
	case "medium":
		return harbor.SevMedium
	case "low":
		return harbor.SevLow
	case "negligible":
		return harbor.SevNegligible
	default:
		return harbor.SevUnknown
	}
}

// itemKey identifies one merged vulnerability item.
type itemKey struct {
	ID      string
	Pkg     string
	Version string
}

// pickID returns the report item's ID: the match's own ID, or — when
// PreferCVE is set and the ID is not a CVE — the first related CVE.
func pickID(match Match, preferCVE bool) string {
	id := match.Vulnerability.ID
	if !preferCVE || strings.HasPrefix(id, "CVE-") {
		return id
	}
	for _, rel := range match.RelatedVulnerabilities {
		if strings.HasPrefix(rel.ID, "CVE-") {
			return rel.ID
		}
	}
	return id
}

func newItem(match Match, id string) harbor.VulnerabilityItem {
	v := match.Vulnerability
	a := match.Artifact
	scores := effectiveCVSS(match, id)
	return harbor.VulnerabilityItem{
		ID:               id,
		Pkg:              a.Name,
		Version:          a.Version,
		FixVersion:       fixVersion(match),
		Severity:         MapSeverity(v.Severity),
		Description:      effectiveDescription(match, id),
		Links:            matchLinks(match),
		Layer:            layerFrom(a.Locations),
		PreferredCVSS:    preferredCVSS(scores.list),
		CweIDs:           cweIDs(v.CWEs),
		VendorAttributes: vendorAttributes(v, scores, a, match.MatchDetails, id),
	}
}

func vendorAttributes(v Vulnerability, scores cvssSource, a Package, details []MatchDetails, id string) map[string]any {
	attrs := map[string]any{}
	if a.PURL != "" {
		attrs[AttrPURL] = a.PURL
	}
	if v.Namespace != "" {
		attrs[AttrNamespace] = v.Namespace
	}
	if len(details) > 0 && details[0].Matcher != "" {
		attrs[AttrMatcher] = details[0].Matcher
	}
	if v.Fix.State != "" {
		attrs[AttrFixState] = v.Fix.State
	}
	if v.ID != "" && v.ID != id {
		attrs[AttrGrypeID] = v.ID
	}
	if c := vendorCVSS(scores); c != nil {
		attrs[AttrCVSS] = c
	}
	return attrs
}

// matchLinks collects a match's links in priority order — the
// vulnerability's dataSource, then its urls, then each related
// vulnerability's dataSource and urls — deduplicated.
func matchLinks(match Match) []string {
	links := make([]string, 0)
	add := func(s string) {
		if s == "" {
			return
		}
		for _, l := range links {
			if l == s {
				return
			}
		}
		links = append(links, s)
	}
	v := match.Vulnerability
	add(v.DataSource)
	for _, u := range v.URLs {
		add(u)
	}
	for _, rel := range match.RelatedVulnerabilities {
		add(rel.DataSource)
		for _, u := range rel.URLs {
			add(u)
		}
	}
	return links
}

// unionLinks appends links from src to dst that are not already present.
func unionLinks(dst, src []string) []string {
	for _, l := range src {
		found := false
		for _, d := range dst {
			if d == l {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, l)
		}
	}
	return dst
}

func layerFrom(locations []Location) *harbor.Layer {
	if len(locations) > 0 && locations[0].LayerID != "" {
		return &harbor.Layer{Digest: locations[0].LayerID}
	}
	return nil
}

// preferredCVSS picks the first CVSS 3.x and first CVSS 2.x score;
// nil when the match carries none.
func preferredCVSS(cvss []Cvss) *harbor.CVSSDetails {
	var d harbor.CVSSDetails
	for _, c := range cvss {
		score := c.Metrics.BaseScore
		switch {
		case strings.HasPrefix(c.Version, "3.") && d.ScoreV3 == nil:
			d.ScoreV3 = &score
			d.VectorV3 = c.Vector
		case strings.HasPrefix(c.Version, "2.") && d.ScoreV2 == nil:
			d.ScoreV2 = &score
			d.VectorV2 = c.Vector
		}
	}
	if d.ScoreV3 == nil && d.ScoreV2 == nil {
		return nil
	}
	return &d
}

// cweIDs lists the CWE identifiers of a vulnerability: empty ones
// dropped, repeats removed (the same CWE is often reported by several
// sources), first-seen order kept.
func cweIDs(cwes []CWE) []string {
	ids := make([]string, 0, len(cwes))
	seen := make(map[string]bool, len(cwes))
	for _, c := range cwes {
		id := strings.TrimSpace(c.ID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids
}

// fixVersion is the version to report as the fix: Grype's own suggestion
// when it made one, else the first entry of fix.versions.
func fixVersion(match Match) string {
	if v := suggestedVersion(match); v != "" {
		return v
	}
	return firstFixVersion(match.Vulnerability.Fix.Versions)
}

// suggestedVersion returns the first non-empty
// matchDetails[].fix.suggestedVersion, in order, or "".
func suggestedVersion(match Match) string {
	for _, d := range match.MatchDetails {
		if d.Fix == nil {
			continue
		}
		if v := strings.TrimSpace(d.Fix.SuggestedVersion); v != "" {
			return v
		}
	}
	return ""
}

func firstFixVersion(versions []string) string {
	if len(versions) > 0 {
		return versions[0]
	}
	return ""
}

// cvssSource is the CVSS list an item's scores are taken from, with the
// namespace of the record that list belongs to (the namespace names the
// source when an entry itself does not).
type cvssSource struct {
	list      []Cvss
	namespace string
}

// effectiveCVSS decides which CVSS list scores an item. Grype's distro
// namespaces (ubuntu, alpine, ...) and its GHSA records often carry no
// scores at all while the NVD record of the same vulnerability, listed
// under relatedVulnerabilities, does.
//
//  1. The vulnerability's own list wins whenever it holds a 3.x or 2.x
//     score. Related records are never consulted then.
//  2. Otherwise a related record whose ID equals the ID the item is
//     reported under (id, after the PreferCVE canonicalisation) is
//     authoritative, nvd:cpe first. If that record has no score either,
//     the item has none: another vulnerability's score is not borrowed.
//  3. Otherwise (no related record has the item's ID, e.g. an advisory
//     such as ALAS-2026-123 that covers several CVEs and is reported
//     under its own ID) the related record with the highest v3 score, its
//     v2 score breaking a v3 tie; records of nvd:cpe form the candidate
//     set when any of them is scored; a remaining tie goes to the lower ID,
//     then the lower namespace. Never simply the first record: an advisory
//     can list a 3.1 CVE before a 9.8 one.
//
// A CVSS 4.0 score is not a score here: Harbor's model has no field for it,
// so a v4-only finding stays unscored (and does not fall back to a v4-only
// related record either).
func effectiveCVSS(match Match, id string) cvssSource {
	own := cvssSource{list: match.Vulnerability.Cvss, namespace: match.Vulnerability.Namespace}
	if hasScore(own.list) {
		return own
	}
	var same []VulnerabilityMetadata
	for _, rel := range match.RelatedVulnerabilities {
		if rel.ID == id {
			same = append(same, rel)
		}
	}
	if len(same) > 0 {
		// nvd:cpe first, then the other same-ID records in document order
		for _, nvd := range []bool{true, false} {
			for _, rel := range same {
				if (rel.Namespace == nvdNamespace) == nvd && hasScore(rel.Cvss) {
					return cvssSource{list: rel.Cvss, namespace: rel.Namespace}
				}
			}
		}
		return own
	}
	if best, ok := bestScored(match.RelatedVulnerabilities); ok {
		return cvssSource{list: best.Cvss, namespace: best.Namespace}
	}
	return own
}

// nvdNamespace is the namespace of NVD records in Grype's database.
const nvdNamespace = "nvd:cpe"

// bestScored picks the related record with the highest v3 score (see
// effectiveCVSS rule 3).
func bestScored(related []VulnerabilityMetadata) (VulnerabilityMetadata, bool) {
	pick := func(onlyNVD bool) (best VulnerabilityMetadata, found bool) {
		var bv3, bv2 float64
		for _, rel := range related {
			if onlyNVD && rel.Namespace != nvdNamespace {
				continue
			}
			if !hasScore(rel.Cvss) {
				continue
			}
			v3, v2 := maxScore(rel.Cvss, "3."), maxScore(rel.Cvss, "2.")
			better := !found || v3 > bv3 || (v3 == bv3 && v2 > bv2) ||
				(v3 == bv3 && v2 == bv2 && (rel.ID < best.ID || (rel.ID == best.ID && rel.Namespace < best.Namespace)))
			if better {
				best, bv3, bv2, found = rel, v3, v2, true
			}
		}
		return best, found
	}
	if best, ok := pick(true); ok {
		return best, true
	}
	return pick(false)
}

// maxScore is the highest base score among entries whose version starts
// with prefix ("3." or "2."); 0 when there is none.
func maxScore(cvss []Cvss, prefix string) float64 {
	var m float64
	for _, c := range cvss {
		if strings.HasPrefix(c.Version, prefix) && c.Metrics.BaseScore > m {
			m = c.Metrics.BaseScore
		}
	}
	return m
}

// hasScore reports whether the list holds a CVSS 3.x or 2.x entry.
func hasScore(cvss []Cvss) bool {
	for _, c := range cvss {
		if strings.HasPrefix(c.Version, "3.") || strings.HasPrefix(c.Version, "2.") {
			return true
		}
	}
	return false
}

// effectiveDescription returns the vulnerability's own description. When
// that is blank, it comes from the related records, never from an
// unrelated vulnerability's text:
//   - if a related record has the ID the item is reported under, its
//     description (nvd:cpe first, then the others in document order) —
//     or none, if those have none;
//   - otherwise only when there is exactly one related record, whose
//     description is then taken; with several, the description stays
//     empty (an advisory covering several CVEs has no single text).
func effectiveDescription(match Match, id string) string {
	if d := match.Vulnerability.Description; strings.TrimSpace(d) != "" {
		return d
	}
	var same []VulnerabilityMetadata
	for _, rel := range match.RelatedVulnerabilities {
		if rel.ID == id {
			same = append(same, rel)
		}
	}
	if len(same) > 0 {
		for _, nvd := range []bool{true, false} {
			for _, rel := range same {
				if (rel.Namespace == nvdNamespace) == nvd && strings.TrimSpace(rel.Description) != "" {
					return rel.Description
				}
			}
		}
		return ""
	}
	if len(match.RelatedVulnerabilities) == 1 {
		if d := match.RelatedVulnerabilities[0].Description; strings.TrimSpace(d) != "" {
			return d
		}
	}
	return ""
}

// vendorCVSS builds vendor_attributes["CVSS"] from the effective CVSS
// list: one entry per scoring source with that source's best 3.x and 2.x
// score, in the shape Harbor's portal renders. Entries other than 3.x and
// 2.x (CVSS 4.0) are left out, as are sources without a score; nil when
// nothing remains.
//
// Within one source key, per version family the highest base score wins
// and the first one seen breaks a tie, so the result depends only on the
// order Grype wrote the list in, never on map iteration.
func vendorCVSS(scores cvssSource) harbor.VendorCVSSMap {
	out := harbor.VendorCVSSMap{}
	for _, c := range scores.list {
		v3 := strings.HasPrefix(c.Version, "3.")
		if !v3 && !strings.HasPrefix(c.Version, "2.") {
			continue
		}
		key := cvssSourceKey(c.Source, scores.namespace)
		e := out[key]
		score := c.Metrics.BaseScore
		if v3 && (e.V3Score == nil || score > *e.V3Score) {
			e.V3Score, e.V3Vector = &score, c.Vector
		}
		if !v3 && (e.V2Score == nil || score > *e.V2Score) {
			e.V2Score, e.V2Vector = &score, c.Vector
		}
		out[key] = e
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// cvssSourceKey names the scoring source of a CVSS entry the way Trivy
// names its own ("nvd", "redhat", "ghsa", ...), so the keys of both
// engines line up in a merged report.
//
//   - A source of NVD ("nvd@nist.gov") is "nvd".
//   - Any other non-empty source keeps its name: distinct sources never
//     share a key.
//   - An empty source is not NVD. Grype leaves it empty for GitHub advisory
//     scores and for distro vendors' own scores, so the key comes from the
//     namespace of the record the entry belongs to: nvd:* is "nvd",
//     github:* is "ghsa", <distro>:distro:<name>:<version> is the distro
//     (rhel is "redhat", as in Trivy), anything else, or no namespace,
//     is "grype".
func cvssSourceKey(source, namespace string) string {
	if s := strings.TrimSpace(source); s != "" {
		if strings.EqualFold(s, "nvd@nist.gov") || strings.EqualFold(s, "nvd") {
			return "nvd"
		}
		return s
	}
	segs := strings.Split(strings.ToLower(strings.TrimSpace(namespace)), ":")
	switch {
	case segs[0] == "nvd":
		return "nvd"
	case segs[0] == "github":
		return "ghsa"
	case len(segs) >= 2 && segs[1] == "distro" && segs[0] != "":
		if segs[0] == "rhel" {
			return "redhat"
		}
		return segs[0]
	}
	return "grype"
}
