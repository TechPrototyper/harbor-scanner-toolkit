// Package merge folds the findings of several scanner engines into one
// deterministic Harbor report: same input, same output, byte for byte.
// No model is involved; every rule is explicit and testable.
package merge

import (
	"sort"
	"strings"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/engine"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
)

// Vendor attribute keys written by Merge.
const (
	AttrSources       = "sources" // []string, sorted engine names
	AttrSeverityBySrc = "severity_by_source"
	AttrIDsBySrc      = "ids_by_source"
	AttrFixBySrc      = "fix_by_source"
	AttrSource        = "source"    // written by the drivers
	AttrSourceID      = "source_id" // written by the drivers
)

// Options steer the merge.
type Options struct {
	// ProvenancePrefix puts "(*)", "(G)", "(T)" … in front of every
	// description. Default true (see NewOptions).
	ProvenancePrefix bool
	// Initials maps engine name -> provenance initial. Filled from the
	// engine registry; a missing entry falls back to the upper-cased
	// first rune of the name.
	Initials map[string]string
	// NormalizePackage canonicalises package names before they enter the
	// merge key. Nil means identity.
	NormalizePackage func(string) string
}

// NewOptions returns the defaults (prefix on, identity normalisation).
func NewOptions() Options {
	return Options{ProvenancePrefix: true}
}

// Key identifies one finding across engines.
type Key struct {
	ID      string
	Package string
	Version string
}

// CanonicalID returns the identifier the merge groups by: a CVE
// identifier wins; anything else is returned unchanged. Drivers resolve
// their engine-specific identifiers to a CVE where they can and keep the
// original in vendor_attributes["source_id"].
func CanonicalID(id string) string {
	if strings.HasPrefix(id, "CVE-") {
		return id
	}
	// Non-CVE identifiers arrive here already resolved where possible:
	// the drivers resolve an engine's own identifier to a CVE before the
	// merge sees the item.
	return id
}

// NormalizeVersion strips a leading "v" or "go" so that Trivy's
// "v1.24.13" and Grype's "go1.24.13" describe the same package version.
// Measured on the golden fixtures: without this rule not a single stdlib
// finding merges (intersection 44 instead of 94).
func NormalizeVersion(v string) string {
	if strings.HasPrefix(v, "v") {
		v = v[1:]
	}
	if strings.HasPrefix(v, "go") {
		v = v[2:]
	}
	return v
}

// KeyOf builds the merge key for an item under the given options.
func KeyOf(it harbor.VulnerabilityItem, opts Options) Key {
	norm := opts.NormalizePackage
	if norm == nil {
		norm = func(s string) string { return s }
	}
	return Key{
		ID:      CanonicalID(it.ID),
		Package: norm(it.Pkg),
		Version: NormalizeVersion(it.Version),
	}
}

// Merge folds the successful engine results into one item list.
//
// Rules:
//   - key: (CanonicalID, NormalizePackage(pkg), NormalizeVersion(version));
//     duplicates are folded both within one engine and across engines
//   - severity: highest wins
//   - fix_version: union of the comma separated version lists (Trivy
//     reports several release branches as "17.0.21.1, 21.0.13.1", Grype
//     one suggested version), trimmed, deduplicated, sorted as plain
//     strings (byte-wise, not by version order), joined with ","
//   - description: longest non-empty, then the provenance prefix
//   - links: union, deduplicated, stable order (engine order, then
//     the order within the engine)
//   - preferred_cvss: the highest v3 score and the highest v2 score, each
//     with its vector and chosen independently; on a tie the first in fold
//     order stays
//   - cwe_ids: union, sorted
//   - layer: first non-empty
//   - vendor_attributes: flat union plus sources, severity_by_source,
//     ids_by_source, fix_by_source. The one exception to the flat union is
//     "CVSS" (harbor.AttrCVSS), which Harbor's portal renders per scoring
//     source: it is merged per source key into a single map, see
//     mergeVendorCVSS
//
// Failed results are ignored here; the caller decides whether a failed
// engine fails the whole scan. Output is sorted by severity descending,
// then ID, then package, so two runs over the same input are identical.
//
// Determinism: every fold decision is made in a canonical order — engines
// sorted by name, then the item order within each engine — so the result
// never depends on the order of the results slice.
func Merge(results []engine.Result, opts Options) []harbor.VulnerabilityItem {
	var ok []engine.Result
	for _, r := range results {
		if r.Err == nil {
			ok = append(ok, r)
		}
	}
	names := make([]string, 0, len(ok))
	for _, r := range ok {
		if !contains(names, r.Engine) {
			names = append(names, r.Engine)
		}
	}
	sort.Strings(names)

	// Per key: contributing items per engine, in the order the engine
	// produced them.
	groups := make(map[Key]map[string][]harbor.VulnerabilityItem)
	for _, name := range names {
		for _, r := range ok {
			if r.Engine != name {
				continue
			}
			for _, it := range r.Items {
				k := KeyOf(it, opts)
				if groups[k] == nil {
					groups[k] = make(map[string][]harbor.VulnerabilityItem)
				}
				groups[k][name] = append(groups[k][name], it)
			}
		}
	}

	out := make([]harbor.VulnerabilityItem, 0, len(groups))
	for k, byEngine := range groups {
		out = append(out, mergeKey(k, byEngine, names, opts))
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.Pkg != b.Pkg {
			return a.Pkg < b.Pkg
		}
		return a.Version < b.Version
	})
	return out
}

// mergeKey folds all items of one key into a single merged item.
// byEngine holds the key's items per engine; allNames is the full list of
// successful engine names (sorted), used for the provenance prefix.
func mergeKey(k Key, byEngine map[string][]harbor.VulnerabilityItem, allNames []string, opts Options) harbor.VulnerabilityItem {
	contribNames := make([]string, 0, len(byEngine))
	for name := range byEngine {
		contribNames = append(contribNames, name)
	}
	sort.Strings(contribNames)

	// Stable fold order: engines by name, then the item order within the
	// engine. Every "first" / "last" decision below follows this order.
	var items []harbor.VulnerabilityItem
	for _, name := range contribNames {
		items = append(items, byEngine[name]...)
	}

	severity := harbor.SevUnknown
	for _, it := range items {
		if it.Severity.Rank() > severity.Rank() {
			severity = it.Severity
		}
	}

	description := ""
	for _, it := range items {
		if len(it.Description) > len(description) {
			description = it.Description
		}
	}
	if opts.ProvenancePrefix {
		// Every item carries exactly one prefix, including the ones
		// without a description: in Harbor's UI the prefix is the only
		// visible provenance marker.
		prefix := provenancePrefix(contribNames, allNames, opts.Initials)
		if description == "" {
			description = prefix
		} else {
			description = prefix + " " + description
		}
	}

	seen := make(map[string]bool)
	links := make([]string, 0)
	for _, it := range items {
		for _, l := range it.Links {
			if l == "" || seen[l] {
				continue
			}
			seen[l] = true
			links = append(links, l)
		}
	}

	seenCWE := make(map[string]bool)
	cwes := make([]string, 0)
	for _, it := range items {
		for _, c := range it.CweIDs {
			if c == "" || seenCWE[c] {
				continue
			}
			seenCWE[c] = true
			cwes = append(cwes, c)
		}
	}
	sort.Strings(cwes)

	var layer *harbor.Layer
	for _, it := range items {
		if it.Layer != nil {
			layer = it.Layer
			break
		}
	}

	// Vendor attributes: flat union in the stable order (for a key that
	// several engines set differently, the later engine in sorted order
	// wins), then the merge's own keys.
	attrs := make(map[string]any, len(items))
	for _, it := range items {
		for key, v := range it.VendorAttributes {
			// The per-engine keys are dropped: after a merge a singular
			// "source" would name whichever engine came last in the fold
			// order and contradict "sources". Both live on in the
			// *_by_source maps below.
			if key == AttrSource || key == AttrSourceID {
				continue
			}
			// CVSS is merged per scoring source below; in the flat union the
			// later engine's map would replace the earlier one's.
			if key == harbor.AttrCVSS {
				continue
			}
			attrs[key] = v
		}
	}
	severityBySrc := make(map[string]string, len(contribNames))
	idsBySrc := make(map[string]string, len(contribNames))
	fixBySrc := make(map[string]string, len(contribNames))
	for _, name := range contribNames {
		rep := representative(byEngine[name])
		severityBySrc[name] = string(rep.Severity)
		idsBySrc[name] = engineID(rep)
		fixBySrc[name] = rep.FixVersion
	}
	if c := mergeVendorCVSS(items); c != nil {
		attrs[harbor.AttrCVSS] = c
	}
	attrs[AttrSources] = contribNames
	attrs[AttrSeverityBySrc] = severityBySrc
	attrs[AttrIDsBySrc] = idsBySrc
	attrs[AttrFixBySrc] = fixBySrc

	return harbor.VulnerabilityItem{
		ID:               k.ID,
		Pkg:              k.Package,
		Version:          k.Version,
		FixVersion:       mergeFixVersion(items),
		Severity:         severity,
		Description:      description,
		Links:            links,
		Layer:            layer,
		PreferredCVSS:    mergeCVSS(items),
		CweIDs:           cwes,
		VendorAttributes: attrs,
	}
}

// representative picks the item an engine's per-source vendor attributes
// are taken from: the highest severity the engine reported for the key,
// first in engine order on a tie.
func representative(items []harbor.VulnerabilityItem) harbor.VulnerabilityItem {
	rep := items[0]
	for _, it := range items[1:] {
		if it.Severity.Rank() > rep.Severity.Rank() {
			rep = it
		}
	}
	return rep
}

// engineID is the engine's own identifier for the finding: the
// source_id the driver kept when it reported under a canonical ID, or
// the item's ID otherwise.
func engineID(it harbor.VulnerabilityItem) string {
	if v, ok := it.VendorAttributes[AttrSourceID].(string); ok && v != "" {
		return v
	}
	return it.ID
}

// mergeFixVersion unions the comma separated version lists of all items:
// every value is split on commas, each part trimmed, empty parts dropped,
// duplicates removed, and the rest sorted as plain strings (byte-wise,
// so "1.10.0" sorts before "1.9.0") and joined with ",". The order is
// independent of which engine reported a version and of the item order.
func mergeFixVersion(items []harbor.VulnerabilityItem) string {
	seen := make(map[string]bool)
	parts := make([]string, 0)
	for _, it := range items {
		for _, p := range strings.Split(it.FixVersion, ",") {
			p = strings.TrimSpace(p)
			if p == "" || seen[p] {
				continue
			}
			seen[p] = true
			parts = append(parts, p)
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// mergeCVSS keeps the highest v3 and v2 base score across all items, each
// with its vector, each chosen independently; on a tie the first item in
// fold order stays. nil when no score is present.
func mergeCVSS(items []harbor.VulnerabilityItem) *harbor.CVSSDetails {
	var d harbor.CVSSDetails
	for _, it := range items {
		c := it.PreferredCVSS
		if c == nil {
			continue
		}
		if c.ScoreV3 != nil && (d.ScoreV3 == nil || *c.ScoreV3 > *d.ScoreV3) {
			s := *c.ScoreV3
			d.ScoreV3 = &s
			d.VectorV3 = c.VectorV3
		}
		if c.ScoreV2 != nil && (d.ScoreV2 == nil || *c.ScoreV2 > *d.ScoreV2) {
			s := *c.ScoreV2
			d.ScoreV2 = &s
			d.VectorV2 = c.VectorV2
		}
	}
	if d.ScoreV3 == nil && d.ScoreV2 == nil {
		return nil
	}
	return &d
}

// mergeVendorCVSS unions the engines' vendor_attributes["CVSS"] maps per
// scoring source: Harbor's portal iterates the map and prints one
// "source: V3Score" per key, so the merged item carries one map holding
// every source either engine knows (Trivy's "nvd", "redhat", "ghsa", ...
// next to Grype's, which use the same names where the source is the same).
//
// When both engines have an entry for the same source key, the entry with
// the higher V3Score is kept as a whole (a missing V3Score ranks below any
// score); equal V3Scores are decided by the higher V2Score; a remaining
// tie by the fixed fold order, i.e. the engine whose name sorts first.
// items arrive in that fold order. nil when no engine reported any.
func mergeVendorCVSS(items []harbor.VulnerabilityItem) harbor.VendorCVSSMap {
	out := harbor.VendorCVSSMap{}
	for _, it := range items {
		for source, e := range harbor.ParseVendorCVSS(it.VendorAttributes[harbor.AttrCVSS]) {
			if cur, ok := out[source]; !ok || betterCVSS(e, cur) {
				out[source] = copyVendorCVSS(e)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// betterCVSS reports whether a ranks strictly above b: higher V3Score,
// then higher V2Score; an absent score ranks below every present one.
func betterCVSS(a, b harbor.VendorCVSS) bool {
	if c := cmpScore(a.V3Score, b.V3Score); c != 0 {
		return c > 0
	}
	return cmpScore(a.V2Score, b.V2Score) > 0
}

func cmpScore(a, b *float64) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	case *a > *b:
		return 1
	case *a < *b:
		return -1
	}
	return 0
}

// copyVendorCVSS detaches the entry from the input item's pointers.
func copyVendorCVSS(e harbor.VendorCVSS) harbor.VendorCVSS {
	if e.V3Score != nil {
		s := *e.V3Score
		e.V3Score = &s
	}
	if e.V2Score != nil {
		s := *e.V2Score
		e.V2Score = &s
	}
	return e
}

// provenancePrefix builds the description prefix: "(*)" when every
// successful engine reported the finding, otherwise the sorted initials of
// the reporting engines.
func provenancePrefix(contribNames, allNames []string, initials map[string]string) string {
	if len(contribNames) == len(allNames) {
		return "(*)"
	}
	parts := make([]string, 0, len(contribNames))
	for _, name := range contribNames {
		parts = append(parts, initialOf(name, initials))
	}
	return "(" + strings.Join(parts, "") + ")"
}

// initialOf looks up the provenance initial for name, falling back to
// the upper-cased first rune of the engine name.
func initialOf(name string, initials map[string]string) string {
	if i, ok := initials[name]; ok && i != "" {
		return i
	}
	return engine.Info{Name: name}.Initial()
}

// contains reports whether s is in xs.
func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// ReportSeverity is the highest severity among items, SevUnknown when
// there are none.
func ReportSeverity(items []harbor.VulnerabilityItem) harbor.Severity {
	severity := harbor.SevUnknown
	for _, it := range items {
		if it.Severity.Rank() > severity.Rank() {
			severity = it.Severity
		}
	}
	return severity
}
