// Package harbor defines the wire types of the Harbor Pluggable Scanner
// Adapter API v1.0 (goharbor/pluggable-scanner-spec). Nothing in here is
// specific to Grype; it is the contract Harbor speaks to every adapter.
package harbor

import "time"

// MIME types Harbor and the adapter exchange.
const (
	// Artifact types Harbor may ask the adapter to scan.
	MimeTypeOCIArtifact    = "application/vnd.oci.image.manifest.v1+json"
	MimeTypeDockerArtifact = "application/vnd.docker.distribution.manifest.v2+json"
	// Report types the adapter can produce. Harbor >= 2.x requests the
	// v1.1 security report; the legacy harbor+json v1.0 is kept for
	// compatibility. Both share the same JSON shape (ScanReport).
	MimeTypeSecurityVulnReport = "application/vnd.security.vulnerability.report; version=1.1"
	MimeTypeLegacyVulnReport   = "application/vnd.scanner.adapter.vuln.report.harbor+json; version=1.0"
	// Envelope types.
	MimeTypeMetadata     = "application/vnd.scanner.adapter.metadata+json; version=1.0"
	MimeTypeScanResponse = "application/vnd.scanner.adapter.scan.response+json; version=1.0"
	MimeTypeError        = "application/vnd.scanner.adapter.error; version=1.0"
)

// Severity values as Harbor expects them (src/pkg/scan/vuln/severity.go).
// Harbor itself remaps Negligible to None when it aggregates.
type Severity string

const (
	SevUnknown    Severity = "Unknown"
	SevNegligible Severity = "Negligible"
	SevLow        Severity = "Low"
	SevMedium     Severity = "Medium"
	SevHigh       Severity = "High"
	SevCritical   Severity = "Critical"
)

// Rank orders severities for comparison (higher is worse).
func (s Severity) Rank() int {
	switch s {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	case SevNegligible:
		return 1
	default:
		return 0
	}
}

// Registry tells the adapter where and how to pull the artifact.
// Authorization is the raw header value Harbor expects the adapter to
// send to the registry, e.g. "Basic <base64>" or "Bearer <token>".
type Registry struct {
	URL           string `json:"url"`
	Authorization string `json:"authorization"`
}

// Artifact identifies the image to scan.
type Artifact struct {
	Repository string `json:"repository"`
	Digest     string `json:"digest"`
	Tag        string `json:"tag,omitempty"`
	MimeType   string `json:"mime_type,omitempty"`
}

// ScanRequest is the body of POST /api/v1/scan.
type ScanRequest struct {
	Registry Registry `json:"registry"`
	Artifact Artifact `json:"artifact"`
}

// ScanResponse is the body of the 202 answer to POST /api/v1/scan.
type ScanResponse struct {
	ID string `json:"id"`
}

// Scanner describes the adapter/engine in metadata and in every report.
type Scanner struct {
	Name    string `json:"name"`
	Vendor  string `json:"vendor"`
	Version string `json:"version"`
}

// Capability advertises which artifact types can be turned into which
// report types.
type Capability struct {
	ConsumesMimeTypes []string `json:"consumes_mime_types"`
	ProducesMimeTypes []string `json:"produces_mime_types"`
}

// ScannerAdapterMetadata is the body of GET /api/v1/metadata.
// Well-known property keys are listed below.
type ScannerAdapterMetadata struct {
	Scanner      Scanner           `json:"scanner"`
	Capabilities []Capability      `json:"capabilities"`
	Properties   map[string]string `json:"properties"`
}

const (
	PropScannerType               = "harbor.scanner-adapter/scanner-type"
	PropVulnDBUpdatedAt           = "harbor.scanner-adapter/vulnerability-database-updated-at"
	PropRegistryAuthorizationType = "harbor.scanner-adapter/registry-authorization-type"

	ScannerTypeOSPackageVuln = "os-package-vulnerability"
)

// Layer points at the image layer a finding was made in.
type Layer struct {
	Digest string `json:"digest,omitempty"`
	DiffID string `json:"diff_id,omitempty"`
}

// CVSSDetails carries the preferred CVSS scores of a finding.
type CVSSDetails struct {
	ScoreV3  *float64 `json:"score_v3,omitempty"`
	ScoreV2  *float64 `json:"score_v2,omitempty"`
	VectorV3 string   `json:"vector_v3,omitempty"`
	VectorV2 string   `json:"vector_v2,omitempty"`
}

// AttrCVSS is the vendor_attributes key under which Harbor's portal looks
// for per-source CVSS scores: Trivy's native shape, one entry per scoring
// source ("nvd", "redhat", "ghsa", ...). The portal iterates every key of
// the map and prints "key: value.V3Score" in its CVSS3 column; the field
// names are case-sensitive.
const AttrCVSS = "CVSS"

// VendorCVSS is one source's entry in vendor_attributes[AttrCVSS]. Absent
// scores and vectors are omitted from the JSON.
type VendorCVSS struct {
	V3Score  *float64 `json:"V3Score,omitempty"`
	V3Vector string   `json:"V3Vector,omitempty"`
	V2Score  *float64 `json:"V2Score,omitempty"`
	V2Vector string   `json:"V2Vector,omitempty"`
}

// Empty reports whether the entry carries neither a v3 nor a v2 score.
func (c VendorCVSS) Empty() bool { return c.V3Score == nil && c.V2Score == nil }

// VendorCVSSMap is the value of vendor_attributes[AttrCVSS], keyed by
// scoring source.
type VendorCVSSMap map[string]VendorCVSS

// ParseVendorCVSS reads a vendor_attributes[AttrCVSS] value in either of
// the forms it can have in memory: the typed VendorCVSSMap a driver
// produced, or the generic map[string]any that results from decoding a
// report's JSON (or from a driver that builds the map by hand). Entries
// that carry no score and values of any other type are skipped; the result
// is nil when nothing usable remains.
func ParseVendorCVSS(v any) VendorCVSSMap {
	out := VendorCVSSMap{}
	switch m := v.(type) {
	case VendorCVSSMap:
		for k, e := range m {
			if !e.Empty() {
				out[k] = e
			}
		}
	case map[string]VendorCVSS:
		for k, e := range m {
			if !e.Empty() {
				out[k] = e
			}
		}
	case map[string]map[string]any:
		for k, e := range m {
			if c := parseVendorCVSSEntry(e); !c.Empty() {
				out[k] = c
			}
		}
	case map[string]any:
		for k, e := range m {
			if em, ok := e.(map[string]any); ok {
				if c := parseVendorCVSSEntry(em); !c.Empty() {
					out[k] = c
				}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseVendorCVSSEntry(e map[string]any) VendorCVSS {
	var c VendorCVSS
	if f, ok := e["V3Score"].(float64); ok {
		c.V3Score = &f
	}
	if f, ok := e["V2Score"].(float64); ok {
		c.V2Score = &f
	}
	c.V3Vector, _ = e["V3Vector"].(string)
	c.V2Vector, _ = e["V2Vector"].(string)
	return c
}

// VulnerabilityItem is one finding in a ScanReport.
type VulnerabilityItem struct {
	ID               string         `json:"id"`
	Pkg              string         `json:"package"`
	Version          string         `json:"version"`
	FixVersion       string         `json:"fix_version,omitempty"`
	Severity         Severity       `json:"severity"`
	Description      string         `json:"description"`
	Links            []string       `json:"links"`
	Layer            *Layer         `json:"layer,omitempty"`
	PreferredCVSS    *CVSSDetails   `json:"preferred_cvss,omitempty"`
	CweIDs           []string       `json:"cwe_ids,omitempty"`
	VendorAttributes map[string]any `json:"vendor_attributes,omitempty"`
}

// ScanReport is the body of GET /api/v1/scan/{id}/report for both
// vulnerability report MIME types.
type ScanReport struct {
	GeneratedAt     time.Time           `json:"generated_at"`
	Artifact        Artifact            `json:"artifact"`
	Scanner         Scanner             `json:"scanner"`
	Severity        Severity            `json:"severity"`
	Vulnerabilities []VulnerabilityItem `json:"vulnerabilities"`
}

// Error is the body of every non-2xx answer.
type Error struct {
	Message string `json:"message"`
}

// ErrorResponse wraps Error as the spec requires: {"error": {"message": ...}}.
type ErrorResponse struct {
	Error Error `json:"error"`
}
