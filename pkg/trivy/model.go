// Package trivy drives the Trivy CLI as a scanner engine and maps its
// report onto Harbor items. The types mirror the subset of Trivy's JSON
// report (schema version 2) that the adapter consumes.
package trivy

// Report is the top level of `trivy image --format json`.
type Report struct {
	SchemaVersion int      `json:"SchemaVersion"`
	ArtifactName  string   `json:"ArtifactName"`
	ArtifactType  string   `json:"ArtifactType"`
	Results       []Result `json:"Results"`
}

// Result is one scanned target inside the image (an OS package set or a
// language/binary package set).
type Result struct {
	Target          string          `json:"Target"`
	Class           string          `json:"Class"`
	Type            string          `json:"Type"`
	Vulnerabilities []Vulnerability `json:"Vulnerabilities"`
}

// Vulnerability is one finding.
type Vulnerability struct {
	VulnerabilityID  string          `json:"VulnerabilityID"`
	VendorIDs        []string        `json:"VendorIDs,omitempty"`
	PkgID            string          `json:"PkgID,omitempty"`
	PkgName          string          `json:"PkgName"`
	PkgIdentifier    PkgIdentifier   `json:"PkgIdentifier,omitempty"`
	InstalledVersion string          `json:"InstalledVersion"`
	FixedVersion     string          `json:"FixedVersion,omitempty"`
	Status           string          `json:"Status,omitempty"`
	Layer            Layer           `json:"Layer,omitempty"`
	PrimaryURL       string          `json:"PrimaryURL,omitempty"`
	DataSource       *DataSource     `json:"DataSource,omitempty"`
	Title            string          `json:"Title,omitempty"`
	Description      string          `json:"Description,omitempty"`
	Severity         string          `json:"Severity"`
	CweIDs           []string        `json:"CweIDs,omitempty"`
	VendorSeverity   map[string]int  `json:"VendorSeverity,omitempty"`
	CVSS             map[string]CVSS `json:"CVSS,omitempty"`
	References       []string        `json:"References,omitempty"`
	PublishedDate    string          `json:"PublishedDate,omitempty"`
	LastModifiedDate string          `json:"LastModifiedDate,omitempty"`
}

// PkgIdentifier carries the package URL of the affected package.
type PkgIdentifier struct {
	PURL string `json:"PURL,omitempty"`
	UID  string `json:"UID,omitempty"`
}

// Layer is the image layer a finding was made in.
type Layer struct {
	Digest string `json:"Digest,omitempty"`
	DiffID string `json:"DiffID,omitempty"`
}

// DataSource names the advisory database an entry came from.
type DataSource struct {
	ID   string `json:"ID,omitempty"`
	Name string `json:"Name,omitempty"`
	URL  string `json:"URL,omitempty"`
}

// CVSS holds one vendor's scores for a finding.
type CVSS struct {
	V2Vector  string  `json:"V2Vector,omitempty"`
	V3Vector  string  `json:"V3Vector,omitempty"`
	V40Vector string  `json:"V40Vector,omitempty"`
	V2Score   float64 `json:"V2Score,omitempty"`
	V3Score   float64 `json:"V3Score,omitempty"`
	V40Score  float64 `json:"V40Score,omitempty"`
}
