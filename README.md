# harbor-scanner-toolkit

Go building blocks for [Harbor](https://goharbor.io) scanner adapters.

Harbor talks to scanners through a small HTTP contract, the
[Pluggable Scanner Adapter API](https://github.com/goharbor/pluggable-scanner-spec).
This module implements everything that contract needs — the wire types, the
asynchronous job handling, the HTTP layer — plus a driver interface so one
adapter can drive several scanning engines and merge their findings into a
single report.

It is the shared foundation of two adapters:

| Adapter | Engines |
|---|---|
| [harbor-scanner-grype](https://github.com/TechPrototyper/harbor-scanner-grype) | Grype |
| [harbor-scanner-ensemble](https://github.com/TechPrototyper/harbor-scanner-ensemble) | Grype and Trivy together, findings merged |

Standard library only. No third-party dependencies.

## Packages

| Package | What it is |
|---|---|
| `pkg/harbor` | Wire types and MIME constants of the Scanner Adapter API v1.0 |
| `pkg/job` | Asynchronous scan jobs between `POST /scan` and `GET /scan/{id}/report`; in-memory store behind a `Store` interface |
| `pkg/engine` | `Driver` interface, a registry, and `RunAll` — every engine in parallel, its own timeout, errors and panics isolated per engine |
| `pkg/api` | `http.Handler` for the whole contract: metadata, scan, report, Accept negotiation, error envelopes |
| `pkg/merge` | Folds the findings of n engines into one deterministic report |
| `pkg/grype` | Driver for the [Grype](https://github.com/anchore/grype) CLI |
| `pkg/trivy` | Driver for the [Trivy](https://github.com/aquasecurity/trivy) CLI |
| `pkg/config` | `SCANNER_*` environment configuration, strict: an invalid value fails at startup |

## Writing a driver

```go
type Driver interface {
    Info(ctx context.Context) (Info, error)
    Scan(ctx context.Context, t Target) ([]harbor.VulnerabilityItem, error)
}
```

A driver returns **Harbor items**, not its engine's raw format. The
engine-specific translation stays with the driver, so the merge only ever
sees one model. Set `vendor_attributes["source"]` to your engine's name, and
`["source_id"]` when you report a finding under a canonical CVE rather than
the identifier your engine used.

Register it, and it takes part in every scan:

```go
reg := engine.NewRegistry()
_ = reg.Register("grype", grype.NewCLIRunner(grype.CLIOptions{}))
_ = reg.Register("trivy", trivy.New(trivy.Options{}))
drivers, err := reg.Select([]string{"grype", "trivy"})
```

The registry rejects two engines whose names share a first letter, because
that letter is the provenance marker in the merged report.

## How the merge decides

Deterministic, no model in the scan path: the same input produces the same
bytes. The merge key is `(canonical ID, normalised package, normalised
version)`.

| Field | Rule |
|---|---|
| `severity` | highest wins |
| `fix_version` | union of the engines' version lists (split on commas, trimmed), deduplicated, sorted as plain strings |
| `description` | longest, prefixed with the provenance marker |
| `links` | union, deduplicated, stable order |
| `preferred_cvss` | highest V3 score and highest V2 score, each with its vector |
| `vendor_attributes.CVSS` | per scoring source, union of both engines; same source in both: higher V3 score (then V2, then engine order) |
| `cwe_ids` | union, sorted |
| `layer` | first non-empty |

Two normalisations carry most of the weight, and both were derived from real
reports rather than guessed:

* **Versions.** Trivy reports Go's standard library as `v1.24.13`, Grype as
  `go1.24.13`. Without stripping the `v` and `go` prefixes, not a single
  stdlib finding merges. On a measured pair of reports this alone moved the
  intersection from 44 to 94 of 115 findings.
* **Identifiers.** Engines report the same vulnerability under a CVE, a GHSA
  or a vendor identifier. Drivers resolve to a CVE where the engine offers
  the mapping, and keep the original in `ids_by_source`.

The same normalisation also folds duplicates **within** one engine: in that
measured report Grype produced 163 matches for 115 distinct findings.

## CVSS in Harbor's portal

Harbor's UI shows the vulnerability column "CVSS3" by iterating
`vendor_attributes.CVSS` and printing `<source>: <V3Score>` for every key,
so the drivers write that map in Trivy's native shape,
`{"nvd": {"V3Score": 9.8, "V3Vector": "...", "V2Score": ..., "V2Vector": "..."}}`
(field names are case-sensitive, absent fields are omitted).
`preferred_cvss` stays as the machine-readable summary.

Trivy's vendor keys are kept as Trivy names them. Grype names a score's
source inconsistently, so the Grype driver maps it: `nvd@nist.gov` is
`nvd`; any other non-empty source keeps its name; an empty source (Grype
leaves it empty for GitHub advisory and distro vendor scores) is named after
the namespace of the record it came from: `nvd:*` is `nvd`, `github:*` is
`ghsa`, `<distro>:distro:...` is the distro (`rhel` is `redhat`), anything
else is `grype`. CVSS 4.0 has no field in Harbor's model; a v4-only
finding stays without a score.

When Grype's vulnerability record has no 3.x/2.x score (distro namespaces
often have none), the score and the description come from the related NVD
record: the one with the same ID as the reported finding, or, for an advisory
that covers several CVEs, the related record with the highest v3 score.
The description is only borrowed when it unambiguously belongs to the
finding.

## Database dates in `/metadata`

Every engine reports the build date of its vulnerability database through
`Driver.Info`, and the server publishes it per engine
(`harbor.scanner-adapter/engine.<name>.db`) and, for Harbor,
as `harbor.scanner-adapter/vulnerability-database-updated-at`: the oldest of
the engines' dates, since a report is only as current as the stalest database
behind it. The engines' answers are cached for `EngineInfoTTL` (10 minutes by
default) and read again after that, so the property follows a refreshed
database without a restart. An engine that cannot tell (no database yet) is
left out; if none can, the property is omitted.

Grype does not print its database in `grype version`; the driver reads it with
`grype db status -o json` (own 10 s timeout, no network). A missing or invalid
database, or any failure of that call, is a warning in the log that carries
Grype's reason and stderr, and "no date". It never fails startup or `/metadata`.

## Provenance

Every merged finding says where it came from, twice. Once for people, as a
prefix on the description, because Harbor's UI does not render vendor
attributes:

* `(*)` — every engine that ran reported it
* `(G)`, `(T)`, `(GT)` — the sorted initials of the engines that did

And once for machines, in `vendor_attributes`:

```json
{
  "sources": ["grype", "trivy"],
  "severity_by_source": {"grype": "Critical", "trivy": "High"},
  "ids_by_source": {"grype": "GHSA-...", "trivy": "CVE-..."},
  "fix_by_source": {"grype": "0.52.0", "trivy": "0.55.0"}
}
```

That second form is what makes a merge auditable: you can reconstruct every
decision without the raw reports.

## Why several engines

Measured on one image, twice, on the same day:

| | Both | Grype only | Trivy only |
|---|---|---|---|
| Grype 0.112, older databases | 94 | 21 | 0 |
| Grype 0.118, current databases | 58 | 1 | 40 |

Which scanner sees more is a property of the database state, not of the
scanner. That is the argument for running several and taking the union.

## License

Apache 2.0.
