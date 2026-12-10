package harbor

import (
	"encoding/json"
	"testing"
)

// Baseline test: always green, so the workspace has a test suite from
// the very first run (coderplus treats "no tests" as unmeasured).
func TestSeverityRankOrder(t *testing.T) {
	order := []Severity{SevUnknown, SevNegligible, SevLow, SevMedium, SevHigh, SevCritical}
	for i := 1; i < len(order); i++ {
		if order[i].Rank() <= order[i-1].Rank() {
			t.Fatalf("%s must rank above %s", order[i], order[i-1])
		}
	}
}

func TestVendorCVSSJSONShapeMatchesHarborPortal(t *testing.T) {
	s := func(x float64) *float64 { return &x }
	m := VendorCVSSMap{
		"nvd":    {V3Score: s(9.8), V3Vector: "CVSS:3.1/x", V2Score: s(7.5), V2Vector: "AV:N"},
		"redhat": {V3Score: s(0), V3Vector: "zero is a score, not an absent one"},
		"v2only": {V2Score: s(4.3)},
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"nvd":{"V3Score":9.8,"V3Vector":"CVSS:3.1/x","V2Score":7.5,"V2Vector":"AV:N"},` +
		`"redhat":{"V3Score":0,"V3Vector":"zero is a score, not an absent one"},` +
		`"v2only":{"V2Score":4.3}}`
	if string(raw) != want {
		t.Errorf("shape:\n %s\nwant\n %s", raw, want)
	}
	if AttrCVSS != "CVSS" {
		t.Errorf("the portal looks for the key CVSS, got %q", AttrCVSS)
	}
}

func TestParseVendorCVSS(t *testing.T) {
	s := func(x float64) *float64 { return &x }
	typed := VendorCVSSMap{"nvd": {V3Score: s(5)}, "empty": {V3Vector: "vector only"}}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(`{"nvd":{"V3Score":6.5,"V3Vector":"v","V2Score":3.1,"V2Vector":"w"},"junk":7,"none":{"V3Vector":"x"}}`), &decoded); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		in   any
		keys int
		nvd3 float64
	}{
		"typed map":            {typed, 1, 5},
		"plain map of structs": {map[string]VendorCVSS{"nvd": {V3Score: s(5)}}, 1, 5},
		"decoded JSON":         {decoded, 1, 6.5},
		"hand built":           {map[string]map[string]any{"nvd": {"V3Score": 5.0}}, 1, 5},
		"nil":                  {nil, 0, 0},
		"wrong type":           {"nvd", 0, 0},
		"empty map":            {VendorCVSSMap{}, 0, 0},
	} {
		got := ParseVendorCVSS(tc.in)
		if len(got) != tc.keys {
			t.Errorf("%s: %d entries (%v), want %d", name, len(got), got, tc.keys)
			continue
		}
		if tc.keys > 0 && (got["nvd"].V3Score == nil || *got["nvd"].V3Score != tc.nvd3) {
			t.Errorf("%s: nvd = %+v, want V3Score %v", name, got["nvd"], tc.nvd3)
		}
	}
	if got := ParseVendorCVSS(decoded); got["nvd"].V2Vector != "w" || *got["nvd"].V2Score != 3.1 {
		t.Errorf("decoded entry lost its v2 half: %+v", got["nvd"])
	}
}
