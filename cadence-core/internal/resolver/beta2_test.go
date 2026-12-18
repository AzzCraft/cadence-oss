package resolver

import (
	"archive/zip"
	"io"
	"testing"

	"github.com/AzzCraft/cadence-oss/cadence-core/internal/exactjson"
)

// Test-only original bytes from Standard's frozen Beta1 content ZIP. They are
// not a second runtime author and are never synchronized from current catalogs.
func beta1Request(t *testing.T) map[string]any {
	t.Helper()
	archive, err := zip.OpenReader("testdata/beta1_catalogs.zip")
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	input := request(t)
	input["contractIdentity"] = "das-bundle-preview-input/v3"
	for _, file := range archive.File {
		stream, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(stream)
		stream.Close()
		if err != nil {
			t.Fatal(err)
		}
		value, err := exactjson.ParseCatalog(raw)
		if err != nil {
			t.Fatal(err)
		}
		switch file.Name {
		case "standard_modules.json":
			input["catalog"] = value
		case "standard_requirements.json":
			input["requirementsCatalog"] = value
		default:
			t.Fatal("unexpected historical fixture member")
		}
	}
	return input
}

func TestBetaEditionsKeepTheirExactIdentity(t *testing.T) {
	for _, item := range []struct {
		edition string
		input   map[string]any
	}{
		{"1.5.0-beta.1", beta1Request(t)}, {"1.5.0-beta.2", leafRequest(t)},
	} {
		t.Run(item.edition, func(t *testing.T) {
			result, err := Preview(item.input)
			if err != nil {
				t.Fatal(err)
			}
			if result["standardVersion"] != item.edition || result["contractIdentity"] != "das-bundle-preview/v3" || len(result["requirementTrace"].([]any)) != 2723 {
				t.Fatal("edition identity or obligation coverage was lost")
			}
			expected, err := exactjson.DigestCatalog(item.input["requirementsCatalog"])
			if err != nil || result["requirementsCatalogDigest"] != expected {
				t.Fatal("response digest was rebound to another edition")
			}
		})
	}
}

func TestBetaMixedChangedAndFutureCatalogsReject(t *testing.T) {
	for _, fault := range []string{"old-module", "old-requirements", "future", "changed-body", "future-v1"} {
		t.Run(fault, func(t *testing.T) {
			input := leafRequest(t)
			switch fault {
			case "old-module":
				input["catalog"] = beta1Request(t)["catalog"]
			case "old-requirements":
				input["requirementsCatalog"] = beta1Request(t)["requirementsCatalog"]
			case "future", "future-v1":
				input["catalog"].(map[string]any)["standardVersion"] = "1.5.0-beta.99"
				input["requirementsCatalog"].(map[string]any)["standardVersion"] = "1.5.0-beta.99"
				if fault == "future-v1" {
					input["contractIdentity"] = "das-bundle-preview-input/v1"
					delete(input, "requirementsCatalog")
				}
			case "changed-body":
				input["requirementsCatalog"].(map[string]any)["requirements"].([]any)[0].(map[string]any)["strength"] = "MAY"
			}
			if _, err := Preview(input); err == nil {
				t.Fatal("unsupported edition or catalog binding accepted")
			}
		})
	}
}

func TestBetaSignedFactsBindTheSelectedCatalogPair(t *testing.T) {
	for _, edition := range []string{"1.5.0-beta.1", "1.5.0-beta.2"} {
		t.Run(edition, func(t *testing.T) {
			input, payload := factsFixture(t)
			if edition == "1.5.0-beta.2" {
				current := leafRequest(t)
				input["catalog"], input["requirementsCatalog"] = current["catalog"], current["requirementsCatalog"]
				payload["standardVersion"] = edition
				payload["catalogDigest"], _ = exactjson.Digest(input["catalog"])
				payload["requirementsCatalogDigest"], _ = exactjson.DigestCatalog(input["requirementsCatalog"])
				signFacts(t, input, payload, 1)
			}
			result, err := CheckApprovedFacts(input)
			if err != nil {
				t.Fatal(err)
			}
			if result["preview"].(map[string]any)["standardVersion"] != edition {
				t.Fatal("signed edition rebound")
			}
			if edition == "1.5.0-beta.2" {
				// Re-signing a relabeled development catalog cannot make it
				// the published Beta2 catalog.
				originalEnvelope := input["factsEnvelope"]
				input["requirementsCatalog"].(map[string]any)["schemaVersion"] = "3.0.0"
				payload["requirementsCatalogDigest"], _ = exactjson.DigestCatalog(input["requirementsCatalog"])
				signFacts(t, input, payload, 1)
				if _, err := CheckApprovedFacts(input); err == nil || err.Error() != factsRejected("unsupported_catalog").Error() {
					t.Fatalf("expected relabeled Beta2 catalog rejection, got %v", err)
				}
				input["factsEnvelope"] = originalEnvelope
				input["requirementsCatalog"] = beta1Request(t)["requirementsCatalog"]
			} else {
				input["requirementsCatalog"] = leafRequest(t)["requirementsCatalog"]
			}
			if _, err := CheckApprovedFacts(input); err == nil {
				t.Fatal("mixed signed-facts catalog accepted")
			}
		})
	}
}

func TestBeta2BoundaryRationaleDoesNotAliasHistoricalFactsOrWaiveIsolation(t *testing.T) {
	const recommendation = "das.architecture-modularity.domain.unjustified-boundary-merge-or-formalize"
	const isolation = "das.architecture-modularity.ddd.multiple-context-sdmm"
	for _, test := range []struct {
		name, key, expected string
		value               any
	}{
		{"unjustified", "boundary.no_responsibility_rationale", "true", true},
		{"technical-rationale", "boundary.no_responsibility_rationale", "false", false},
		{"not-observed", "", "unknown", nil},
		{"old-fact-is-not-new-evidence", "boundary.no_context_rationale", "unknown", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := leafRequest(t)
			facts := map[string]any{"activity.repo_or_sdmm_boundary": true, "activity.multiple_context_repository": true}
			if test.key != "" {
				facts[test.key] = test.value
			}
			setFacts(input, facts)
			states := leafStates(t, input)
			if states[recommendation] != test.expected || states[isolation] != "true" {
				t.Fatal("boundary rationale lost edition semantics or waived same-repo isolation")
			}
		})
	}
	old := beta1Request(t)
	setFacts(old, map[string]any{"activity.repo_or_sdmm_boundary": true, "boundary.no_context_rationale": true})
	if leafStates(t, old)[recommendation] != "true" {
		t.Fatal("frozen Beta1 fact changed meaning")
	}
}
