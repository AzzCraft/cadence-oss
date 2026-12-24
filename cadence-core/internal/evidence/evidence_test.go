package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func readProtocolFixture(t *testing.T, family string, v any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "cadence-protocol", "fixtures", family, "valid", "basic.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

func TestProtocolRunManifest(t *testing.T) {
	var m RunManifest
	readProtocolFixture(t, "run_manifest", &m)
	if err := ValidateRunManifest(m); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*RunManifest){
		"version":   func(v *RunManifest) { v.SchemaVersion = "9.0.0" },
		"createdAt": func(v *RunManifest) { v.CreatedAt = "" },
		"budget":    func(v *RunManifest) { v.Budget = Budget{} },
		"config":    func(v *RunManifest) { v.Config.ConfigID = " " },
		"snapshot":  func(v *RunManifest) { v.InputRef.InputHash, v.InputRef.SnapshotID = "", " " },
	} {
		bad := m
		edit(&bad)
		if ValidateRunManifest(bad) == nil {
			t.Errorf("accepted invalid %s", name)
		}
	}
}

func TestProtocolJobAttempts(t *testing.T) {
	var job JobEnvelope
	readProtocolFixture(t, "job_envelope", &job)
	if err := ValidateJobEnvelope(job); err != nil {
		t.Fatal(err)
	}
	beforeStart := job
	beforeStart.Status, beforeStart.Runs = "cancelled", []JobRun{}
	if err := ValidateJobEnvelope(beforeStart); err != nil {
		t.Fatalf("cancelled before starting: %v", err)
	}
	beforeStart.Status = "succeeded"
	if ValidateJobEnvelope(beforeStart) == nil {
		t.Fatal("accepted success without a run")
	}
	job.ConfigID = ""
	if ValidateJobEnvelope(job) == nil {
		t.Fatal("accepted job without configuration")
	}
	job.ConfigHash = job.Runs[0].ManifestRef.ManifestHash
	retry := job.Runs[0]
	retry.Attempt = 2
	retry.ManifestRef.RunID, retry.Result.ManifestRef.RunID = "retry", "retry"
	job.Runs = append(job.Runs, retry)
	if ValidateJobEnvelope(job) == nil {
		t.Fatal("accepted a result from another attempt")
	}
	job.Runs[1].Result.RunID = "retry"
	for _, status := range []string{"cancelled", "error"} {
		result := &job.Runs[0].Result
		result.Status, result.Error = status, nil
		if ValidateJobEnvelope(job) == nil {
			t.Errorf("accepted %s without details", status)
		}
		result.Error = &ErrorEnvelope{Code: "timeout", Kind: "timeout", Message: "Time limit reached", Retryable: new(false)}
		if err := ValidateJobEnvelope(job); err != nil {
			t.Fatal(err)
		}
	}
	for name, edit := range map[string]func(*JobEnvelope){
		"copied run":        func(j *JobEnvelope) { j.Runs[1] = j.Runs[0] },
		"duplicate attempt": func(j *JobEnvelope) { j.Runs[1].Attempt = j.Runs[0].Attempt },
		"duplicate runId": func(j *JobEnvelope) {
			id := j.Runs[0].Result.RunID
			r := &j.Runs[1]
			r.ManifestRef.RunID, r.Result.ManifestRef.RunID, r.Result.RunID = id, id, id
		},
		"version":           func(j *JobEnvelope) { j.SchemaVersion = "9.0.0" },
		"empty code":        func(j *JobEnvelope) { j.Runs[0].Result.Error.Code = " " },
		"unknown kind":      func(j *JobEnvelope) { j.Runs[0].Result.Error.Kind = "other" },
		"empty message":     func(j *JobEnvelope) { j.Runs[0].Result.Error.Message = "" },
		"missing retryable": func(j *JobEnvelope) { j.Runs[0].Result.Error.Retryable = nil },
		"result version":    func(j *JobEnvelope) { j.Runs[0].Result.SchemaVersion = "9.0.0" },
		"result budget":     func(j *JobEnvelope) { j.Runs[0].Result.Budget = Budget{} },
		"createdAt":         func(j *JobEnvelope) { j.CreatedAt = "" },
		"startedAt":         func(j *JobEnvelope) { j.Runs[0].StartedAt = "" },
	} {
		bad := job
		bad.Runs = append([]JobRun(nil), job.Runs...)
		detail := *bad.Runs[0].Result.Error
		bad.Runs[0].Result.Error = &detail
		edit(&bad)
		if ValidateJobEnvelope(bad) == nil {
			t.Errorf("accepted invalid %s", name)
		}
	}
}

func TestNativeRecordsStillRequireRunEvidence(t *testing.T) {
	var m RunManifest
	var j JobEnvelope
	readProtocolFixture(t, "run_manifest", &m)
	readProtocolFixture(t, "job_envelope", &j)
	m.CreatedAt, m.Budget = "", Budget{}
	j.CreatedAt, j.UpdatedAt = "", ""
	j.Runs[0].StartedAt, j.Runs[0].FinishedAt = "", ""
	j.Runs[0].Result.Budget = Budget{}
	r := j.Runs[0].Result
	if err := ValidateNativeRecords(m, r, j); err != nil {
		t.Fatal(err)
	}
	j.Status, j.Runs[0].Result.Status = "cancelled", "cancelled"
	if ValidateNativeRecords(m, r, j) == nil {
		t.Fatal("accepted cancelled native attempt without error")
	}
	j.Runs = []JobRun{}
	if ValidateNativeRecords(m, r, j) == nil {
		t.Fatal("accepted native run inventory without an attempt")
	}
}

func TestBuildAndVerifyEvidenceBundle(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(`{"ok":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.json"), []byte(`{"ok":false}`), 0o644); err != nil {
		t.Fatal(err)
	}

	bundle, err := BuildEvidenceBundle(dir, "run-1", "pipeline-1")
	if err != nil {
		t.Fatal(err)
	}
	if bundle.BundleHash == "" {
		t.Fatal("bundle hash should not be empty")
	}
	if len(bundle.ArtifactPaths) != 2 {
		t.Fatalf("expected 2 artifacts, got %d", len(bundle.ArtifactPaths))
	}

	if err := VerifyBundleIntegrity(*bundle, dir); err != nil {
		t.Fatalf("integrity check failed: %v", err)
	}
}

func TestVerifyBundleIntegrityDetectsTampering(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.json"), []byte(`original`), 0o644); err != nil {
		t.Fatal(err)
	}

	bundle, err := BuildEvidenceBundle(dir, "run-2", "pipeline-2")
	if err != nil {
		t.Fatal(err)
	}

	// tamper
	os.WriteFile(filepath.Join(dir, "x.json"), []byte(`tampered`), 0o644)

	if err := VerifyBundleIntegrity(*bundle, dir); err == nil {
		t.Fatal("expected integrity error after tampering")
	}
}

func TestBuildEvidenceBundleEmptyDir(t *testing.T) {
	dir := t.TempDir()
	// No run-manifest.json or pipeline-result.json
	_, err := BuildEvidenceBundle(dir, "run-manifest.json", "pipeline-result.json")
	if err == nil {
		t.Fatal("empty completed-run inventory must be rejected; only the generic chain helper retains empty-chain semantics")
	}
}

func TestVerifyBundleIntegrityRejectsTamper(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(dir+"/a.json", []byte(`{"x":1}`), 0o644)
	bundle, _ := BuildEvidenceBundle(dir, "a.json", "")
	// Tamper with path list
	bundle.ArtifactPaths = append(bundle.ArtifactPaths, "ghost.json")
	err := VerifyBundleIntegrity(*bundle, dir)
	if err == nil {
		t.Fatal("expected integrity failure after tampering artifact paths")
	}
}

func TestBuildEvidenceBundleExcludesDerivedArtifacts(t *testing.T) {
	dir := t.TempDir()
	for rel, content := range map[string]string{
		"a.json":                  `{"x":1}`,
		"evidence-bundle.json":    `{"bundleId":"stale"}`,
		"replay-package.json":     `{"bundleId":"stale"}`,
		"replay-bundle.json":      `{"bundleId":"stale"}`,
		"manifest-signature.json": `{"signature":"stale"}`,
		"bundle-signature.json":   `{"signature":"stale"}`,
		"a.json.signature.json":   `{"signature":"stale"}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	bundle, err := BuildEvidenceBundle(dir, "run-manifest.json", "pipeline-result.json")
	if err != nil {
		t.Fatal(err)
	}

	if len(bundle.ArtifactPaths) != 1 {
		t.Fatalf("expected only primary artifacts in bundle, got %d", len(bundle.ArtifactPaths))
	}
	if bundle.ArtifactPaths[0] != "a.json" {
		t.Fatalf("unexpected artifact captured: %s", bundle.ArtifactPaths[0])
	}
}
