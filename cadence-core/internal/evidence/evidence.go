package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/AzzCraft/cadence-oss/cadence-core/internal/signing"
)

const (
	SchemaVersionV1 = "1.0.0"
)

var (
	protocolV1 = regexp.MustCompile(`^1\.(0|[1-9]\d*)\.(0|[1-9]\d*)$`)
	shaRe      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type Correlation struct {
	RequestID string `json:"requestId,omitempty"`
	TraceID   string `json:"traceId,omitempty"`
}

type Pipeline struct {
	ID string `json:"id"`
}

type Algorithm struct {
	Version string `json:"version"`
	Build   string `json:"build,omitempty"`
}

type ConfigRef struct {
	ProfileID  string `json:"profileId"`
	ConfigID   string `json:"configId,omitempty"`
	ConfigHash string `json:"configHash,omitempty"`
}

type InputRef struct {
	RawInputID string `json:"rawInputId"`
	InputHash  string `json:"inputHash,omitempty"`
	SnapshotID string `json:"snapshotId,omitempty"`
}

type Determinism struct {
	Tier        string         `json:"tier"`
	Seed        int64          `json:"seed,omitempty"`
	Concurrency map[string]any `json:"concurrency,omitempty"`
}

type BudgetTermination struct {
	Code string `json:"code"`
}

type Budget struct {
	Scope       string             `json:"scope"`
	Allocated   map[string]float64 `json:"allocated"`
	Consumed    map[string]float64 `json:"consumed"`
	Remaining   map[string]float64 `json:"remaining"`
	Termination BudgetTermination  `json:"termination"`
	Children    []Budget           `json:"children"`
}

type Diagnostics struct {
	Codes    []string           `json:"codes"`
	KV       map[string]any     `json:"kv,omitempty"`
	Counters map[string]float64 `json:"counters,omitempty"`
	Notes    []string           `json:"notes,omitempty"`
}

type StageSummary struct {
	StageID string   `json:"stageId"`
	Status  string   `json:"status"`
	TimeMs  float64  `json:"timeMs"`
	Codes   []string `json:"codes"`
}

type ErrorEnvelope struct {
	Code        string         `json:"code"`
	Kind        string         `json:"kind"`
	Message     string         `json:"message"`
	Retryable   *bool          `json:"retryable"`
	Details     map[string]any `json:"details,omitempty"`
	Correlation *Correlation   `json:"correlation,omitempty"`
}

type ManifestRef struct {
	RunID        string `json:"runId"`
	ManifestHash string `json:"manifestHash"`
}

// AuditMeta holds wall-clock timestamps and host-specific metadata that are
// explicitly NOT part of the deterministic identity of a run.  They exist for
// audit, traceability, and operational diagnostics only.
type AuditMeta struct {
	CreatedAt  string `json:"createdAt"`
	FinishedAt string `json:"finishedAt,omitempty"`
	HostID     string `json:"hostId,omitempty"`
}

type RunManifest struct {
	SchemaVersion   string            `json:"schemaVersion"`
	RunID           string            `json:"runId"`
	CreatedAt       string            `json:"createdAt"`
	AuditMeta       *AuditMeta        `json:"auditMeta,omitempty"`
	Correlation     *Correlation      `json:"correlation,omitempty"`
	Pipeline        Pipeline          `json:"pipeline"`
	Algorithm       Algorithm         `json:"algorithm"`
	Contracts       map[string]string `json:"contracts"`
	Config          ConfigRef         `json:"config"`
	InputRef        InputRef          `json:"inputRef"`
	SideEffectsMode string            `json:"sideEffectsMode"`
	Determinism     Determinism       `json:"determinism"`
	Budget          Budget            `json:"budget"`
	StageSummaries  []StageSummary    `json:"stageSummaries,omitempty"`
	Diagnostics     *Diagnostics      `json:"diagnostics,omitempty"`
}

type PipelineResult struct {
	SchemaVersion  string         `json:"schemaVersion"`
	RunID          string         `json:"runId"`
	Pipeline       Pipeline       `json:"pipeline"`
	Status         string         `json:"status"`
	Output         map[string]any `json:"output,omitempty"`
	Warnings       []string       `json:"warnings,omitempty"`
	StageSummaries []StageSummary `json:"stageSummaries,omitempty"`
	Budget         Budget         `json:"budget"`
	Diagnostics    *Diagnostics   `json:"diagnostics,omitempty"`
	ManifestRef    ManifestRef    `json:"manifestRef"`
	Error          *ErrorEnvelope `json:"error,omitempty"`
	// Extensions (allowed): callers may add extra JSON fields by embedding them in Output/Diagnostics.
}

type JobEnvelope struct {
	SchemaVersion   string         `json:"schemaVersion"`
	JobID           string         `json:"jobId"`
	JobType         string         `json:"jobType"`
	Status          string         `json:"status"`
	CreatedAt       string         `json:"createdAt"`
	UpdatedAt       string         `json:"updatedAt"`
	StartedAt       string         `json:"startedAt,omitempty"`
	FinishedAt      string         `json:"finishedAt,omitempty"`
	Correlation     *Correlation   `json:"correlation,omitempty"`
	ProfileID       string         `json:"profileId"`
	ConfigID        string         `json:"configId,omitempty"`
	ConfigHash      string         `json:"configHash,omitempty"`
	SideEffectsMode string         `json:"sideEffectsMode"`
	InputRef        *InputRef      `json:"inputRef,omitempty"`
	Runs            []JobRun       `json:"runs"`
	Diagnostics     *Diagnostics   `json:"diagnostics,omitempty"`
	Error           *ErrorEnvelope `json:"error,omitempty"`
}

type JobRun struct {
	Attempt     int            `json:"attempt"`
	StartedAt   string         `json:"startedAt"`
	FinishedAt  string         `json:"finishedAt"`
	ManifestRef ManifestRef    `json:"manifestRef"`
	Result      PipelineResult `json:"result"`
}

func CanonicalJSON(v any) ([]byte, error) {
	// encoding/json provides deterministic ordering for map keys.
	return json.Marshal(v)
}

func Sha256Prefixed(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func WriteCanonicalJSON(path string, v any) (string, error) {
	b, err := CanonicalJSON(v)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	// Hash is computed on the exact canonical bytes we write to disk.
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return "", err
	}
	return Sha256Prefixed(b), nil
}

// ValidateNativeRecords checks the CLI's deterministic representations. Only
// these records may omit telemetry. Never infer the profile from missing data.
func ValidateNativeRecords(m RunManifest, r PipelineResult, j JobEnvelope) error {
	if err := validateRunManifest(m, true); err != nil {
		return err
	}
	if err := validatePipelineResult(r, true); err != nil {
		return err
	}
	return validateJobEnvelope(j, true)
}

func validateConfig(cfg ConfigRef, path string) error {
	if strings.TrimSpace(cfg.ProfileID) == "" {
		return fmt.Errorf("%s.profileId is required", path)
	}
	if strings.TrimSpace(cfg.ConfigID) == "" && cfg.ConfigHash == "" {
		return fmt.Errorf("%s must include configId or configHash", path)
	}
	if cfg.ConfigHash != "" && !shaRe.MatchString(cfg.ConfigHash) {
		return fmt.Errorf("%s.configHash must be sha256:..., got %q", path, cfg.ConfigHash)
	}
	return nil
}

func ValidateRunManifest(m RunManifest) error {
	return validateRunManifest(m, false)
}

func validateRunManifest(m RunManifest, native bool) error {
	if !protocolV1.MatchString(m.SchemaVersion) {
		return fmt.Errorf("unsupported runManifest.schemaVersion %q", m.SchemaVersion)
	}
	if strings.TrimSpace(m.RunID) == "" {
		return errors.New("runManifest.runId is required")
	}
	if !native || m.CreatedAt != "" {
		if _, err := time.Parse(time.RFC3339, m.CreatedAt); err != nil {
			return fmt.Errorf("runManifest.createdAt must be RFC3339, got %q", m.CreatedAt)
		}
	} else if m.AuditMeta != nil && m.AuditMeta.CreatedAt != "" {
		if _, err := time.Parse(time.RFC3339, m.AuditMeta.CreatedAt); err != nil {
			return fmt.Errorf("runManifest.auditMeta.createdAt must be RFC3339, got %q", m.AuditMeta.CreatedAt)
		}
	}
	if m.Pipeline.ID == "" {
		return errors.New("runManifest.pipeline.id is required")
	}
	if m.Algorithm.Version == "" {
		return errors.New("runManifest.algorithm.version is required")
	}
	if m.Contracts == nil {
		return errors.New("runManifest.contracts is required")
	}
	if err := validateConfig(m.Config, "runManifest.config"); err != nil {
		return err
	}
	if m.InputRef.RawInputID == "" {
		return errors.New("runManifest.inputRef.rawInputId is required")
	}
	if m.InputRef.InputHash == "" && strings.TrimSpace(m.InputRef.SnapshotID) == "" {
		return errors.New("runManifest.inputRef must include inputHash or snapshotId")
	}
	if m.InputRef.InputHash != "" && !shaRe.MatchString(m.InputRef.InputHash) {
		return fmt.Errorf("runManifest.inputRef.inputHash must be sha256:..., got %q", m.InputRef.InputHash)
	}
	switch m.SideEffectsMode {
	case "dryRun", "sandbox", "live":
	default:
		return fmt.Errorf("runManifest.sideEffectsMode invalid: %q", m.SideEffectsMode)
	}
	switch m.Determinism.Tier {
	case "tier0", "tier1", "tier2":
	default:
		return fmt.Errorf("runManifest.determinism.tier invalid: %q", m.Determinism.Tier)
	}
	return validateBudget(m.Budget, "runManifest.budget", native)
}

func ValidatePipelineResult(r PipelineResult) error {
	return validatePipelineResult(r, false)
}

func validatePipelineResult(r PipelineResult, native bool) error {
	if !protocolV1.MatchString(r.SchemaVersion) {
		return fmt.Errorf("unsupported pipelineResult.schemaVersion %q", r.SchemaVersion)
	}
	if strings.TrimSpace(r.RunID) == "" {
		return errors.New("pipelineResult.runId is required")
	}
	if r.Pipeline.ID == "" {
		return errors.New("pipelineResult.pipeline.id is required")
	}
	switch r.Status {
	case "ok", "degraded":
	case "error", "cancelled":
		if r.Error == nil || strings.TrimSpace(r.Error.Code) == "" || strings.TrimSpace(r.Error.Message) == "" || r.Error.Retryable == nil {
			return fmt.Errorf("pipelineResult.error details required for %s", r.Status)
		}
		switch r.Error.Kind {
		case "invalidArgument", "unauthorized", "forbidden", "notFound", "conflict", "rateLimited", "timeout", "unavailable", "internal":
		default:
			return fmt.Errorf("pipelineResult.error.kind invalid: %q", r.Error.Kind)
		}
	default:
		return fmt.Errorf("pipelineResult.status invalid: %q", r.Status)
	}
	if r.RunID != r.ManifestRef.RunID {
		return errors.New("pipelineResult.runId must match manifestRef.runId")
	}
	if !shaRe.MatchString(r.ManifestRef.ManifestHash) {
		return fmt.Errorf("pipelineResult.manifestRef.manifestHash must be sha256:..., got %q", r.ManifestRef.ManifestHash)
	}
	return validateBudget(r.Budget, "pipelineResult.budget", native)
}

func ValidateJobEnvelope(j JobEnvelope) error {
	return validateJobEnvelope(j, false)
}

func validateJobEnvelope(j JobEnvelope, native bool) error {
	if !protocolV1.MatchString(j.SchemaVersion) {
		return fmt.Errorf("unsupported jobEnvelope.schemaVersion %q", j.SchemaVersion)
	}
	if j.JobID == "" {
		return errors.New("jobEnvelope.jobId is required")
	}
	if j.JobType == "" {
		return errors.New("jobEnvelope.jobType is required")
	}
	switch j.Status {
	case "queued", "running", "succeeded", "failed", "degraded", "cancelled":
	default:
		return fmt.Errorf("jobEnvelope.status invalid: %q", j.Status)
	}
	if !native || j.CreatedAt != "" {
		if _, err := time.Parse(time.RFC3339, j.CreatedAt); err != nil {
			return fmt.Errorf("jobEnvelope.createdAt must be RFC3339, got %q", j.CreatedAt)
		}
	}
	if !native || j.UpdatedAt != "" {
		if _, err := time.Parse(time.RFC3339, j.UpdatedAt); err != nil {
			return fmt.Errorf("jobEnvelope.updatedAt must be RFC3339, got %q", j.UpdatedAt)
		}
	}
	cfg := ConfigRef{ProfileID: j.ProfileID, ConfigID: j.ConfigID, ConfigHash: j.ConfigHash}
	if err := validateConfig(cfg, "jobEnvelope"); err != nil {
		return err
	}
	switch j.SideEffectsMode {
	case "dryRun", "sandbox", "live":
	default:
		return fmt.Errorf("jobEnvelope.sideEffectsMode invalid: %q", j.SideEffectsMode)
	}
	if len(j.Runs) == 0 {
		// A job can be cancelled before its first attempt. A native run
		// inventory always describes an execution and must retain that run.
		if !native && j.Runs != nil && j.Status == "cancelled" {
			return nil
		}
		return errors.New("jobEnvelope.runs must not be empty")
	}
	attempts := make(map[int]bool, len(j.Runs))
	runIDs := make(map[string]bool, len(j.Runs))
	for i, run := range j.Runs {
		if run.Attempt < 1 {
			return fmt.Errorf("jobEnvelope.runs[%d].attempt must be >= 1", i)
		}
		if !native || run.StartedAt != "" {
			if _, err := time.Parse(time.RFC3339, run.StartedAt); err != nil {
				return fmt.Errorf("jobEnvelope.runs[%d].startedAt must be RFC3339", i)
			}
		}
		if !native || run.FinishedAt != "" {
			if _, err := time.Parse(time.RFC3339, run.FinishedAt); err != nil {
				return fmt.Errorf("jobEnvelope.runs[%d].finishedAt must be RFC3339", i)
			}
		}
		if run.ManifestRef.RunID == "" || run.ManifestRef.ManifestHash == "" {
			return fmt.Errorf("jobEnvelope.runs[%d].manifestRef is required", i)
		}
		if !shaRe.MatchString(run.ManifestRef.ManifestHash) {
			return fmt.Errorf("jobEnvelope.runs[%d].manifestRef.manifestHash must be sha256:...", i)
		}
		if err := validatePipelineResult(run.Result, native); err != nil {
			return fmt.Errorf("jobEnvelope.runs[%d].result invalid: %w", i, err)
		}
		if run.Result.ManifestRef.ManifestHash != run.ManifestRef.ManifestHash || run.Result.ManifestRef.RunID != run.ManifestRef.RunID {
			return fmt.Errorf("jobEnvelope.runs[%d] manifestRef mismatch between run and result", i)
		}
		if attempts[run.Attempt] {
			return fmt.Errorf("jobEnvelope.runs[%d] duplicate attempt number", i)
		}
		if runIDs[run.ManifestRef.RunID] {
			return fmt.Errorf("jobEnvelope.runs[%d] duplicate runId", i)
		}
		attempts[run.Attempt] = true
		runIDs[run.ManifestRef.RunID] = true
	}
	return nil
}

func validateBudget(b Budget, path string, native bool) error {
	if native && b.Scope == "" && b.Allocated == nil && b.Consumed == nil && b.Remaining == nil && b.Termination.Code == "" && b.Children == nil {
		return nil
	}
	if b.Scope == "" {
		return fmt.Errorf("%s.scope is required", path)
	}
	if b.Allocated == nil || b.Consumed == nil || b.Remaining == nil || b.Children == nil {
		return fmt.Errorf("%s must include allocated, consumed, remaining and children", path)
	}
	if b.Termination.Code == "" {
		return fmt.Errorf("%s.termination.code is required", path)
	}
	switch b.Termination.Code {
	case "ok", "tokens_exhausted", "time_exhausted", "external_calls_exhausted", "cancelled":
	default:
		return fmt.Errorf("%s.termination.code invalid: %q", path, b.Termination.Code)
	}
	for i, c := range b.Children {
		if err := validateBudget(c, fmt.Sprintf("%s.children[%d]", path, i), false); err != nil {
			return err
		}
	}
	return nil
}

// AuditMetadata contains wall-clock and operator-facing metadata that is
// explicitly separated from the deterministic identity of the evidence bundle.
// These fields MUST NOT influence BundleHash or any deterministic closure check.
type AuditMetadata struct {
	BundleID  string `json:"bundleId"`
	Timestamp string `json:"timestamp"`
	Operator  string `json:"operator,omitempty"`
	Host      string `json:"host,omitempty"`
}

// EvidenceBundle aggregates all evidence artifacts from a single verify run.
// The deterministic identity is defined by SchemaVersion, RunManifestRef,
// PipelineResultRef, ArtifactPaths, and BundleHash. Wall-clock metadata lives
// in the Audit field and MUST NOT affect BundleHash computation.
type EvidenceBundle struct {
	SchemaVersion     string            `json:"schemaVersion"`
	Audit             AuditMetadata     `json:"audit"`
	RunManifestRef    string            `json:"runManifestRef"`
	PipelineResultRef string            `json:"pipelineResultRef"`
	JobEnvelopeRef    string            `json:"jobEnvelopeRef,omitempty"`
	ArtifactPaths     []string          `json:"artifactPaths"`
	BundleHash        string            `json:"bundleHash"`
	Signature         string            `json:"signature,omitempty"`
	ChainProfile      string            `json:"chainProfile,omitempty"`
	ArtifactHashes    map[string]string `json:"artifactHashes,omitempty"`
}

var excludedEvidenceArtifacts = map[string]struct{}{
	"RUN_ID":                  {},
	"RUN_PATH":                {},
	"evidence-bundle.json":    {},
	"replay-package.json":     {},
	"replay-bundle.json":      {},
	"manifest-signature.json": {},
	"bundle-signature.json":   {},
}

func shouldExcludeEvidenceArtifact(rel string) bool {
	rel = filepath.ToSlash(rel)
	if _, excluded := excludedEvidenceArtifacts[rel]; excluded {
		return true
	}
	return strings.HasSuffix(rel, ".signature.json")
}

// BuildEvidenceBundle constructs an EvidenceBundle from the evidence directory.
// It walks the directory, computes a content-addressed hash of all artifacts,
// and returns the assembled bundle.
func BuildEvidenceBundle(evidenceDir string, runManifestRef, pipelineResultRef string) (*EvidenceBundle, error) {
	if evidenceDir == "" {
		return nil, errors.New("evidenceDir is required")
	}
	var paths []string
	err := filepath.Walk(evidenceDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			rel, _ := filepath.Rel(evidenceDir, path)
			if shouldExcludeEvidenceArtifact(rel) {
				return nil
			}
			paths = append(paths, rel)
			if len(paths) > MaxArtifacts {
				return errors.New("artifact count limit")
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walking evidence dir: %w", err)
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		return nil, errors.New("empty evidence inventory")
	}

	hashes, _, err := hashArtifacts(evidenceDir, paths, false)
	if err != nil {
		return nil, err
	}
	bundleHash := signing.BundleHash(hashes)

	return &EvidenceBundle{
		SchemaVersion:  InventoryV2,
		ChainProfile:   NativeChainProfile,
		ArtifactHashes: hashes,
		Audit: AuditMetadata{
			BundleID:  fmt.Sprintf("bundle-%d", time.Now().UnixNano()),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		},
		RunManifestRef:    runManifestRef,
		PipelineResultRef: pipelineResultRef,
		JobEnvelopeRef: func() string {
			if _, ok := hashes["job-envelope.json"]; ok {
				return "job-envelope.json"
			}
			return ""
		}(),
		ArtifactPaths: paths,
		BundleHash:    bundleHash,
	}, nil
}

func hashArtifacts(dir string, paths []string, legacy bool) (map[string]string, string, error) {
	if len(paths) > MaxArtifacts {
		return nil, "", errors.New("artifact count limit")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "", err
	}
	defer root.Close()
	hashes := map[string]string{}
	h := sha256.New()
	var total int64
	for _, p := range paths {
		if _, found := hashes[p]; found {
			return nil, "", errors.New("duplicate artifact path")
		}
		data, err := ReadArtifact(root, p, MaxArtifactBytes)
		if err != nil {
			return nil, "", fmt.Errorf("reading %s: %w", p, err)
		}
		total += int64(len(data))
		if total > MaxTotalArtifactBytes {
			return nil, "", errors.New("total artifact size limit")
		}
		hashes[p] = fileHash(data)
		if legacy {
			h.Write([]byte(p))
			h.Write(data)
		}
	}
	return hashes, "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyBundleIntegrity recomputes the hash of all artifacts in the evidence
// directory and checks it matches the bundle's recorded hash.
func VerifyBundleIntegrity(bundle EvidenceBundle, evidenceDir string) error {
	if !ValidDigest(bundle.BundleHash) {
		return errors.New("bundle has no hash")
	}
	legacy := bundle.SchemaVersion == SchemaVersionV1
	if !legacy && bundle.SchemaVersion != InventoryV2 {
		return errors.New("unsupported inventory version")
	}
	hashes, got, err := hashArtifacts(evidenceDir, bundle.ArtifactPaths, legacy)
	if err != nil {
		return err
	}
	if !legacy {
		if bundle.ChainProfile != NativeChainProfile || len(hashes) != len(bundle.ArtifactHashes) {
			return errors.New("inventory profile or artifact map mismatch")
		}
		for name, hash := range hashes {
			if bundle.ArtifactHashes[name] != hash {
				return fmt.Errorf("artifact digest mismatch: %s", name)
			}
		}
		got = signing.BundleHash(hashes)
	}
	if got != bundle.BundleHash {
		return fmt.Errorf("bundle hash mismatch: expected %s, got %s", bundle.BundleHash, got)
	}
	return nil
}
