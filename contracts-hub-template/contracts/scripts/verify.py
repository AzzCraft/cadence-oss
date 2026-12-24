#!/usr/bin/env python3
"""Standalone, offline validation of the contracts delivered in this template."""
import json
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
schemas = {}
resources = []
for path in sorted((ROOT / "schemas").glob("*.schema.json")):
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    resource = Resource.from_contents(schema)
    resources.extend([(schema["$id"], resource), (path.resolve().as_uri(), resource)])
    schemas[path.stem.removesuffix(".schema")] = schema
registry = Registry().with_resources(resources)


def validate(name, value):
    Draft202012Validator(schemas[name], registry=registry, format_checker=FormatChecker()).validate(value)
    if name in {"run_manifest", "pipeline_result", "job_envelope"} and not value["schemaVersion"].startswith("1."):
        raise ValueError("unsupported protocol schemaVersion")
    if name in {"run_manifest", "job_envelope"}:
        cfg = value["config"] if name == "run_manifest" else value
        if not cfg["profileId"].strip() or not (cfg.get("configHash") or cfg.get("configId", "").strip()):
            raise ValueError("profileId and either configId or configHash are required")
    if name == "run_manifest":
        ref = value["inputRef"]
        if not (ref.get("inputHash") or ref.get("snapshotId", "").strip()):
            raise ValueError("inputHash or snapshotId is required")
    if name == "pipeline_result":
        if not value["runId"].strip() or value["runId"] != value["manifestRef"]["runId"]:
            raise ValueError("PipelineResult runId must match manifestRef.runId")
        if value["status"] in {"error", "cancelled"}:
            error = value.get("error")
            if not error or not error["code"].strip() or not error["message"].strip():
                raise ValueError("PipelineResult status implies error must be present with a code and message")
    if name == "job_envelope":
        runs = value["runs"]
        if value["status"] == "succeeded" and not runs:
            raise ValueError("JobEnvelope: succeeded requires at least one run")
        for run in runs:
            validate("pipeline_result", run["result"])
            if run["manifestRef"] != run["result"]["manifestRef"]:
                raise ValueError("JobEnvelope manifest refs must match")
        if len({run["attempt"] for run in runs}) != len(runs):
            raise ValueError("JobEnvelope: duplicate attempt number")
        if len({run["manifestRef"]["runId"] for run in runs}) != len(runs):
            raise ValueError("JobEnvelope: duplicate runId")
    if name == "payment" and (len(value["currency"]) != 3 or not value["currency"].isascii() or not value["currency"].isalpha() or value["currency"] != value["currency"].upper()):
        raise ValueError("currency must be 3-letter uppercase")


def validate_run_manifest(value): return validate("run_manifest", value)
def validate_pipeline_result(value): return validate("pipeline_result", value)
def validate_job_envelope(value): return validate("job_envelope", value)
def validate_payment(value): return validate("payment", value)

fixtures = ROOT / 'fixtures'
semantics = ROOT / 'semantics'
ids_dir = ROOT / 'ids'

pairs = [
  ('run_manifest', validate_run_manifest),
  ('pipeline_result', validate_pipeline_result),
  ('job_envelope', validate_job_envelope),
  ('payment', validate_payment),
]

tot_v = tot_i = 0
for name, fn in pairs:
    if not (semantics / f'{name}.md').is_file(): raise SystemExit(f'missing semantics: {name}.md')
    vdir = fixtures / name / 'valid'
    idir = fixtures / name / 'invalid'
    val = sorted(vdir.glob('*.json'))
    inv = sorted(idir.glob('*.json'))
    if not val or not inv: raise SystemExit(f'fixtures incomplete for {name}')
    for fp in val:
        inst = json.loads(fp.read_text(encoding='utf-8'))
        fn(inst)
    for fp in inv:
        inst = json.loads(fp.read_text(encoding='utf-8'))
        ok = True
        try:
            fn(inst)
        except Exception:
            ok = False
        if ok:
            raise SystemExit(f'invalid fixture unexpectedly valid: {fp}')
    tot_v += len(val)
    tot_i += len(inv)

for fn in ('error_codes.json','job_types.json','stage_ids.json'):
    p = ids_dir / fn
    if not p.is_file(): raise SystemExit(f'missing ids file: {p}')
    arr = json.loads(p.read_text(encoding='utf-8'))
    if not isinstance(arr, list) or not arr: raise SystemExit(f"invalid ids file: {p}")

print(f'OK: valid_fixtures={tot_v} invalid_fixtures={tot_i}')
