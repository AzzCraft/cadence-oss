"""Published plugin metadata and the existing manifest-check entry point."""

from __future__ import annotations

import copy
import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource


PROTOCOL = Path(__file__).resolve().parents[1]
PLUGINS = PROTOCOL.parent / "cadence-plugins"
spec = importlib.util.spec_from_file_location("plugin_manifest_validator", PROTOCOL / "tools/validate.py")
validators = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validators)


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _schema_validator(path):
    schema = _read(path)
    common = _read(PROTOCOL / "schemas/common.schema.json")
    registry = Registry().with_resource(common["$id"], Resource.from_contents(common))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, registry=registry)


def _descriptor():
    return _read(PROTOCOL / "examples/plugin_manifest.example.json")


@pytest.mark.parametrize("manifest", sorted((PLUGINS / "manifests").glob("*.json")), ids=lambda p: p.stem)
def test_plugin_manifest_contract_published_manifests(manifest):
    payload = _read(manifest)
    for root in (PROTOCOL, PLUGINS):
        _schema_validator(root / "schemas/plugin_manifest.schema.json").validate(payload)
    validators.validate_plugin_manifest(payload)
    entry = payload.get("entryPoint", payload.get("entrypoint"))
    assert (manifest.parent / entry).resolve().is_file()


@pytest.mark.parametrize("entry_keys", [("entryPoint",), ("entrypoint",), ("entryPoint", "entrypoint")])
def test_plugin_manifest_contract_minimal_descriptor_and_aliases(entry_keys):
    payload = _descriptor()
    entry = payload.pop("entryPoint")
    payload.update({key: entry for key in entry_keys})
    for root in (PROTOCOL, PLUGINS):
        _schema_validator(root / "schemas/plugin_manifest.schema.json").validate(payload)
    validators.validate_plugin_manifest(payload)


@pytest.mark.parametrize("field,value", [
    ("runtime", {"language": "python"}),
    ("runtime", 7),
    ("capabilities", [7]),
    ("permissions", {"network": "false"}),
    ("permissions", {"network": False, "envRead": [7]}),
    ("permissions", {"network": False, "filesystem": {"write": "out/**"}}),
    ("permissions", {"network": False, "unrecognizedSecurityFlag": True}),
    ("compatWindow", {"minProtocol": 7}),
    ("unrecognizedSecurityFlag", True),
])
def test_plugin_manifest_contract_rejects_wrong_types_and_unknown_fields(field, value):
    payload = _descriptor()
    payload[field] = value
    with pytest.raises(ValueError):
        validators.validate_plugin_manifest(payload)


def test_plugin_manifest_contract_rejects_ambiguous_entry_keys():
    payload = _descriptor()
    payload["entrypoint"] = "different-entry.py"
    with pytest.raises(ValueError, match="entryPoint.*entrypoint"):
        validators.validate_plugin_manifest(payload)


@pytest.fixture
def manifest_checkout(tmp_path):
    """Copy only inputs needed by the real manifest-check command."""
    plugins = tmp_path / "cadence-plugins"
    paths = ["scripts/verify", "schemas/plugin_manifest.schema.json"]
    paths += [str(path.relative_to(PLUGINS)) for path in (PLUGINS / "manifests").glob("*.json")]
    paths += ["plugins/python/plugin.py", "plugins/ts/index.mjs", "bridge/eslint/index.mjs",
              "bridge/prettier/index.mjs", "bridge/ruff/plugin.py"]
    for relative in paths:
        target = plugins / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PLUGINS / relative, target)
    protocol = tmp_path / "cadence-protocol"
    for relative in ("tools/validate.py", "schemas/plugin_manifest.schema.json", "schemas/common.schema.json"):
        target = protocol / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PROTOCOL / relative, target)
    return plugins


def _verify_manifests(root):
    return subprocess.run(["bash", str(root / "scripts/verify"), "--manifests-only"],
                          cwd=root.parent, text=True, capture_output=True, check=False)


def test_plugin_manifest_contract_manifest_entrypoint_accepts_published_set(manifest_checkout):
    result = _verify_manifests(manifest_checkout)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "all manifests valid" in result.stdout


@pytest.mark.parametrize("change,message", [
    ("network-enabled", "permissions.network must be false"),
    ("missing-permissions", "missing keys: ['permissions']"),
    ("missing-env-read", "permissions.envRead missing"),
    ("missing-min-protocol", "compatWindow missing minProtocol"),
    ("missing-entry-file", "entrypoint file does not exist"),
    ("wrong-runtime-type", "7 is not of type 'string'"),
    ("unknown-field", "unrecognizedSecurityFlag"),
    ("ambiguous-entry-keys", "entryPoint and entrypoint must agree"),
])
def test_plugin_manifest_contract_manifest_entrypoint_refuses_invalid_set(manifest_checkout, change, message):
    path = manifest_checkout / "manifests/cadence-plugin-python.json"
    payload = copy.deepcopy(_read(path))
    if change == "network-enabled":
        payload["permissions"]["network"] = True
    elif change == "missing-permissions":
        payload.pop("permissions")
    elif change == "missing-env-read":
        payload["permissions"].pop("envRead")
    elif change == "missing-min-protocol":
        payload["compatWindow"].pop("minProtocol")
    elif change == "missing-entry-file":
        payload["entrypoint"] = "missing.py"
    elif change == "wrong-runtime-type":
        payload["runtime"] = 7
    elif change == "unknown-field":
        payload["unrecognizedSecurityFlag"] = True
    elif change == "ambiguous-entry-keys":
        payload["entryPoint"] = "different-entry.py"
    path.write_text(json.dumps(payload), encoding="utf-8")
    result = _verify_manifests(manifest_checkout)
    assert result.returncode != 0, result.stdout + result.stderr
    assert message in result.stdout + result.stderr
    assert "self-test ts + python" not in result.stdout
