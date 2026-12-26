"""Tests for structured recommendation identity and PR reconciliation helpers."""

from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace
from pathlib import Path


ROOT = Path(__file__).resolve().parents[4]
def native(operation, **fields):
    result = subprocess.run(
        [str(ROOT / "target/debug/bos-automation"), "remediation-policy"],
        input=json.dumps({"operation": operation, **fields}),
        text=True, capture_output=True, check=False,
    )
    if result.returncode:
        raise SystemExit(result.returncode)
    return json.loads(result.stdout)
reconcile = SimpleNamespace(
    MARKER="<!-- blackout-secure-remediation:{key} -->",
    structured_marker=lambda key: native("marker", key=key),
    index_open_prs=lambda prs: native("index", prs=prs),
    normalize_recommendations=lambda payload: native("normalize", payload=payload),
    has_validated_patch=lambda item: native("validated_patch", item=item),
)

def main():
    tests = [value for name, value in globals().items() if name.startswith("test_")]
    for test in tests:
        test()
    print(f"Rust remediation compatibility: {len(tests)} checks passed")

def test_structured_marker_round_trips_keys_with_spaces():
    key = "ps010:.github/workflows/ci.yml"
    marker = reconcile.structured_marker(key)
    indexed = reconcile.index_open_prs([{"body": marker}])
    assert indexed[key] == {"body": marker}


def test_open_pr_index_supports_legacy_marker():
    pr = {"body": reconcile.MARKER.format(key="legacy-key")}
    assert reconcile.index_open_prs([pr])["legacy-key"] == pr


def test_open_pr_index_deduplicates_by_stable_key():
    first = {"body": reconcile.structured_marker("same"), "number": 1}
    second = {"body": reconcile.structured_marker("same"), "number": 2}
    assert reconcile.index_open_prs([first, second])["same"]["number"] == 2


def test_normalize_accepts_wrapped_payload_and_defaults_patch_status():
    items = reconcile.normalize_recommendations({
        "recommendations": [{
            "finding_key": "ps010-ci",
            "recommendation": "Add permissions",
        }],
    })
    assert items[0]["patch_status"] == "unavailable"


def test_normalize_rejects_missing_stable_identity():
    try:
        reconcile.normalize_recommendations([{"recommendation": "Review"}])
    except SystemExit:
        pass
    else:
        raise AssertionError("missing finding_key must be rejected")


def test_only_validated_nonempty_patches_are_eligible():
    base = {"finding_key": "key", "recommendation": "Review"}
    assert not reconcile.has_validated_patch({**base, "patch": "diff", "patch_status": "unavailable"})
    assert not reconcile.has_validated_patch({**base, "patch_status": "validated"})
    assert reconcile.has_validated_patch({**base, "patch": "diff", "patch_status": "validated"})

if __name__ == "__main__":
    main()
