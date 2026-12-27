#!/usr/bin/env python3
"""Verify the public mirror's reviewed workflow, action and managed-payload closure."""

import json
import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent

SECRET_FILENAME_PARTS = ("credential", "private-key", "secrets", ".pem")
SECRET_PATTERNS = (
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"^-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----$"),
)
FIXTURE_MARKERS = ("fixture", "synthetic", "example", "invalid", "abcdefghijkl")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    manifest = json.loads((ROOT / "MIRROR.json").read_text(encoding="utf-8"))
    workflows = {path.stem for path in (ROOT / ".github/workflows").glob("*.yml")}
    actions = {
        path.parent.relative_to(ROOT / ".github/actions").as_posix()
        for path in (ROOT / ".github/actions").rglob("action.yml")
    }
    require(workflows == set(manifest["workflows"]), "Workflow tree differs from the reviewed manifest.")
    require(actions == set(manifest["actions"]), "Action tree differs from the reviewed manifest.")
    for relative in manifest["excluded"]:
        require(not (ROOT / relative).exists(), f"Excluded public file remains: {relative}")

    for path in ROOT.rglob("*"):
        if not path.is_file() or ".git" in path.parts or "target" in path.parts:
            continue
        relative = path.relative_to(ROOT).as_posix().lower()
        require(
            not any(part in relative for part in SECRET_FILENAME_PARTS),
            f"Potential secret or private-key filename remains: {relative}",
        )
        if path.suffix.lower() not in {".rs", ".py", ".cjs", ".js", ".json", ".md", ".toml", ".txt", ".yml", ".yaml"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for pattern in SECRET_PATTERNS:
            for line in text.splitlines():
                if pattern.search(line):
                    require(
                        any(marker in line.lower() for marker in FIXTURE_MARKERS),
                        f"Potential real secret remains in: {relative}",
                    )

    for path in (ROOT / ".github/workflows").glob("*.yml"):
        text = path.read_text(encoding="utf-8")
        require("blackoutsecure/bos-automation-hub" not in text, f"Internal Hub reference: {path.name}")
        for ref in re.findall(r"uses:\s*blackoutsecure/(?:bos-)?hubcap/([^\s#]+)", text):
            require(re.search(r"@[a-f0-9]{40}$", ref), f"Unpinned public mirror action: {ref}")
        for relative in re.findall(r"sync-files/config/[A-Za-z0-9_.-]+\.json", text):
            require((ROOT / relative).is_file(), f"Workflow config missing: {relative}")

    config = json.loads(
        (ROOT / "sync-files/config/managed-file-sync-global-config.json").read_text(encoding="utf-8")
    )
    for service in config["managed_file_sync"]["service_definitions"].values():
        for item in service.get("files", []):
            if "content_file" in item:
                relative = "sync-files/" + item["content_file"]
                require((ROOT / relative).is_file(), f"Managed payload missing: {relative}")
    print(f"Public scope verified: {len(workflows)} workflows, {len(actions)} actions; no excluded files.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as error:
        print(f"Public scope invalid: {error}", file=sys.stderr)
        sys.exit(2)
