# Hubcap Copilot instructions

Hubcap is the public, Apache-2.0 delivery surface for reviewed GitHub Actions
and reusable workflows. Blackout Waypoint is the private source of governance
and the reviewed export; do not assume public callers can access it.

- Make changes in Waypoint's Hubcap export and submit the generated public
  candidate for review. Do not edit Hubcap directly or change its publication
  policy, protection rules, tags, or consumers without explicit authorization.
- Publish only reviewed, licensed files needed by the supported workflows,
  composite actions, their runtime dependencies, and selected managed payloads.
  Never add private configuration, credentials, Waypoint content, proprietary
  materials, or unrelated organization automation.
- Treat workflow inputs, outputs, secrets, job and check names, permissions,
  runtime behavior, and managed-file ownership as compatibility contracts.
  Keep third-party and cross-repository uses pinned to reviewed immutable SHAs.
  Do not silently map historical `dev` callers to current `main` behavior.
- Validate the exact public file inventory, source digests, workflow/action
  contracts, locked Rust runtime, workflow syntax, and secret scanning before
  proposing publication. Tests do not prove live consumer compatibility.
- Do not dispatch consumers, change provider resources, broaden permissions,
  disable required checks, publish releases, or claim a caller has migrated
  without separate authorization and evidence.
