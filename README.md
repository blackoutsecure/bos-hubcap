# BOS Hubcap

Repository: `blackoutsecure/bos-hubcap`.

Apache-2.0. This repository publishes only reviewed Hub workflow/action and native runtime files needed by public callers. It does not publish Waypoint, private configuration, or credentials.

Source: `blackoutsecure/bos-automation-hub` at `1738dcdd27f3d104f51941d27f3ec610a6e977b0` (the selected runtime files are verified against that commit). See `MIRROR.json` for the published closure.

Callers must pin root workflows to a reviewed mirror commit. The generated managed kicker preserves its historical mutable `main`/`dev` selectors; direct callers should pin reviewed root commits.

Current runtime/actions: `bad192dd4cf9c5d780bed9f44e0aa308a7a26d31`.
Historical Security/Pages runtime/actions: `3fdcfad1403d6de3570bae452fac49ae132a9ce1`.
The latter preserves the exact historical dependency versions; the action blobs were verified identical.
The public endpoint commit is separate from those runtime seeds and must be reviewed before caller migration.

Public scope: seven active caller entry points and their 15-workflow dependency closure, shared Actions,
the Rust source needed to build those Actions, and managed payloads selected by active public callers.
Unreferenced generator configs and the optional license catalogue were removed from the current tree.
Earlier immutable commits remain available for audit and for callers already pinning runtime seeds.

Run `python3 scripts/check_public_scope.py` to verify workflow/action inventory and required managed payloads.
