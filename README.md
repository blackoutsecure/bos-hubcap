# Blackout Secure public Hub compatibility mirror

Apache-2.0. This repository publishes only reviewed Hub workflow/action and native runtime files needed by public callers. It does not publish Waypoint, private configuration, or credentials.

Source: `blackoutsecure/bos-automation-hub` at `1738dcdd27f3d104f51941d27f3ec610a6e977b0` (the selected runtime files are verified against that commit). See `MIRROR.json` for the published closure.

Callers must pin root workflows to a reviewed mirror commit. The generated managed kicker preserves its historical mutable `main`/`dev` selectors; direct callers should pin reviewed root commits.
