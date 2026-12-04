# Kill-Switch Connector — rules for Claude

This repository will be **public** (Apache-2.0). Everything committed here, including history, will
be visible to everyone.

- Write to Morten in Danish. Repository content (code, comments, docs, commit messages, PRs) is in
  English, because the repository is public.
- Nothing from the closed repository `mflorinj/kill-switch-platform` may be copied here: no code, no
  internal plans, no customer names, no detector settings, no secrets.
- The connector depends on nothing closed. It talks to the control plane only through
  [PROTOCOL.md](PROTOCOL.md).
- Security first. The connector assumes the control plane can be compromised: it verifies every
  signature itself, keeps its own state, and never opens a level without two controller signatures.
- Ask Morten before merging, unless he asked for the merge in the same exchange.

## Data stays in Europe (agreed with Morten, 4 Dec 2026)

- All data is processed and stored in the EU/EEA, including counts, metadata and text sent to an
  AI model, an API or a logging service.
- Do not use a service that cannot **guarantee** this. If it cannot today, build the feature
  switched off until it can, behind an explicit EU confirmation in the settings.
