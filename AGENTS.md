# Agent workflow notes

## Before every modification / commit / push

Quality gates are part of the change, not an optional afterthought.

1. **Run the automated test suite** for the touched area; for any behavior, GUI, protocol,
   rule, script or packaging change, run the full suite with `./scripts/test.sh`.
   Do not push with failing or skipped-by-accident coverage.
2. **Run a multi-agent style review before pushing** — a primary audit team split across
   affected areas (core/rules, security/privacy, GUI/UX, network/monitoring, tests/scripts/docs)
   plus a second independent verification team to reproduce/refute findings and look for
   missed issues. Agents must be read-only unless explicitly asked to implement fixes.
3. **Triage findings by real impact, not raw count.** Merge duplicates, demand a concrete
   file:line, reproduction/evidence and suggested fix for each accepted bug, and distinguish
   verified bugs from false alarms/hardening ideas. Fix real bugs with regression tests,
   then re-run the affected tests and the full suite.
4. **Refresh supporting artifacts** affected by the change: README/docs, test counts,
   screenshots (`docs/screenshots/`), help/tooltips, packaging/scripts consistency.
5. **Check the diff** (`git diff --check`, `git status`, review the actual diff) before
   committing. Keep commits focused and descriptive, then push to `origin/main`.
6. **Restart only the local Gatekeeper UI** when GUI changes are part of the change, using
   the installed launcher; never restart/edit `opensnitchd`, firewall rules, daemon config,
   or live socket state unless explicitly asked.

## Gatekeeper pending network approvals

If a network request appears to hang or time out while Gatekeeper is running, it may be
paused waiting for the user's approval rather than failing. Check
`gatekeeper --agent-status --json` (exit 75 = waiting for user approval) or run
`gatekeeper --agent-wait --json` to wait for the decision (exit 0 allowed/cleared, 3 denied,
75 timeout). Status file: `${XDG_RUNTIME_DIR:-~/.cache}/gatekeeper/agent-status.json`.
Do not retry around or treat a pending Gatekeeper prompt as a failed request.
