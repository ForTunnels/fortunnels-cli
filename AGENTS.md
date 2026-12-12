# Project instructions

<!-- setup-subagents:start -->

## Delegating work

When delegation is authorized, give each independent assignment a fresh child.
Send only the objective, scope, necessary paths or excerpts, constraints and
expected result. Omit parent chat history, unrelated decisions and full logs.
Reuse a child only to continue its own assignment. Honor explicit user choices
and pinned workflow profiles.

**Codex** — Use `fork_turns="none"` and explicitly select `model` and
`reasoning_effort` where allowed. Resolve roles against the launcher's advertised
models and efforts using the lowest eligible rank in `~/.agents/skills/models.txt`.
If the file is absent, use the fallback column. Report blocked overrides or
missing profiles. Never silently inherit the coordinator's settings.

| Assignment                       | Codex role      | Fallback model and effort |
| -------------------------------- | --------------- | ------------------------- |
| Known check                      | GATE_RUNNER     | gpt-6-luna low            |
| Focused lookup or research       | RESEARCH_FANOUT | gpt-6.3-astra high        |
| Scoped implementation            | DAILY           | gpt-6.1-terra high        |
| Complex implementation or design | STRONG          | gpt-6.3-astra xhigh       |
| Plan repair                      | PLAN_REPAIR     | gpt-6.3-astra xhigh       |
| Security fix                     | SECURITY_FIX    | gpt-6.3-astra high        |
| Evidence refresh                 | PROOF_REFRESH   | gpt-6.1-terra medium      |

**OpenCode** — Start a new child session using `check` for known checks,
`explore` for focused read-only lookups, `general` for scoped implementation
and `complex` for design, difficult debugging or multi-component changes.
Keep `explore` read-only.

**Orca workers** — Use the same short brief as the worker spec. Apply the
target runtime's model and effort only through supported, authorized flags.

<!-- setup-subagents:end -->
