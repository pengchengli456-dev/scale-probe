# AGENTS.md

Repository guidelines for AI coding agents contributing to `scale-probe`.

## Core Invariants

1. **Zero External Dependencies**: All runtime code under `skills/scale-probe/scripts/` MUST use only the Python 3.9+ standard library. Never introduce third-party `pip` packages into the runtime scripts.
2. **Cross-Platform Safety**: Every command, path handling, subprocess invocation, and file encoding must work identically on Windows, macOS, and Linux (`pathlib.Path`, explicit `encoding="utf-8"`, no POSIX-only shell assumptions).
3. **Agent Skills Spec Compliance**: Keep `skills/scale-probe/SKILL.md` strictly compliant with `agentskills.io` and `gh skill publish --dry-run`:
   - `name` matches directory name (`scale-probe`)
   - No `metadata.github-*` keys in source
   - Concise body with progressive disclosure to `references/`
4. **Evidence Over Claims**: Run the full test suite (`python -m unittest discover -s tests -v`) and verify CLI examples before committing.
5. **ReDoS Sandboxing**: Dynamic regex verification MUST always run inside a timeout-bounded child subprocess so pathological patterns can never hang the host process.
