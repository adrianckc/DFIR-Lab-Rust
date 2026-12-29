---
name: dfir-review
description: Review bundled synthetic Linux DFIR journal, auth, or audit scenarios with the local DFIR Lab Rust MCP tool. Use only for teaching and review of fixed synthetic fixtures, not real evidence or incident conclusions.
---
# DFIR synthetic review

1. Ask which of the three built-in scenarios (journal, auth, audit) to review if unclear.
2. Call the local DFIR Synthetic Review MCP tool named review_synthetic_case (its client prefix can differ). Supply request.fixture as one of these names and optionally request.limit from 1 to 32.
3. Report observed counts, candidate rule names and evidence line IDs, issues and missing fields separately. State whether verification succeeded and whether results were truncated.
4. Treat candidate rules as review questions, never proof of compromise, causation, command completion or safety. An unsigned ephemeral receipt is not acquisition provenance.
5. Never supply file paths, arbitrary input text, credentials, commands or real evidence to this tool. Do not substitute CLI analyze, live access, Ollama, or network calls if unavailable. If the trusted local build/runtime is unavailable, state that the demo could not be run.
6. Output should distinguish reported observations from interpretation and note the synthetic-only scope.

See docs/MCP.md for the operator setup and exact boundary.
