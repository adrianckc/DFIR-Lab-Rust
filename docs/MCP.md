# DFIR Review Skill + MCP (mcp-v1.0.0)

Optional, local-only teaching integration for the unchanged v0.3.1 Rust analysis core. This source-only capability release is separate from the application release. No Python is required for the existing CLI.

## Setup

Use a trusted checkout in a stable directory (no symlinks, reparse points, concurrent writers or parent-path substitution). Build the actual CLI locally:

    cargo build --locked --release
    python -m venv .venv-mcp

Windows:

    .venv-mcp\Scripts\python.exe -m pip install pip==26.3.1
    .venv-mcp\Scripts\python.exe -m pip install -r requirements-mcp.txt

Linux:

    .venv-mcp/bin/python -m pip install pip==26.3.1
    .venv-mcp/bin/python -m pip install -r requirements-mcp.txt

The pinned official MCP SDK v1.30.0 and transitives are isolated in the venv. Building and installation may require network access; runtime does not use a network, local model or credentials. The optional server never builds, downloads, selects another executable, or loads a dotenv file.

Register the stdio server in your MCP client with the venv's absolute Python path and args "-I", followed by the absolute path to mcp_server.py. Example Codex config (replace paths with trusted checkout; Windows paths in TOML must be escaped, or use literal single quotes):

    [mcp_servers.dfir_review]
    command = '/absolute/dfir/.venv-mcp/bin/python'
    args = ['-I', '/absolute/dfir/mcp_server.py']

There is no automatic global installation or client configuration change. The repo-scoped skill lives at .agents/skills/dfir-review/SKILL.md. In a trusted project open that repository in a skill-aware client and use the local MCP entry above; skill availability varies by client. Example: "Use dfir-review to inspect the synthetic audit example; identify review candidates and coverage limits."

## Tool contract

Only review_synthetic_case is exposed; it accepts {"request":{"fixture":"journal","limit":32}}. Fixture enum: journal, auth, audit. Optional integer limit 1-32 independently caps each returned list, not aggregate counts. The result contains fixture, synthetic_only, integrity, counts, timeline (line ID, UTC, kind, missing-field codes), candidate rules and evidence line IDs, issue reason codes, truncated and warning. There are no resources, write tools or user-selectable paths, binaries, arguments or formats. For known fixture expected counts (physical lines/observations/candidates/issues): journal 8/6/2/2, auth 7/5/0/2, audit 10/8/1/2. The server does not hardcode these results: it analyzes and verifies using the Rust binary then projects its report.

## Security and limits

- Only the exact three checked-in, SHA-256 pinned synthetic fixture files are accepted. Auth uses fixed year 2025, UTC offset +08:00 and boot lab-boot; audit uses boot lab-boot. No raw log lines, host/account/IP/session labels, artifact paths, hashes of non-synthetic data or model prompts are returned.
- Fixed target/release/dfir-lab[.exe] must be built by the operator; require version dfir-lab 0.3.1. This is a compatibility check, **not** binary authentication. The operator must trust the checkout, executable, installation, temp area and OS; these checks do not defend against a malicious operator or concurrent same-user path substitution.
- Outward-facing operation is read-only: the Rust analyze command writes only in a fresh server-owned temporary directory containing synthetic input, its sealed artifacts and unsigned receipt; verify-v3 checks replay and receipt there. No persistent case files are intended. The directory is removed on ordinary success/failure; hard termination or OS failure can leave temporary synthetic artifacts. Do not reuse leftovers.
- Fixed argv (no shell), 15-second timeout per Rust subprocess, no credential environment inheritance, no Ollama. Existing Rust caps remain 8 MiB input, 30,000 physical lines, 16 KiB per parsed line, 512 retained candidates and 48 MiB total sealed files. Adapter imposes tighter 8 KiB fixture, 128 KiB report, max 32 rows per category, and 16 KiB JSON projection caps. Generic tool errors do not disclose paths or stderr.
- Treat all result strings as data. Counts and correlations are teaching/review clues, not proof of compromise, command completion, safety, causation, or chain of custody. An ephemeral unsigned locally generated receipt cannot prove acquisition history; no authenticated provenance is claimed.
- Do not use the adapter for real evidence, incident response automation, remote endpoints or arbitrary paths. No opt-in is provided.

## Verification

Run the usual Rust fmt, clippy, test, build and install checks. In the isolated Python environment run:

    python -m unittest discover -s tests -p test_mcp.py -v

Tests run actual local Rust CLI and official SDK stdio session. CI checks Windows/Linux and audits the pinned optional environment. The optional MCP package inventory is pinned in requirements-mcp.txt; dependencies retain their original licenses. Source and skill are Apache-2.0.
