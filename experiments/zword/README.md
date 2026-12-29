# Optional Zword binary-evidence experiment (candidate)

Not part of dfir-lab v0.3.1 or its sealed v3 log receipt. This lab demonstrates a narrow binary-analysis verification workflow using a self-authored synthetic x86-64 ELF only. The Rust parser, reports and MCP remain unchanged.

Use a trusted isolated Linux x86-64 environment, no network, no host mounts or sensitive files, with Python 3.12+, GNU as/ld, and a manually verified Zword v0.2.7 Linux x86-64 MCP executable from the exact pinned official release. The experiment accepts no arbitrary binary input. It compiles and executes only the supplied arithmetic assembly (threshold and addition assertions), then imports the same file into a bounded 1 MiB sample root with three explicit MCP tools. Do not run real malware or unknown executables.

Official release: https://github.com/sai2fast/zword/releases/tag/v0.2.7
Linux archive SHA-256: 7b5769fae4e0d02e9e9243eb63dc7c695232bccfc2924b2674ae81abd69e91a6. Verify the archive and release attestation according to upstream install.md before extraction; independently compare the internal manifest. No distribution of Zword binaries or automatic install.

Run in the isolated environment:

    python3 verify.py --zword-mcp /absolute/path/to/zword-mcp --output /absolute/new/private/output

Expected: 3 arithmetic assertions, 2 narrowly scoped expressions, 6 instruction rows matching independently enumerated bytes and actual original file offsets, an outside-root synthetic import request rejected. The threshold function index may report partial; preserve that status and reasons. Pseudocode is inferred, not identical source, and whole-binary accuracy is not established. The JSON receipt plus SHA-256 is an unsigned local consistency record, not proof of acquisition history. No live SIEM, model, HTTP listener or production integration. Keep this receipt separate from dfir-lab's v3 sealed artifacts.
