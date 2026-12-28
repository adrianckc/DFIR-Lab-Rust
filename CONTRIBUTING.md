# Contributing

Contributions should improve the offline, evidence-grounded scope without making unsupported forensic claims. Open an issue using synthetic data first, or submit a focused pull request. By contributing, ensure you have the rights to contribute the material under the project license. Third-party material must retain and explain its applicable license and notices. Never include real logs, personal data, credentials, malware samples, endpoints, model weights, or internal employer information.

Run the checks using stable Rust and the locked dependencies:

    cargo fmt --all -- --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo test --locked --all-targets
    cargo build --release --locked

All default tests must be offline and use synthetic fixtures. Add independent expected results for new parsing, attribution, and evidence handling behaviors. Keep original evidence immutable, distinguish observations from review candidates and unknowns, and do not infer compromise from a candidate. AI integration must remain opt-in, local-only and bounded by deterministic evidence validation.

For performance changes, use a reproducible synthetic workload and report both before/after elapsed time and memory, without assuming that every language change is a speedup.
