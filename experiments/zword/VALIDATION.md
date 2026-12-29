# Synthetic candidate validation

Base: 696de23a1e9d528fdbf9f5126f96e55914365e83. Separate experiment, not a change to the Rust runtime or the v0.3.1 sealed log manifest. The branch CI exercises the independent four byte-evidence unit tests without downloading a third-party analyzer. The existing Rust CI remains unchanged apart from this added test step.

Local checks: Windows and isolated Ubuntu 24.04.5 each passed four independent test cases. Verified prior official Zword v0.2.7 Linux archive via release checksums, inner 52 checksums and the GitHub attestation for tag/source commit 9b04013f2ab58af864e59cea741462840e4b6b98. The final synthetic ELF ran three arithmetic assertions; both function-level comparisons and all six original instruction bytes/offsets matched; an outside-root synthetic import was rejected. MCP exited cleanly. The independent local JSON receipt digest was 1df7372bd7aff3d686f03c5468a73fb2c45ce968f2118c80adc5b0b8a9848d56. It is neither an attestation of acquisition nor proof of general decompiler accuracy. The whole index reported partial status, preserved in the result.

No binaries or actual logs included. External Zword execution stays outside standard CI and is opt-in only inside isolation. Existing Rust source, lockfile and report schemas remain unchanged.
