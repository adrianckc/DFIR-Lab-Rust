# DFIR-Lab-Rust bounded report streaming prototype

Prepared 2026-12-29 HKT against the public source revision
`80be50b7aab8124b140b902d2bf43b48bf7cdaa6` (v0.3.0).
Experimental branch; not merged. Original main checkout is unchanged.

## Changes
- Reuse the regular-file/no-follow checks to open report files exactly once.
- Render JSON, CSV and HTML via a 64 KiB buffer to the new case artifact;
  hash the actual written bytes and count them as they are written.
- Replay streams the actual report with bounded reads, compares exact bytes
  while re-rendering, verifies SHA-256 and consumes any trailing bytes.
- Preserve schema, canonical encoding, evidence, receipt and replay checks,
  parser/correlation behavior, legacy v0.2 behavior, private-file modes,
  create-new behavior and existing 8 MiB raw / 30,000 lines / 16 KiB line /
  16 MiB artifact / 48 MiB total / 4 KiB manifest limits. No dependency changes,
  no unsafe code. A failed case may have partial files but cannot have a
  valid sealed manifest/receipt, consistent with the documented workflow.
- Report writer stops at the tighter of the remaining total or artifact cap;
  a total overflow detected while streaming may now report an artifact
  limit rather than the previous case-total error.

## Verified
Windows x64 MSVC, rustc/cargo 1.101.0, locked cached dependencies, offline.
Original baseline 45 tests; candidate 48 tests (45 existing + 3 new), all passed.
Candidate cargo fmt --all -- --check and cargo clippy --offline --locked
--all-targets -- -D warnings passed. Both release executables built successfully.
Parity and bidirectional verification (including receipt) for all five
synthetic inputs: stock journal, auth, audit, 8 MiB/16,384 lines, and
5,700,000 bytes/30,000 physical lines. Raw and all 3 report files were
byte-identical. Generated manifests matched byte for byte after replacing
only their dynamic creation timestamp; each independent receipt equals its
own exact manifest's SHA-256 followed by LF. Verified all independently
recorded artifact hashes and cross-replayed both versions' bundles.
Tampering tests: changed bytes, truncation and append rejected with stale
digest and with attacker-recomputed canonical manifest digest; incorrect
receipt and 16 MiB+1 report rejected by both. Existing tests cover input
bounds, malformed/conflicting observations, canonical manifest, inventory and
legacy behavior. Symlink creation was unavailable (Windows error 1314);
file-symlink rejection integration test therefore skipped on this host;
no-follow/reparse safety checks are preserved in code, not claimed executed.
New tests exercise short reads, long/short byte comparison, growth bound,
digest of full actual bytes and exact renderer byte-limit boundary.

## Benchmark
Seven measured runs per variant/corpus after a warmup per variant; alternating
baseline/candidate order, release builds, same input and host. Analysis elapsed
time includes process startup, real new-case file writes and receipt; verify
elapsed includes receipt verification. Windows GetProcessMemoryInfo
PeakWorkingSetSize is sampled at ~2 ms; these are sampled medians, not guaranteed
absolute peaks. Timings are medians; small case includes process startup
and short-lived memory measurement uncertainty. Full samples in results.json.

| Synthetic corpus | Phase | Baseline wall ms | Candidate wall ms | Baseline peak MiB | Candidate peak MiB |
|---|---|---:|---:|---:|---:|
| Stock journal (8 lines) | Analyze | 24.0 | 24.2 | 6.13 | 6.21 |
| Stock journal | Verify | 14.6 | 14.7 | 6.03 | 6.22 |
| 8 MiB, 16,384 lines | Analyze | 237.2 | 236.4 | 24.01 | 18.70 |
| 8 MiB, 16,384 lines | Verify | 60.8 | 61.4 | 18.89 | 18.56 |
| 30,000 lines, 5.7 MB | Analyze | 375.0 | 377.6 | 30.84 | 20.68 |
| 30,000 lines | Verify | 89.7 | 89.2 | 30.64 | 20.55 |

8 MiB analyze stage load/parse/write was 4.747/26.254/192.268 ms baseline
vs 4.725/27.125/189.190 ms candidate.
30k-line analyze stage load/parse/write was 3.329/42.703/312.626 ms baseline
vs 3.318/43.552/315.042 ms candidate.
The prototype primarily cuts large-case peak working set (22% at 8 MiB analyze;
33% at 30k-line analyze and verify). It does not establish a meaningful
throughput gain, and small-case overhead is slightly higher.
Largest actual generated report was 5,492,014 bytes (30k-line HTML): not a
benchmark at the 16 MiB artifact limit. Artificial over-limit artifact rejection
and exact writer boundary are verified separately. No increased capacity claimed.

## Reproduction and rollback
Create a dedicated fresh directory containing a candidate/ checkout of this experiment branch and a baseline/ checkout of the pinned original Git revision; build each with
`cargo test --offline --locked` and
`cargo build --offline --locked --release --bin dfir-lab` using the existing
compatible toolchain/cache. Run `python candidate/docs/bounded-streaming/validate.py <directory>` once in
that fresh directory; it requires Windows and creates verification/ with
synthetic input files and transient case folders. It produces results.json.
The patch is reviewable via `git apply --check <path-to>/streaming.patch` from the
pinned checkout, then `git apply <path-to>/streaming.patch` if desired. Roll back the
uncommitted patch via `git apply -R <path-to>/streaming.patch`, after ensuring no other
changes overlap, or revert the reviewed commit. Existing v0.3 sealed artifacts
remain compatible; no data migration. LICENSE/NOTICE are retained unchanged.

The experiment branch is separate from main; no merge, PR or release is included.
