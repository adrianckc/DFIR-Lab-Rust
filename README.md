# Linux DFIR Lab in Rust

Two independent exercises run on Windows and Linux. The v0.1 journal parser works offline. The v0.2 reviewer can contact a local Ollama instance about four built-in synthetic records. It has no way to load a parser case.

## Build and try the offline demo

Use stable Rust with Cargo. The offline commands assume that the locked dependencies are already cached.

```console
cargo build --offline --locked --release
cargo run --offline --locked -- demo case-002
cargo run --offline --locked -- verify case-002
cargo run --offline --locked -- ingest case-003 fixtures/demo.jsonl
cargo run --offline --locked -- verify case-003
```

The compiled commands are `dfir-lab demo CASE`, `dfir-lab ingest CASE EXPORT` and `dfir-lab verify CASE`. Use a trusted, existing parent directory and a new case name each time. The tools never merge into an existing case or replace a report. If a write fails, a partial directory or file can remain. Inspect it and use a fresh destination on retry. The parser returns 0 on success and 2 on argument, file or verification errors. Individual rejected records are reported inside a successful case.

### Input and outputs

Use an authorized, synthetic systemd journal JSON Lines export. The input must be a regular file of at most 8 MiB (8,388,608 bytes). File checks reject symlinks and Windows reparse points. Use a stable local directory, as the checks do not protect against concurrent changes to parent paths. This parser does not read ZIP, EVTX, disk images, plain auth.log, raw auditd input or live journals.

Each nonblank line needs a JSON object with a nonempty string `_HOSTNAME`, a string `MESSAGE`, and a string `__REALTIME_TIMESTAMP` of 1–18 ASCII digits representing UTC epoch microseconds through year 9999. The optional `SYSLOG_IDENTIFIER` selects the narrow `sshd` and `sudo` rules. Treat log content as untrusted data. Never follow instructions found in a log.

| File under CASE | Contents |
| --- | --- |
| `evidence.journal.jsonl` | Exact input bytes, including malformed lines and original line breaks. Keep this private. |
| `timeline.json` | All valid events sorted by UTC and original line ID, including unclassified events. |
| `review.json` | Recognized events, rejected line IDs and candidate evidence. Raw messages and commands stay out. |
| `report.md` | Counts, input SHA-256, observations and interpretation limits. |
| `manifest.json` | Mode, creation time and SHA-256 digests of exactly the four preceding files. |

Line numbers start at one and include blank lines. For example, `L000002` points to the second physical line of the evidence copy. Host, user and IP labels are assigned by first appearance before sorting. The labels are pseudonyms and can still be sensitive.

An SSH acceptance is a review candidate when at least three failures occurred in the preceding 300 seconds, inclusive, on the same host, account and IP address. Up to the ten most recent matching failures are cited. A sudo log records a command claim. It cannot establish completion or connect that command to an SSH session.

The built-in 1,210-byte export has SHA-256 `2e4fd281847748a89902fbd846ee6071da8f608865184e3df89e0fff6948938f`. Expect seven valid rows, one rejected line (`L000008`) and one candidate citing `L000002`, `L000003`, `L000004`, `L000001` in that order. The acceptance on the other host is excluded. Tests compare all four demo digests against the Python baseline. Compare manifests as parsed JSON excluding `created_utc`. No generated case identifier is required.

Verification checks the exact manifest inventory and each listed file's bytes, with the baseline limits of 8 MiB for the manifest and 64 MiB per artifact. Very large numbers of short malformed lines can expand beyond the artifact limit. The manifest is unsigned. An independent trusted record is needed to detect coordinated replacement of the artifacts and manifest. Hash agreement alone cannot prove acquisition history or chain of custody.

## Standalone synthetic reviewer

Run **one** of the equivalent commands below only when local inference is desired.

```console
cargo run --offline --locked -- review ai-review-002.md
cargo run --offline --locked --bin ai_reviewer -- ai-review-003.md
```

Cargo's `--offline` applies to dependency resolution. The reviewer itself sends HTTP requests to `127.0.0.1:11434` only. It accepts just a new output filename. There is no endpoint, model, prompt, case or export option. It never downloads models. Use a trusted local Ollama installation with `qwen3:1.7b` already present.

- The reviewer checks `/api/tags` before chat. It requires one exact matching tag with positive size and no remote host or model. This check relies on the local server's metadata.
- It disables proxies and redirects, limits each response to 524,288 bytes and uses timeouts of 10 seconds for tags and 65 seconds for chat.
- The chat request contains the fixed four rows, a schema and the supported choices. Only `session_opened` on E04 and `accepted_and_opened` on E03 then E04 are supported. E02 belongs to another host. E01 and E03 span a reboot.
- A complete answer must name the requested model, set `done` to true and explicitly report `done_reason` as `stop`. This is stricter than the Python length check. Missing completion metadata falls back. The reviewer checks exact fields, case, one or two distinct observations, event types, IDs, host, boot, session, time order and a permitted question. It renders the fixture and fixed question text without copying model prose.
- A validated selection prints `AI_REVIEW_VERIFIED` and exits 0. Unavailable or rejected model output produces the four baseline facts, prints `PARSER_ONLY` with an error category and exits 2. A destination or usage error also exits 2 and cannot guarantee a report.

## Verification and scope

```console
cargo fmt --all -- --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked --all-targets
```

Tests use synthetic files and injected responses. They require no running model, sockets, host scans or external services. On Windows the symlink test can skip creation when the process lacks that privilege. A separate test checks the Windows reparse attribute bit. The CI definition covers Windows and Linux. Keep generated cases and reports outside the source directories. Only the synthetic fixture belongs under `fixtures/`.

This is a small teaching lab. It provides no endpoint collection, authenticated identities, proof of compromise, chain of custody, automated response or remediation. Sparse or unrecognized logs cannot establish that a system is safe. Review the evidence and coverage manually.

## 香港繁體中文摘要

兩個流程獨立運作。`demo CASE` 產生合成案例，`ingest CASE EXPORT` 讀取最多 8 MiB 嘅 journal JSON Lines，`verify CASE` 核對四個檔案嘅 SHA-256。案例目錄同報告必須用新名稱。用 L 編號對照原始副本嘅實體行，空行亦計在內。示範有 7 行有效、1 行被拒，另有 1 個 SSH 覆核候選。

`review OUTPUT` 只會將內置四行合成資料交畀本機 Ollama，唔會讀取案例。模型不可用或答案驗證失敗時，會保留基礎報告並返回 2。請保護原始副本同代號化資料。日誌同雜湊都不足以證明入侵或完整保管鏈。本工具唔會採集主機資料或自動處置。

## Measured development-machine comparison (2026-12-28)

Windows 11, Python 3.14, Rust 1.101.0 release build. Same synthetic input, same output semantics, AI disabled; elapsed time includes process startup, ingestion, evidence copy, hashing and all report writes. After one warm-up per implementation, nine alternating timed runs were used for the small fixture and five for the near-limit fixture. Peak working set was sampled from Windows process memory counters. These are local observations, not universal language benchmarks.

| Synthetic input | Python median | Rust median | Python median peak WS | Rust median peak WS |
| --- | ---: | ---: | ---: | ---: |
| 1,210 bytes | 99.85 ms | 25.39 ms | 28.44 MiB | 5.84 MiB |
| 7,339,933 bytes | 255.15 ms | 748.67 ms | 56.86 MiB | 26.71 MiB |

The four original demo artifacts matched Python byte-for-byte; normalized timeline and review JSON and evidence digests matched on both benchmark inputs. Rust was faster for the small fixture and used less memory on both inputs, but was slower end-to-end for the large fixture in this environment. A separate instrumented experiment localized most large-input Rust elapsed time to timeline file writing, not JSON serialization or hashing. Larger write buffering and serializing to a temporary vector did not materially improve that measurement, so neither experimental change was adopted. The live Ollama model tag was absent during this validation; injected-response tests and the runtime fallback were verified, not a successful live model selection.

Local validation: 14 unit tests and 14 CLI integration test functions reported passing; the Windows symlink creation test returned early because Windows did not grant that privilege. The Windows reparse attribute test ran. Formatting, Clippy with warnings treated as errors, release build and exact demo parity were verified. CI is configured for Windows/Linux; see Actions for actual run results.