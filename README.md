# Linux DFIR Lab in Rust

## v0.3.1 · Offline case review / 離線案例覆核

Use one synthetic export per new case. Build with `cargo build --offline --locked --release`. For a fresh dependency cache, use `cargo build --locked --release` with network access. To install into Cargo’s binary directory, use `cargo install --path . --locked` (add `--offline` once dependencies are cached). Examples use the built binary on PATH. In PowerShell replace `dfir-lab` with `.\target\release\dfir-lab.exe`. Keep cases under an ignored private directory such as `target` for practice.

```console
dfir-lab analyze target/j3 journal fixtures/v3-journal.jsonl --receipt target/j3.sha256
dfir-lab verify-v3 target/j3 --receipt target/j3.sha256
dfir-lab analyze target/a3 auth fixtures/v3-auth.txt --year 2025 --offset +08:00 --boot lab-boot
dfir-lab analyze target/u3 audit fixtures/v3-audit.txt --boot lab-boot
dfir-lab verify-v3 target/u3
```

Open `target/j3/report.html` directly. Follow a candidate's L links to UTC observations and filter missing fields with the checkbox. Expand the observations and clear the filter to see every link target. The journal example has six observations, two review candidates and two issues. Counts indicate review workload. They cannot establish safety, compromise, causation or command completion.

| Format | Recognized subset and context |
| --- | --- |
| `journal` | JSONL with string epoch microseconds, `SYSLOG_IDENTIFIER`, `MESSAGE`, optional `_HOSTNAME`, `_BOOT_ID`, `_SYSTEMD_SESSION` (preferred) or `_AUDIT_SESSION`. Session namespaces are kept distinct. |
| `auth` | Text auth.log/secure with host and service. English RFC3164 requires both `--year YYYY` and a signed `--offset ±HH:MM`. Split different years and DST periods first. ISO timestamps require T and Z or an explicit offset, up to six fractional digits. No DST inference. |
| `audit` | One text record per line with optional `node=`, `type=`, `msg=audit(seconds.fraction:serial):`, complete key/value tokens and explicit `res`. Supports USER_AUTH, USER_LOGIN, USER_START/END, ADD_USER, DEL_USER, USER_MGMT and SYSTEM_BOOT. No multiline reconstruction or hex decoding. |

SSH password, public key and keyboard-interactive claims, sshd PAM session messages, selected sudo COMMAND logs, useradd/userdel and explicit systemd reboot messages are recognized narrowly. Audit PAM success alone does not establish an SSH login. The SSH pair requires explicit sshd login and session-open claims. Only `ses` supplies the audit session. Records never borrow fields from one another. Duplicate audit records are flagged by known host, boot, timestamp, serial and type. Unknown formats, invalid or oversized lines and blanks have physical line IDs in issues. Unsupported messages can hide relevant activity.

Use `--host NAME` and/or `--boot ID` only for a known single scope when absent. An explicit scope applies to the entire export and conflicts with a different recognized value fail analysis. Missing scope stays unknown. Capture context records the format, explicit calendar inputs and SHA-256 commitments to supplied scope values using the source digest. These are guessable for low-entropy values. Treat metadata and case-local labels as sensitive. No source paths, raw messages, commands, accounts, IPs or host names appear in derived reports.

- `ssh_failures_then_accept` keeps the latest ten failures and requires three within 300 seconds inclusive on the same known host, account and normalized IP. Unlike legacy v0.2, v0.3 also requires the same boot scope (both unknown is permitted as a weak candidate, with missing scope reported) and will not cross an observed reboot. It is independent of session. UTC ties use physical line order.
- `accepted_and_opened` requires two distinct lines, strictly increasing UTC within 300 seconds, matching known host, boot, session and account, and consistent IP when the opening supplies one. A close or observed reboot breaks the pair. PID and serial never supply session identity. Account and boot claims are direct observations. `same_session_sudo_claim` and `same_session_account_change_claim` require a known, still-open host/boot/session within 300 seconds; sudo must match the session account. Account-management target is not attributed to the session user. These are review candidates only, not execution or causation evidence.
- Limits are 8 MiB input, 30,000 physical lines, 16 KiB per parsed line, 512 retained candidates with excess counted, 16 MiB per report, 4 KiB manifest and 48 MiB total sealed files. Limit or I/O failures can leave partial output. Retry with fresh paths. Protect the private folder with local permissions, especially on Windows. The leaf input is opened without following a symlink/reparse point; use trusted stable directories without concurrent writers, alias changes or parent path substitution.
- `verify-v3` checks the exact five entries, canonical versioned `manifest.json`, SHA-256 of `evidence.raw` and each `report.json`, `report.csv`, `report.html`, then replays the parser for byte comparison. Keep the optional manifest digest receipt independently and pass it explicitly to verification or review. The example sibling location is temporary. A receipt is unsigned. Coordinated replacement remains possible without an independently trusted digest. Neither proves acquisition history or chain of custody.

### v0.3.1 compatibility and memory change

The release candidate streams bounded report rendering and replay through a 64 KiB buffer, preserving the v0.3.0 manifest schema and exact evidence/report bytes. Input and output limits, default offline behavior and optional AI policy are unchanged. The historical Windows experiment observed about 22% lower peak working set for 8 MiB analysis and 33% lower for analysis and verification of 30,000 synthetic lines, without a demonstrated throughput gain. See [benchmark evidence](https://github.com/adrianckc/DFIR-Lab-Rust/tree/84822b75cacc6826e8def01d5c8e6161a76c4563/docs/bounded-streaming). The cross-version regression script exercises both executables on synthetic cases, validates artifact hashes and receipts, and tests bounds and reparse rejection. CI results are linked from the release commit.

### Optional synthetic binary-evidence experiment (Zword)

[Independent laboratory exercise](experiments/zword/README.md): a self-authored x86-64 ELF, three arithmetic assertions, two function-level pseudocode checks and original instruction-byte comparisons. This separate experiment uses an explicitly verified Zword MCP in an isolated Linux environment. It is not part of the Rust runtime or the v3 sealed log receipt, and makes no production or malware-detection claims.

### Optional local AI / 自選本機模型

```console
dfir-lab review-case target/j3 target/j3-review.md --model huihui_ai/Qwen3.8-abliterated:latest --receipt target/j3.sha256
```

Only run this command if you want local inference and trust the installed Ollama server and its tags. It verifies first, reserves a new file outside the sealed case, then checks the exact installed tag. Cloud/remote tags and remote metadata are refused. Same fixed loopback address, response cap, proxy, redirect and timeout rules as the standalone reviewer below. No downloads; the v0.3 request asks Ollama not to retain the model after inference. The request includes a manifest digest as case ID, up to six candidate and four observation choices with deterministic types, line references and question codes. No raw evidence or capture fields are sent. One exact choice with ordered dependencies is required. Only deterministic text is rendered. A rejected or unavailable model yields `PARSER_ONLY` with exit 2. File and verification errors also exit 2 and may produce no report. A validated selection exits 0. AI is off for all parsing and verification commands.

每次用新目錄，一個案例只讀一份合成匯出檔。RFC3164 必須指定年份同固定 UTC 時差，跨年或夏令時間要分開處理。只喺確知整份資料屬於同一主機或同一次開機時先提供 `--host`、`--boot`。直接開啟 `report.html`，按 L 編號對照私人原始副本。候選只供覆核，缺失欄位同未能解析嘅行都要跟進。獨立保存收據，再用 `verify-v3` 核對。收據並非數碼簽署。只有主動執行 `review-case` 先會將案例代號同有限選項交畀本機模型。模型驗證失敗會輸出基本報告並返回 2。

### Repeatable synthetic benchmark

On Windows run `.\bench-v3.ps1 -Runs 5` in PowerShell. It builds offline in release mode, warms each size once and reports medians for the journal fixture and 16,384 padded synthetic SSH rows of 512 bytes each (8 MiB). AI stays off. Wall time covers process startup through exit including I/O. CPU and peak working set sampled via process counters are reported where available with sample counts. Very short runs may miss memory samples. Internal `--timings` reports load and hash, parse and correlate, then rendering, hashing and writes in microseconds. Fixture generation, replay verification and cleanup are outside timing. The script uses a fresh directory under target, checks each result and removes its own successful cases. No v0.3 speed claim is implied.

## Original demo, ingest, verify and standalone review

The v0.1 journal parser works offline. The v0.2 reviewer can contact a local Ollama instance about four built-in synthetic records. It cannot load a case. The following baseline instructions and historical measurements refer to these original commands.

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

Verification checks the exact manifest inventory and each listed file's bytes, with the baseline limits of 8 MiB for the manifest and 64 MiB per artifact. Writes now fail if expansion would exceed a verification limit, including short malformed lines that expand the review. The manifest is unsigned. An independent trusted record is needed to detect coordinated replacement of the artifacts and manifest. Hash agreement alone cannot prove acquisition history or chain of custody.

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

Tests use synthetic files and injected responses. They require no running model, sockets, host scans or external services. On Windows the symlink test can skip creation when the process lacks that privilege. A separate test checks the Windows reparse attribute bit. The CI definition covers Windows and Linux. Keep generated cases and reports outside the source directories. Only the named synthetic fixtures belong under `fixtures/`.

This is a small teaching lab. It provides no endpoint collection, authenticated identities, proof of compromise, chain of custody, automated response or remediation. Sparse or unrecognized logs cannot establish that a system is safe. Review the evidence and coverage manually.

## 香港繁體中文摘要

兩個流程獨立運作。`demo CASE` 產生合成案例，`ingest CASE EXPORT` 讀取最多 8 MiB 嘅 journal JSON Lines，`verify CASE` 核對四個檔案嘅 SHA-256。案例目錄同報告必須用新名稱。用 L 編號對照原始副本嘅實體行，空行亦計在內。示範有 7 行有效、1 行被拒，另有 1 個 SSH 覆核候選。

`review OUTPUT` 只會將內置四行合成資料交畀本機 Ollama，唔會讀取案例。模型不可用或答案驗證失敗時，會保留基礎報告並返回 2。請保護原始副本同代號化資料。日誌同雜湊都不足以證明入侵或完整保管鏈。本工具唔會採集主機資料或自動處置。

## Historical v0.2 development-machine comparison (2026-12-28)

Windows 11, Python 3.14, Rust 1.101.0 release build. Same synthetic input, same output semantics, AI disabled; elapsed time includes process startup, ingestion, evidence copy, hashing and all report writes. After one warm-up per implementation, nine alternating timed runs were used for the small fixture and five for the near-limit fixture. Peak working set was sampled from Windows process memory counters. These are local observations, not universal language benchmarks.

| Synthetic input | Python median | Rust median | Python median peak WS | Rust median peak WS |
| --- | ---: | ---: | ---: | ---: |
| 1,210 bytes | 99.85 ms | 25.39 ms | 28.44 MiB | 5.84 MiB |
| 7,339,933 bytes | 255.15 ms | 748.67 ms | 56.86 MiB | 26.71 MiB |

The four original demo artifacts matched Python byte-for-byte; normalized timeline and review JSON and evidence digests matched on both benchmark inputs. Rust was faster for the small fixture and used less memory on both inputs, but was slower end-to-end for the large fixture in this environment. A separate instrumented experiment localized most large-input Rust elapsed time to timeline file writing, not JSON serialization or hashing. Larger write buffering and serializing to a temporary vector did not materially improve that measurement, so neither experimental change was adopted. The live Ollama model tag was absent during this validation; injected-response tests and the runtime fallback were verified, not a successful live model selection.

Local validation: 14 unit tests and 14 CLI integration test functions reported passing; the Windows symlink creation test returned early because Windows did not grant that privilege. The Windows reparse attribute test ran. Formatting, Clippy with warnings treated as errors, release build and exact demo parity were verified. CI is configured for Windows/Linux; see Actions for actual run results.

### Format references

- Legacy syslog timestamp semantics: RFC 3164 — https://www.rfc-editor.org/rfc/rfc3164.html
- Explicit offset timestamp format: RFC 3339 — https://www.rfc-editor.org/rfc/rfc3339
- Linux Audit record fields and event serials: Red Hat Security Guide — https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/security_guide/sec-understanding_audit_log_files
- Linux Audit login examples: Red Hat Enterprise Linux 9 Security hardening — https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/epub/security_hardening/understanding-audit-log-files_auditing-the-system
### v0.3 measured acceptance (2026-12-28)

Windows 11, Rust 1.101.0 release, five timed runs after one warm-up each. AI disabled. The v0.3 benchmark includes the new JSON, CSV, HTML and sealed manifest outputs; unlike the historical v0.2 benchmark, the near-limit records are padded to 512 bytes and capped at 16,384 rows. Do not compare the two as equivalent work.

| v0.3 synthetic input | Median wall time | Median CPU time | Median load+hash | Median parse+correlate | Median render+write | Sampled median peak WS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,412 bytes | 37.00 ms | 31.25 ms | 0.34 ms | 0.55 ms | 11.24 ms | 5.59 MiB |
| 8,388,608 bytes | 260.14 ms | 78.13 ms | 4.90 ms | 29.24 ms | 194.43 ms | 24.02 MiB |

All benchmark-generated cases were replay-verified outside timing. The unchanged legacy CLI also passed a small and 7,339,933-byte semantic comparison with Python again. The new legacy medians were 28.53 and 769.56 ms respectively (previous run 25.39 and 748.67 ms), with large-input median peak working set 25.71 MiB (previous 26.71 MiB). This shows a small observed memory reduction, not a proven speed gain. The v0.3 design limits input expansion, reuses report storage, avoids constructing omitted candidate references and exposes per-stage timings.

Local acceptance: 45 test functions reported passing, including the original 28. Actual Windows symlink creation may return early when not privileged; separate reparse attribute checks run. The cross-boot and journal-session-namespace negative controls, case tamper/replay/receipt tests, exact legacy four-artifact byte parity and pseudonymized HTML/CSV row counts were independently checked. A real local Qwen3.8 synthetic audit review returned AI_REVIEW_VERIFIED and the exact two allowed evidence IDs before final review tightening; the final deterministic validator and transport tests pass. A second live replay was deferred because the GPU was busy. No real data or cloud inference was used.

## License and contribution

Project source, documentation and included synthetic examples are licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE), the [third-party dependency inventory](THIRD_PARTY_NOTICES.md), [contribution guidance](CONTRIBUTING.md) and [security policy](SECURITY.md).

This is a GitHub source-only release; Cargo registry publication is disabled and no precompiled binaries, model weights, or real evidence are distributed. Build locally with the locked dependencies. The project is an independent lab, not an employer project or a claim of production validation.

## Optional DFIR Review Skill + MCP

**Optional event-driven lab:** [SOC Event Gateway v1.0.0](https://github.com/adrianckc/ClosureLens-Public/blob/soc-events-v1.0.0/soc_events/README.md) accepts signed, fixed synthetic events for the pinned standalone DFIR Lab Rust engine via a shared local-only HTTP gateway, with persistent deduplication, bounded queue/retries and human review. It is a separate optional capability, not a live integration or operational approval; existing app/CLI/MCP behavior remains unchanged.

The local, synthetic-only stdio adapter and repo-scoped skill support fixed journal, auth and audit demo reviews using the actual Rust binary. See [setup, protocol and security boundaries](docs/MCP.md). The existing CLI is independent of Python; no real evidence, network or automated response is exposed. This is a separate capability release.
