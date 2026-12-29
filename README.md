# LogLens

[![CI](https://github.com/stacknil/LogLens/actions/workflows/ci.yml/badge.svg)](https://github.com/stacknil/LogLens/actions/workflows/ci.yml)
[![CodeQL](https://github.com/stacknil/LogLens/actions/workflows/codeql.yml/badge.svg)](https://github.com/stacknil/LogLens/actions/workflows/codeql.yml)

C++20 defensive log analysis CLI for Linux authentication logs, with parser coverage telemetry, configurable detection rules, CI, and CodeQL.

It parses `auth.log` / `secure`-style syslog input and `journalctl --output=short-full`-style input, normalizes authentication evidence, applies configurable rule-based detections, and emits deterministic Markdown and JSON reports, with optional CSV exports for findings and warnings.

[LogLens v0.7.2](https://github.com/stacknil/LogLens/releases/tag/v0.7.2) speeds up multi-host reports, keeps warning counts tied to the original input stream and checks report paths before writing. [Run the multi-host benchmark](docs/performance-envelope.md#multi-host-summaries) or [reproduce the v0.7.1 detector comparison](docs/performance-envelope.md#multi-user-window-selection).

## Parser qualification

[Reproduce the v0.7.0 parser qualification](docs/validation/adversarial-qualification.md) to check malformed input, stream completion, normalized records and downstream reports. The case includes a full-CLI memory measurement at three input sizes.

## Example Finding

A compact finding summary is a bounded triage signal, not a compromise verdict
or attribution:

```json
{
  "finding_id": "finding:brute_force:4e6aec401a0d45ca",
  "rule_id": "brute_force",
  "episode_index": 1,
  "subject_kind": "source_ip",
  "subject": "203.0.113.10",
  "grouping_key": "source_ip",
  "window_start": "2026-03-10 08:11:22",
  "window_end": "2026-03-10 08:18:05",
  "threshold": 5,
  "observed_count": 5,
  "evidence_event_ids": ["line:1", "line:2", "line:3", "line:4", "line:5"],
  "verdict_boundary": "triage_signal_not_compromise_or_attribution"
}
```

## Review the results

- [Reviewer path](./docs/reviewer-path.md) and [project brief](./docs/reviewer-brief.md) for a first pass through the CLI and its evidence.
- [Incident walkthrough](./docs/incident-style-case.md), [Linux auth case study](./docs/case-study-linux-auth-bruteforce.md), [rule catalog](./docs/rule-catalog.md) and [false-positive taxonomy](./docs/false-positive-taxonomy.md) for interpreting a finding.
- [Parser uncertainty](./docs/case-study-parser-uncertainty-as-evidence.md), [quality gates](./docs/quality-gates.md) and [performance envelope](./docs/performance-envelope.md) for checking what the tests and measurements establish.

Near-term review boundaries are tracked in the [roadmap](./ROADMAP.md).

## Why This Project Exists

Many small security tools can detect a handful of known log patterns. Fewer tools make their parsing limits visible.

LogLens is built around three ideas:

- detection engineering over offensive functionality
- parser observability over silent failure
- repository discipline over throwaway scripts

The project reports suspicious login activity while also surfacing parser coverage, unknown-line buckets, CI status, and code scanning hygiene.

## Scope

LogLens is a defensive, public-safe repository.
It is intended for log parsing, detection experiments, and engineering practice.
It does not provide exploitation, persistence, credential attack automation, or live offensive capability.

## Repository Checks

LogLens includes two minimal GitHub Actions workflows:

- `CI` builds and tests the project on `ubuntu-latest` and `windows-latest`
- `CodeQL` runs GitHub code scanning for C/C++ on pushes, pull requests, and a weekly schedule

Both workflows are intended to stay stable enough to require on pull requests to `main`. Regression coverage is backed by sanitized parser fixture matrices plus golden report-contract fixtures for `report.md`, `report.json`, and optional CSV outputs. Release-facing documentation is split across [`CHANGELOG.md`](./CHANGELOG.md), [`docs/release-process.md`](./docs/release-process.md), [`docs/release-v0.1.0.md`](./docs/release-v0.1.0.md), [`docs/release-v0.3.0.md`](./docs/release-v0.3.0.md), [`docs/release-v0.5.0.md`](./docs/release-v0.5.0.md), [`docs/release-v0.6.0.md`](./docs/release-v0.6.0.md), and the repository's GitHub release notes. The repository hardening note is in [`docs/repo-hardening.md`](./docs/repo-hardening.md), and vulnerability reporting guidance is in [`SECURITY.md`](./SECURITY.md).

## Threat Model

LogLens is designed for offline review of `auth.log` and `secure` style text logs collected from systems you own or administer. The MVP focuses on common, high-signal patterns that often appear during credential guessing, username enumeration, or bursty privileged command use.

The current tool helps answer:

- Is one source IP generating repeated SSH failures in a short window?
- Is one source IP trying several usernames in a short window?
- Is one account running sudo unusually often in a short window?

It does not attempt to replace a SIEM, correlate across hosts, enrich IPs, or decide whether a finding is malicious on its own.

## Detections

LogLens currently detects:

- Repeated SSH failed password attempts from the same IP within 10 minutes
- One IP trying multiple usernames within 15 minutes
- Bursty sudo activity from the same user within 5 minutes

Each rule can emit multiple findings for the same subject when matching
evidence appears in time-separated detector episodes. Report consumers should
use `finding_id`, `episode_index`, `window_start`, `window_end`, and
`evidence_event_ids` rather than assuming one finding per `rule_id` and
subject.

LogLens currently parses and reports these additional auth patterns beyond the core detector inputs:

- `Accepted publickey` SSH successes
- `Accepted keyboard-interactive/pam` SSH successes
- `Failed publickey` SSH failures, which count toward SSH brute-force detection by default
- `Failed keyboard-interactive/pam` and `maximum authentication attempts exceeded` SSH failures, which count toward SSH brute-force detection by default
- `input_userauth_request: invalid/illegal user ...` preauth SSH traces normalized to `ssh_invalid_user`
- `sshd`-owned `PAM: Authentication failure ...` lines, including OpenSSH's optional leading `error:` marker, with invalid/illegal-user variants normalized to `ssh_invalid_user`
- `sudo` command, password-failure, and sudoers policy-denial audit lines
- `su` success and failure audit lines
- selected util-linux `login` failure, retry-exhaustion, session-failure,
  local-login, and root-login audit lines
- `pam_unix(...:auth): authentication failure`
- `pam_unix(...:session): session opened`
- selected `pam_faillock(...:auth)` failure variants
- selected `pam_sss(...:auth)` failure variants

LogLens also tracks parser coverage telemetry for unsupported or malformed lines, including:

- `total_input_lines`
- `total_lines`
- `skipped_blank_lines`
- `parsed_lines`
- `unparsed_lines`
- `parse_success_rate`
- `failure_categories`
- `top_unknown_patterns`

Common unsupported-pattern buckets include `sshd_connection_closed_preauth`,
`sshd_timeout_or_disconnection`, `sshd_negotiation_failure`,
`pam_faillock_account_locked`, and `pam_unix_session_closed`. These buckets keep
non-finding evidence reviewable without counting it as detector evidence.
Failure categories group unsupported lines into reviewer-facing parser boundary
classes: `unknown_timestamp`, `unknown_program`,
`known_program_unknown_message`, `malformed_source_ip`, and
`unsupported_pam_variant`.

For a compact raw-log-to-conclusion trace, see [`docs/incident-style-case.md`](./docs/incident-style-case.md). For rule-by-rule semantics and signal boundaries, see [`docs/rule-catalog.md`](./docs/rule-catalog.md). For benign-context hypotheses and the evidence needed to support them, see [`docs/false-positive-taxonomy.md`](./docs/false-positive-taxonomy.md). For a full forensic-style evidence walkthrough, see [`docs/case-study-linux-auth-bruteforce.md`](./docs/case-study-linux-auth-bruteforce.md). For the parser behavior contract, supported modes, and fixture map, see [`docs/parser-contract.md`](./docs/parser-contract.md). For the deliberately noisy parser-coverage sample, see [`docs/parser-coverage-notes.md`](./docs/parser-coverage-notes.md).

LogLens does not currently detect:

- Lateral movement
- MFA abuse
- SSH key misuse
- Many PAM-specific failures beyond the parsed `sshd`, `pam_unix`, `pam_faillock`, and `pam_sss` sample patterns
- Cross-file or cross-host correlation

## Build

```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

For Visual Studio or other multi-config generators, pass the built configuration to CTest:

```bash
ctest --test-dir build -C Debug --output-on-failure
```

For fresh-machine setup and repeatable local presets, see [`docs/dev-setup.md`](./docs/dev-setup.md).

## Run

```bash
./build/loglens --help
./build/loglens --version
./build/loglens --mode syslog --year 2026 ./assets/sample_auth.log ./out
./build/loglens --mode journalctl ./assets/sample_journalctl_short_full.log ./out-journal
./build/loglens --config=./assets/sample_config.json ./assets/sample_auth.log ./out-config
./build/loglens --mode syslog --year 2026 --csv ./assets/sample_auth.log ./out-csv
```

The CLI writes:

- `report.md`
- `report.json`

into the output directory you provide. If you omit the output directory, the files are written into the current working directory.

When you add `--csv`, LogLens also writes:

- `findings.csv`
- `warnings.csv`

The CSV schema is intentionally small and stable:

- `findings.csv`: `rule`, `subject_kind`, `subject`, `event_count`, `window_start`, `window_end`, `usernames`, `summary`
- `warnings.csv`: `kind`, `line_number`, `category`, `message`

Use a separate file for each report. LogLens checks existing destinations before
opening any report. If one points to the log, configuration, or another report,
the command fails and leaves those files unchanged. Existing regular files can
be reused. Directories, dangling links and other non-regular destinations fail
the check. Without `--csv`, existing CSV files are preserved.

Formula-like CSV text fields are neutralized with a leading single quote so spreadsheet tools treat them as text.
For multi-host inputs, the Markdown and JSON reports include per-host summaries.
The parser records a warning's host only when the timestamp and hostname header
was parsed successfully. Other warnings still count toward the global total.
Rendering uses that snapshot, so a rotated file or a one-shot stream cannot
change host attribution. The CLI still holds events and warnings in memory.
Markdown table fields escape table separators, line breaks, and HTML-sensitive characters so unusual log tokens cannot break report layout.

For the report artifact contract and golden fixture map, see [`docs/report-artifacts.md`](./docs/report-artifacts.md).

## Sample Output

For sanitized sample input, see [`assets/sample_auth.log`](./assets/sample_auth.log) and [`assets/sample_journalctl_short_full.log`](./assets/sample_journalctl_short_full.log).

`report.md` summary excerpt:

```markdown
## Summary
- Input mode: syslog_legacy
- Parsed events: 14
- Findings: 3
- Parser warnings: 2
```

`report.json` summary excerpt:

```json
{
  "input_mode": "syslog_legacy",
  "parsed_event_count": 14,
  "finding_count": 3,
  "warning_count": 2
}
```

The config file schema is intentionally small and strict:

```json
{
  "input_mode": "syslog_legacy",
  "timestamp": {
    "assume_year": 2026
  },
  "brute_force": { "threshold": 5, "window_minutes": 10 },
  "multi_user_probing": { "threshold": 3, "window_minutes": 15 },
  "sudo_burst": { "threshold": 3, "window_minutes": 5 },
  "auth_signal_mappings": {
    "ssh_failed_password": {
      "counts_as_attempt_evidence": true,
      "counts_as_terminal_auth_failure": true
    },
    "ssh_invalid_user": {
      "counts_as_attempt_evidence": true,
      "counts_as_terminal_auth_failure": true
    },
    "ssh_failed_publickey": {
      "counts_as_attempt_evidence": true,
      "counts_as_terminal_auth_failure": true
    },
    "ssh_failed_keyboard_interactive": {
      "counts_as_attempt_evidence": true,
      "counts_as_terminal_auth_failure": true
    },
    "ssh_max_auth_tries": {
      "counts_as_attempt_evidence": true,
      "counts_as_terminal_auth_failure": true
    },
    "pam_auth_failure": {
      "counts_as_attempt_evidence": true,
      "counts_as_terminal_auth_failure": false
    }
  }
}
```

This mapping lets LogLens normalize parsed events into detection signals before applying brute-force or multi-user rules. By default, `pam_auth_failure` is treated as lower-confidence attempt evidence and does not count as a terminal authentication failure unless the config explicitly upgrades it. The `ssh_failed_keyboard_interactive` and `ssh_max_auth_tries` mapping keys are optional in older configs and default to terminal failure evidence.

The checked-in [`assets/sample_config.json`](./assets/sample_config.json) is tested as a runnable default-equivalent config fixture. If default detector thresholds or signal mappings change, update that file and the related tests together.

Timestamp handling is now explicit:

- `--mode syslog`, `--mode syslog-legacy`, or `input_mode: syslog_legacy` requires `--year` or `timestamp.assume_year`
- `--year` and `timestamp.assume_year` must use a four-digit year, for example `2026`
- `--mode journalctl`, `--mode journalctl-short-full`, or `input_mode: journalctl_short_full` parses the embedded year and timezone and ignores `assume_year`

## Example Input

```text
Mar 10 08:11:22 example-host sshd[1234]: Failed password for invalid user admin from 203.0.113.10 port 51022 ssh2
Mar 10 08:12:10 example-host sshd[1235]: Accepted password for alice from 203.0.113.20 port 51111 ssh2
Mar 10 08:15:00 example-host sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl restart ssh
Mar 10 08:27:10 example-host sshd[1243]: Failed publickey for invalid user svc-backup from 203.0.113.40 port 51240 ssh2
Mar 10 08:28:33 example-host pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.41  user=alice
Mar 10 08:29:50 example-host pam_unix(sudo:session): session opened for user root by alice(uid=0)
Mar 10 08:30:12 example-host sshd[1244]: Connection closed by authenticating user alice 203.0.113.50 port 51290 [preauth]
Mar 10 08:31:18 example-host sshd[1245]: Timeout, client not responding from 203.0.113.51 port 51291
```

`journalctl --output short-full` style example:

```text
Tue 2026-03-10 08:11:22 UTC example-host sshd[2234]: Failed password for invalid user admin from 203.0.113.10 port 51022 ssh2
Tue 2026-03-10 08:13:10 UTC example-host sshd[2236]: Failed password for test from 203.0.113.10 port 51040 ssh
Tue 2026-03-10 08:18:05 UTC example-host sshd[2238]: Failed publickey for invalid user deploy from 203.0.113.10 port 51060 ssh2
Tue 2026-03-10 08:31:18 UTC example-host sshd[2245]: Connection closed by authenticating user alice 203.0.113.51 port 51291 [preauth]
```

## Known Limitations

- `syslog_legacy` requires an explicit year; LogLens does not guess one implicitly.
- `journalctl_short_full` currently supports `UTC`, `GMT`, `Z`, and numeric timezone offsets, not arbitrary timezone abbreviations.
- Parser coverage is still selective: it covers common `sshd`, `sudo`, `su`, `pam_unix`, and selected `pam_faillock` / `pam_sss` variants rather than broad Linux auth-family support.
- Unsupported lines are surfaced as parser telemetry and warnings, not as detector findings.
- `pam_unix` auth failures remain lower-confidence by default unless signal mappings explicitly upgrade them.
- Detector configuration uses a fixed `config.json` schema rather than partial overrides or alternate config formats.
- Findings are rule-based triage aids, not incident verdicts or attribution.

## Future Roadmap

- Keep parser uncertainty visible through deterministic warning buckets.
- Add additional auth patterns only with a sanitized sample input, expected
  event or warning output, and focused tests.
- Expand the sanitized corpus only when it answers a distinct parser coverage
  question.
