# Moyan QGuard

**Host-side security auditor for QNX 8.0 target build trees.**

QGuard scans the source tree of a QNX target image — buildfiles, startup
scripts, service and account configuration, and C sources that grant
`procmgr` abilities — and reports misconfigurations with the exact file,
line, and evidence text for each finding. It runs entirely on the
development host (Linux / macOS / Windows), needs no target hardware, and
is built to be run before an image ships, not after it fails in the field.

> **Status — read this first.** QGuard is a working prototype (v0), not a
> certified audit product. The host tool and its fixture tests below were
> run and verified on 2026-11-20 (see *Verified runs*). The QNX 8.0
> target-side evidence stage — building a minimal QEMU target image with
> the QNX SDP 8.0, scanning it, fixing it, and re-scanning — is **planned
> and pending** the SDP licence step; it is not claimed anywhere in this
> README until its logs are committed here.

## Why

Embedded images accumulate quiet security debt: a world-writable `/tmp`
baked into a buildfile, a telnet service left enabled from bring-up, an
empty-password test account, a `procmgr` ability granted far more broadly
than the service needs. Each is one line in one file — easy to write, easy
to miss in review, expensive in the field. QGuard turns that review into a
repeatable scan with evidence, in the same spirit as a pre-flight check:
every finding points at the line that caused it; nothing is inferred
beyond the matched line.

## Quick start

Requires: Python 3 (standard library only — zero dependencies).

```sh
git clone <this-repo> && cd moyan-qguard
python3 tool/qguard.py fixtures/bad     # expect findings, exit code 1
python3 tool/qguard.py fixtures/clean   # expect no findings, exit code 0
python3 tool/qguard.py <your-build-tree> --json > report.json
```

## Usage

```
python3 qguard.py <tree-root> [--json]
```

- Exit code `0` — no findings; `1` — findings present; `2` — usage error.
- Text output (default): one block per finding — severity, rule id,
  `file:line`, rule name, and the evidence line (truncated to 160 chars).
- `--json`: machine-readable report (`tool`, `root`, `files_scanned`,
  `findings[]` with `rule`, `severity`, `name`, `file`, `line`,
  `evidence`) for CI gating or diffing between image revisions.
- The scanner reads build/config-shaped text files (`.build`, `.mk`,
  `.sh`, `.conf`, `.cfg`, `.txt`, `.c`, `.h`, extensionless) plus the
  account/service filenames `passwd`, `shadow`, `inetd.conf`, `services`.
  Blank lines and `#` comments are skipped.

## Rules (v0 — 6 rules)

| ID | Severity | What it catches |
|---|---|---|
| QG-001 | high | World-writable permission literal (777/666/0777/0666) in build/config context |
| QG-002 | high | setuid/setgid permission literal (4755-style suid bits) on executables |
| QG-003 | high | Insecure legacy service enabled in inetd-style config (telnetd / ftpd / rshd) |
| QG-004 | critical | Account with an empty password field in a passwd-style file |
| QG-005 | medium | `chmod 777` invoked from a script |
| QG-006 | medium | Over-broad `procmgr` ability grant in C source (`PROCMGR_AID_ROOT` / `DAC_OVERRIDE`) |

A rule expansion to 14 rules (hard-coded credentials, sensitive-file
permissions, duplicate UID 0, HTTP fetch-and-execute, sshd weakening,
world-accessible exports, writable dirs on search paths, group-writable
system dirs) plus a de-duplication fix is designed in
`rules-expansion-plan.md` in the project records and will be reflected
here when implemented — until then, this table is the truth.

**Known v0 quirk, stated openly:** a script line `chmod 777 /data` is
currently reported twice (QG-001 and QG-005) because both rules match it.
The bad-fixture total below (7) therefore covers 6 distinct
misconfigurations. The fix is designed and scheduled (see the expansion
plan); it is not silently baked into the numbers.

## Verified runs (2026-11-20)

Against the bundled fixtures (`fixtures/bad`, `fixtures/clean`):

- Bad fixture — 5 files scanned, **7 findings** (6 distinct defects, see
  the quirk above), all 6 rules triggered, exit code 1:

```
[HIGH] QG-001 build/system.build:2 — World-writable permission in build/config (777/666/0777/0666)
    evidence: [type=dir] /tmp perms=0777
[HIGH] QG-002 build/system.build:4 — setuid-root permission (4755/4750/2755 style suid bits on executables)
    evidence: [type=file] /bin/helper perms=4755
[HIGH] QG-003 etc/inetd.conf:2 — Insecure legacy service enabled (telnetd / ftpd / rshd in inetd-style config)
    evidence: telnet stream tcp nowait root /usr/sbin/telnetd telnetd
[CRITICAL] QG-004 etc/passwd:2 — Account with empty password field (passwd-style file)
    evidence: guest::100:100:Guest User:/home/guest:/bin/sh
[HIGH] QG-001 scripts/setup.sh:3 — World-writable permission in build/config (777/666/0777/0666)
    evidence: chmod 777 /data
[MEDIUM] QG-005 scripts/setup.sh:3 — chmod 777 invoked from a script
    evidence: chmod 777 /data
[MEDIUM] QG-006 src/main.c:4 — procmgr ability granted broadly (PROCMGR_AID / ability without path scoping hint)
    evidence: procmgr_ability(0, PROCMGR_AID_ROOT);
```

- Clean fixture — 4 files scanned, **0 findings**, exit code 0.

## QNX 8.0 target evidence — TODO (not yet done)

The host tool above supports QNX 8.0 development today. The remaining
evidence stage, required for the full hackathon submission, is:

1. Obtain the free QNX SDP 8.0 non-commercial licence via QNX Everywhere.
2. Build a minimal QNX 8.0 target image for QEMU with the QNX toolchain,
   deliberately planting the same misconfiguration classes as
   `fixtures/bad`.
3. Run QGuard over the image's build tree; publish the scan log here.
4. Fix the image; re-run to zero findings; publish the second log.

QNX version, target (QEMU) configuration, and toolchain details will be
recorded in this section when the stage is executed. Nothing in this
repository should be read as claiming a completed QNX 8.0 target run
before those logs exist.

## Project layout

```
tool/qguard.py     the scanner (single file, stdlib only)
fixtures/bad/      intentionally insecure build tree (test input)
fixtures/clean/    hardened counterpart (test input)
```

## Licence

[MIT — to be confirmed in the LICENSE file when the public repository is
created.]

## About

Moyan QGuard is built by **Sixu AI · Moyan Audit**, an audit practice for
autonomous and embedded systems — the same evidence-first discipline
(file, line, and quoted evidence for every finding) that we apply to AI
agent pre-launch audits, applied here to the build tree of a QNX target.

<!-- DRAFT NOTE (not part of the published README): prepared 2026-11-20 as
the public-repo README draft for R-040. Publish only when the public repo
is created (main-line go-ahead); fill in the clone URL and confirm the
licence at that point. Do not add the QNX target-evidence claims until
the SDP/QEMU stage has actually run and its logs are in the repo. -->

---

## v1 status update — 2026-12-15

QGuard is now **v1 with 14 rules (QG-001…QG-014)** and duplicate
suppression. Re-verified 2026-12-15 (`run-log-2026-12-15.md`): bad fixture
14 findings + 1 suppressed duplicate, exit 1; clean and grey fixtures
0 findings, exit 0. The QNX 8.0 target-side stage remains **planned and
pending** the SDP licence step, as stated above.
