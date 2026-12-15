#!/usr/bin/env python3
"""Moyan QGuard — host-side security auditor for QNX target build trees (v1).

Scans a directory that represents a QNX 8.0 target build/image source tree
(buildfiles, startup scripts, config files, passwd-style account files) and
reports misconfigurations from a 14-rule set (QG-001…QG-014). Runs on the
host (Linux/macOS/Windows) — Developer Tooling & Host Tools track shape: no
target hardware or SDP needed for this tool's own test run.

Usage:
    python3 qguard.py <tree-root> [--json]

Exit code: 0 = no findings, 1 = findings present, 2 = usage error.
Every finding carries file + line + evidence text; nothing is inferred
beyond the matched line.
"""

import json
import os
import re
import sys

def parse_mode(literal: str):
    """Parse an octal mode literal ('644', '0644', '4755', '04755') into a
    (special, user, group, other) digit tuple, or None if not a mode.
    A leading zero is a prefix, not the special digit: '0644' -> (0,6,4,4)
    while '4755' -> (4,7,5,5). Shared by QG-001/002/008/014 (plan §3.1)."""
    if not re.fullmatch(r"0?[0-7]{3,4}", literal or ""):
        return None
    s = literal
    if len(s) > 4 and s.startswith("0"):
        s = s[1:]
    if len(s) == 4 and s.startswith("0"):
        s = s[1:]
    if len(s) == 3:
        return (0, int(s[0]), int(s[1]), int(s[2]))
    if len(s) == 4:
        return (int(s[0]), int(s[1]), int(s[2]), int(s[3]))
    return None


def _line_mode(line: str):
    """Mode literal explicitly assigned on the line (perms= / chmod arg /
    mode=), or None."""
    m = (re.search(r"perms=([0-7]+)", line)
         or re.search(r"\bchmod\s+(?:-R\s+)?([0-7]+)\b", line)
         or re.search(r"\bmode=([0-7]+)", line))
    return m.group(1) if m else None


def _build_path(line: str):
    """Path token of a buildfile entry line '[type=...] /path ...', or None."""
    parts = line.split()
    if len(parts) >= 2 and parts[0].startswith("["):
        return parts[1]
    return None


def _chmod_path(line: str):
    parts = line.split()
    if parts and parts[0] == "chmod":
        return parts[-1]
    return None


_SENSITIVE_EXACT = {"/etc/shadow", "/etc/gshadow"}


def _sensitive_path(token: str):
    """Return the token if it names a sensitive file (plan QG-008 set)."""
    if token in _SENSITIVE_EXACT:
        return token
    if token.endswith(".key") or "id_rsa" in token or "credentials" in token:
        return token
    if token.startswith("/etc/ssl/private/"):
        return token
    return None


# Custom matchers for QG-007…QG-014 (plan §2). Each returns None for no
# finding, or (subject_tokens, severity_override_or_None).
_QG007_EXTS = {".sh", ".conf", ".cfg", ".mk", ".build", ".txt"}
_QG007_PLACEHOLDERS = {"changeme", "xxx", "xxxx", "*****", "********"}


def _match_qg007(line, rel):
    base = os.path.basename(rel)
    ext = os.path.splitext(base)[1]
    if base in ("passwd", "shadow") or ext not in _QG007_EXTS:
        return None
    if re.search(r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY", line):
        return ({"private-key"}, "critical")
    m = re.search(r"(password|passwd|pwd|token|api[_-]?key|secret)\s*[:=]\s*(\S{4,})",
                  line, re.IGNORECASE)
    if not m:
        return None
    value = m.group(2).strip("\"'")
    if value.startswith("$"):  # ${...} / $VAR environment reference
        return None
    if value.lower() in _QG007_PLACEHOLDERS or set(value.lower()) <= {"*", "x"}:
        return None
    if "/" in value:  # value is a file path, not secret material
        return None
    return ({"credential"}, None)


def _match_qg008(line, rel):
    ext = os.path.splitext(os.path.basename(rel))[1]
    if ext == ".build":
        path = _build_path(line)
    elif "chmod" in line:
        path = _chmod_path(line)
    else:
        return None
    if not path:
        return None
    sensitive = _sensitive_path(path)
    if not sensitive:
        return None
    literal = _line_mode(line)
    mode = parse_mode(literal) if literal else None
    if mode is None:
        return None
    _special, _u, g, o = mode
    if o != 0 or g >= 4:
        return ({literal.lstrip("0") or "0", sensitive}, None)
    return None


def _match_qg010(line, rel):
    ext = os.path.splitext(os.path.basename(rel))[1]
    if ext not in (".sh", ".mk", ".build"):
        return None
    if (re.search(r"(curl|wget)\s+[^|]*http://", line)
            or re.search(r"(curl|wget)\s+[^|]*\|\s*(sh|bash)\b", line)):
        return ({"fetch-exec"}, None)
    return None


def _match_qg011(line, rel):
    base = os.path.basename(rel)
    ext = os.path.splitext(base)[1]
    if base != "sshd_config" and not (ext in (".conf", ".cfg") and "sshd" in line):
        return None
    m = re.search(r"^\s*Permit(RootLogin|EmptyPasswords)\s+yes\b", line, re.IGNORECASE)
    if not m:
        return None
    sev = "high" if m.group(1).lower() == "emptypasswords" else "medium"
    return ({"sshd-" + m.group(1).lower()}, sev)


def _match_qg012(line, rel):
    base = os.path.basename(rel)
    ext = os.path.splitext(base)[1]
    if base != "exports" and not (ext in (".conf", ".cfg", ".txt")
                                  and re.search(r"export|share", line, re.IGNORECASE)):
        return None
    if (re.search(r"\S+\s+\*\s*\([^)]*\brw\b", line)
            or re.search(r"(-public\b|anonuid=0)", line)):
        return ({"world-share"}, None)
    return None


def _match_qg013(line, rel):
    ext = os.path.splitext(os.path.basename(rel))[1]
    if ext != ".sh":
        return None
    if re.search(r"(export\s+)?(PATH|LD_LIBRARY_PATH)=\S*(/tmp|/data|/dev/shm)", line):
        return ({"writable-on-path"}, None)
    return None


_SYSTEM_PREFIXES = ("/etc", "/bin", "/sbin", "/usr", "/lib", "/boot")


def _match_qg014(line, rel):
    if os.path.splitext(os.path.basename(rel))[1] != ".build":
        return None
    path = _build_path(line)
    if not path:
        return None
    if not any(path == p or path.startswith(p + "/") for p in _SYSTEM_PREFIXES):
        return None
    literal = _line_mode(line)
    mode = parse_mode(literal) if literal else None
    if mode is None:
        return None
    _special, _u, g, o = mode
    if (g & 2) or (o & 2):
        return ({literal.lstrip("0") or "0", path}, None)
    return None


# Rule set v1 (14 rules). Each rule: id, severity, name, and either a
# (pattern, context) regex pair or a custom "match" callable.
# Matchers are deliberately line-based and conservative (few false positives
# over broad coverage); this is a prototype rule set, not a certified audit.
RULES = [
    {
        "id": "QG-001",
        "severity": "high",
        "name": "World-writable permission in build/config (777/666/0777/0666)",
        "pattern": re.compile(r"\b0?[67]66\b|\b0?777\b"),
        "context": re.compile(r"perm|chmod|mode|\[.*\]|\.build$", re.IGNORECASE),
    },
    {
        "id": "QG-002",
        "severity": "high",
        "name": "setuid-root permission (4755/4750/2755 style suid bits on executables)",
        "pattern": re.compile(r"\b[42][0-7]{3}\b"),
        "context": re.compile(r"perm|chmod|mode", re.IGNORECASE),
    },
    {
        "id": "QG-003",
        "severity": "high",
        "name": "Insecure legacy service enabled (telnetd / ftpd / rshd in inetd-style config)",
        "pattern": re.compile(r"^\s*(telnet|ftp|rsh|rexec)\s+", re.IGNORECASE),
        "context": re.compile(r"inetd|services", re.IGNORECASE),
    },
    {
        "id": "QG-004",
        "severity": "critical",
        "name": "Account with empty password field (passwd-style file)",
        "pattern": re.compile(r"^[a-zA-Z0-9_.-]+::"),
        "context": re.compile(r"passwd|shadow", re.IGNORECASE),
    },
    {
        "id": "QG-005",
        "severity": "medium",
        "name": "chmod 777 invoked from a script",
        "pattern": re.compile(r"chmod\s+(-R\s+)?0?777\b"),
        "context": re.compile(r".*"),
    },
    {
        "id": "QG-006",
        "severity": "medium",
        "name": "procmgr ability granted broadly (PROCMGR_AID / ability without path scoping hint)",
        "pattern": re.compile(r"procmgr_ability\(.*PROCMGR_AID_(ROOT|DAC_OVERRIDE)", re.IGNORECASE),
        "context": re.compile(r".*"),
    },
    {
        "id": "QG-007",
        "severity": "high",
        "name": "Hard-coded credential material in script/config (password/token literal; private key block = critical)",
        "match": _match_qg007,
    },
    {
        "id": "QG-008",
        "severity": "high",
        "name": "Over-permissive permissions on a sensitive file (shadow/gshadow/key/credentials readable by group or other)",
        "match": _match_qg008,
    },
    {
        "id": "QG-009",
        "severity": "critical",
        "name": "Duplicate UID 0 account (non-root account with uid 0 in passwd-style file)",
        "pattern": re.compile(r"^(?!root:)[^:]+:[^:]*:0:"),
        "context": re.compile(r"passwd|shadow", re.IGNORECASE),
    },
    {
        "id": "QG-010",
        "severity": "high",
        "name": "Plain-HTTP fetch or fetch-and-execute in build/startup script (curl/wget http:// or pipe to shell)",
        "match": _match_qg010,
    },
    {
        "id": "QG-011",
        "severity": "medium",
        "name": "SSH server weakening setting (PermitRootLogin yes; PermitEmptyPasswords yes = high)",
        "match": _match_qg011,
    },
    {
        "id": "QG-012",
        "severity": "medium",
        "name": "World-accessible network share/export (wildcard-host rw export, -public, or anonuid=0)",
        "match": _match_qg012,
    },
    {
        "id": "QG-013",
        "severity": "medium",
        "name": "Writable directory on PATH / LD_LIBRARY_PATH in startup script (/tmp, /data, /dev/shm)",
        "match": _match_qg013,
    },
    {
        "id": "QG-014",
        "severity": "medium",
        "name": "Group/world-writable system directory in buildfile (group/other write bit under /etc /bin /sbin /usr /lib /boot)",
        "match": _match_qg014,
    },
]

TEXT_EXTS = {".build", ".mk", ".sh", ".conf", ".cfg", ".txt", ".c", ".h", ""}
TEXT_NAMES = {"passwd", "shadow", "inetd.conf", "services", "sshd_config", "exports"}

# Dedup (rules-expansion-plan §1): when a more specific rule and a generic
# rule fire on the same (file, line) over the same subject token, the
# specific finding wins and the generic one is reported as a suppressed
# duplicate instead of inflating the total. Pairs are (winner, loser).
SUPERSEDES = {("QG-005", "QG-001"), ("QG-008", "QG-001")}


def _mode_subjects(line: str):
    """Subject tokens for suppression matching: octal mode literals on the
    line, normalised with leading zeros stripped ('0777' -> '777')."""
    subs = set()
    for m in re.finditer(r"\b0?[0-7]{3,4}\b", line):
        subs.add(m.group(0).lstrip("0") or "0")
    return subs


def _apply_suppression(findings):
    """Split findings into (kept, suppressed_duplicates) per SUPERSEDES."""
    by_loc = {}
    for f in findings:
        by_loc.setdefault((f["file"], f["line"]), []).append(f)
    suppressed = []
    suppressed_ids = set()
    for group in by_loc.values():
        by_rule = {f["rule"]: f for f in group}
        for winner, loser in SUPERSEDES:
            if winner in by_rule and loser in by_rule:
                w, l = by_rule[winner], by_rule[loser]
                if w["_subjects"] & l["_subjects"]:
                    suppressed.append({
                        "rule": loser,
                        "file": l["file"],
                        "line": l["line"],
                        "superseded_by": winner,
                    })
                    suppressed_ids.add(id(l))
    kept = [f for f in findings if id(f) not in suppressed_ids]
    return kept, suppressed


def is_scannable(path: str) -> bool:
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1]
    return name in TEXT_NAMES or ext in TEXT_EXTS


def scan_tree(root: str):
    findings = []
    files_scanned = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in sorted(filenames):
            path = os.path.join(dirpath, fn)
            if not is_scannable(path):
                continue
            files_scanned += 1
            rel = os.path.relpath(path, root)
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    lines = fh.readlines()
            except OSError as exc:
                findings.append({
                    "rule": "QG-000", "severity": "info",
                    "file": rel, "line": 0,
                    "evidence": f"unreadable file: {exc}",
                    "name": "File could not be read",
                })
                continue
            for lineno, line in enumerate(lines, 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                for rule in RULES:
                    if "match" in rule:
                        res = rule["match"](line, rel)
                        if res is None:
                            continue
                        subjects, sev_override = res
                        findings.append({
                            "rule": rule["id"],
                            "severity": sev_override or rule["severity"],
                            "name": rule["name"],
                            "file": rel,
                            "line": lineno,
                            "evidence": stripped[:160],
                            "_subjects": subjects,
                        })
                        continue
                    haystack = f"{rel} {line}"
                    if rule["pattern"].search(line) and rule["context"].search(haystack):
                        findings.append({
                            "rule": rule["id"],
                            "severity": rule["severity"],
                            "name": rule["name"],
                            "file": rel,
                            "line": lineno,
                            "evidence": stripped[:160],
                            "_subjects": _mode_subjects(line),
                        })
    findings, suppressed = _apply_suppression(findings)
    for f in findings:
        f.pop("_subjects", None)
    return files_scanned, findings, suppressed


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    root = argv[1]
    as_json = "--json" in argv[2:]
    if not os.path.isdir(root):
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2
    files_scanned, findings, suppressed = scan_tree(root)
    if as_json:
        print(json.dumps({
            "tool": "Moyan QGuard v1",
            "root": os.path.abspath(root),
            "files_scanned": files_scanned,
            "findings": findings,
            "suppressed_duplicates": suppressed,
        }, indent=2))
    else:
        print(f"Moyan QGuard v1 — scanned {files_scanned} file(s) under {root}")
        if not findings:
            print("No findings.")
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['rule']} {f['file']}:{f['line']} — {f['name']}")
            print(f"    evidence: {f['evidence']}")
        print(f"Total findings: {len(findings)}")
        print(f"Suppressed duplicates: {len(suppressed)} (kept the more specific rule)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
