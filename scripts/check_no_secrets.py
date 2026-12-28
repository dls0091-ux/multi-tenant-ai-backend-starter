#!/usr/bin/env python3
"""Repository guard: fail CI when a credential-shaped value or personal contact
detail looks committed.

Scans every text file in the repository (excluding .git) for:
  * email addresses other than the reserved example domains and the GitHub
    noreply address
  * Korean mobile phone numbers
  * common API token prefixes (OpenAI-style, GitHub, AWS, Google, Slack)
  * PEM private key blocks

Usage: python3 scripts/check_no_secrets.py [root]
Exit code 0 = clean, 1 = findings were printed.
"""
import os
import re
import sys

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", "data"}
ALLOWED_EMAIL_DOMAINS = {"example.com", "example.org", "example.net", "users.noreply.github.com"}

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?<!\d)01[016789][-.\s]?\d{3,4}[-.\s]?\d{4}(?!\d)")
TOKEN_PATTERNS = [
    ("token: sk- style", re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{24,}")),
    ("token: github classic", re.compile(r"\bghp_[A-Za-z0-9]{30,}")),
    ("token: github fine-grained", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}")),
    ("token: aws access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("token: google api key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}")),
    ("token: slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
]
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")


def scan_file(path: str, rel: str):
    findings = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, start=1):
                for match in EMAIL_RE.finditer(line):
                    domain = match.group(0).rsplit("@", 1)[1].lower()
                    if domain not in ALLOWED_EMAIL_DOMAINS:
                        findings.append((rel, lineno, "email address"))
                if PHONE_RE.search(line):
                    findings.append((rel, lineno, "phone-number pattern"))
                for label, pattern in TOKEN_PATTERNS:
                    if pattern.search(line):
                        findings.append((rel, lineno, label))
                if PRIVATE_KEY_RE.search(line):
                    findings.append((rel, lineno, "private key block"))
    except (UnicodeDecodeError, OSError):
        return findings  # binary or unreadable file: skipped
    return findings


def main() -> int:
    root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    scanned = 0
    findings = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            full = os.path.join(dirpath, filename)
            rel = os.path.relpath(full, root)
            scanned += 1
            findings.extend(scan_file(full, rel))

    if findings:
        for rel, lineno, label in findings:
            print(f"FINDING {rel}:{lineno}: {label}")
        print(f"FAIL: {len(findings)} finding(s) in {scanned} files")
        return 1
    print(f"OK: no secret or personal-contact patterns found in {scanned} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
