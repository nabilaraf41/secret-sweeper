"""Find API keys, tokens and private keys in a project and its git history. Prints masked values only."""
import argparse
import re
import subprocess
import sys
from pathlib import Path

RULES = {
    "AWS access key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "GitHub token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b",
    "OpenAI key": r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b",
    "Anthropic key": r"\bsk-ant-[A-Za-z0-9_-]{20,}\b",
    "Google API key": r"\bAIza[0-9A-Za-z_-]{35}\b",
    "Slack token": r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
    "Stripe live key": r"\b[rs]k_live_[A-Za-z0-9]{20,}\b",
    "Meta access token": r"\bEAA[A-Za-z0-9]{80,}\b",
    "Hugging Face token": r"\bhf_[A-Za-z]{34,}\b",
    "Private key": r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----",
}
# Fixed text every rule needs: a plain `in` check is far faster than regex on huge lines.
HINTS = ("AKIA", "ASIA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk-", "AIza", "xox",
         "k_live_", "EAA", "hf_", "PRIVATE KEY")
RULES = {name: re.compile(rx) for name, rx in RULES.items()}
IGNORE = "secret-sweeper: ignore"


def mask(value):
    return value[:6] + "..." if len(value) > 10 else "***"


def scan_text(text):
    """Yields (line number, rule name, masked value)."""
    for n, line in enumerate(text.splitlines(), 1):
        if IGNORE in line or not any(h in line for h in HINTS):
            continue
        for name, rx in RULES.items():
            for m in rx.finditer(line):
                yield n, name, mask(m[0])


def tracked_files(root):
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, text=True)
    if out.returncode == 0:
        return [root / p for p in out.stdout.split("\0") if p]
    return [p for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]


def scan_files(root):
    found = []
    for path in tracked_files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        rel = path.relative_to(root).as_posix()
        found += [f"{rel}:{n}  {name}  {value}" for n, name, value in scan_text(text)]
    return found


def scan_history(root):
    """Secrets in added lines of any commit, even if a later commit deleted them."""
    log = subprocess.run(["git", "log", "-p", "--all", "--no-color", "--format=commit %h", "-U0"],
                         cwd=root, capture_output=True, text=True, encoding="utf-8", errors="ignore").stdout
    found, commit, path = set(), "", ""
    for line in log.splitlines():
        if line.startswith("commit "):
            commit = line[7:]
        elif line.startswith("+++ b/"):
            path = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            for _, name, value in scan_text(line[1:]):
                found.add(f"{commit} {path}  {name}  {value}")
    return sorted(found)


def main(argv=None):
    p = argparse.ArgumentParser(prog="secret-sweeper", description=__doc__)
    p.add_argument("root", nargs="?", default=".")
    p.add_argument("--history", action="store_true", help="also scan every commit in git history")
    a = p.parse_args(argv)
    root = Path(a.root).resolve()
    found = scan_files(root)
    if a.history:
        found += [f"history {x}" for x in scan_history(root)]
    print("\n".join(found) or "ok: no secrets found")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())
