# secret-sweeper

[![tests](https://github.com/nabilaraf41/secret-sweeper/actions/workflows/test.yml/badge.svg)](https://github.com/nabilaraf41/secret-sweeper/actions/workflows/test.yml)

Find API keys, tokens and private keys in your project before someone else does. Including the ones you "deleted": git keeps every old commit.

```
$ python secret_sweeper.py --history
config.py:12  OpenAI key  sk-pro...
history 4f2a91c settings.py  GitHub token  ghp_a1...
```

Values are always masked, so the output is safe to paste in a chat or a CI log.

## Install

```
pip install git+https://github.com/nabilaraf41/secret-sweeper
secret-sweeper              # files git tracks, in this folder
secret-sweeper --history    # plus every commit, on every branch
secret-sweeper --json       # same findings as JSON, for other tools
```

Or grab the single file: `curl -O https://raw.githubusercontent.com/nabilaraf41/secret-sweeper/main/secret_sweeper.py`.

### Before every commit (pre-commit)

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/nabilaraf41/secret-sweeper
    rev: v0.3.0
    hooks:
      - id: secret-sweeper
```

### In Claude Code

```
/plugin marketplace add nabilaraf41/secret-sweeper
/plugin install secret-sweeper@secret-sweeper
```

Type `/secret-sweeper`. It scans with `--history` and walks you through revoking anything it finds.

### In CI

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0   # full history, so --history sees every commit
- run: pip install git+https://github.com/nabilaraf41/secret-sweeper && secret-sweeper --history
```

It exits with 1 if it finds something. One file, no dependencies, Python 3.8+.

## What it finds

AWS access keys · GitHub tokens · OpenAI and Anthropic keys · Google API keys · Slack tokens · Stripe live keys · Meta access tokens · Hugging Face tokens · npm tokens · GitLab tokens · private keys (`-----BEGIN ... PRIVATE KEY-----`)

A line with `secret-sweeper: ignore` in it is skipped, for test data and docs.

## Found one?

Deleting it is not enough. Anyone who cloned the repo already has it.

1. **Revoke the key first**, in the service it belongs to, and make a new one.
2. Move the new one to a `.env` file or your CI secrets, and add `.env` to `.gitignore`.
3. Cleaning it out of history (`git filter-repo`) is optional once the key is dead.

## Limits

- It only knows the formats above. A plain password like `admin123` won't be found.
- For a big company setup, [gitleaks](https://github.com/gitleaks/gitleaks) has hundreds of rules. This is the small version you can read in five minutes.
