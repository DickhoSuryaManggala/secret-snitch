# secret-snitch

Scan your codebase and git history for leaked secrets — API keys, tokens, passwords, SSH keys, and more. **70+ patterns. Zero dependencies.**

```bash
npx secret-snitch scan
```

![GitHub](https://img.shields.io/badge/dependencies-0-brightgreen)
![GitHub](https://img.shields.io/badge/license-MIT-blue)
![GitHub](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)

---

## What is secret-snitch?

secret-snitch is a CLI tool that finds leaked secrets in your codebase before attackers do.

**97% of API key leaks come from git repos.** Most developers don't know they leaked until:
- Their AWS account gets hijacked
- Their GitHub token gets used to push malware
- Their database gets ransomed

secret-snitch prevents this by scanning your code **before** you push.

### What it detects

| Category | Examples | Severity |
|----------|----------|----------|
| ☁️ Cloud | AWS Access Key, AWS Secret, Google API Key, Azure Secret | Critical |
| 🐙 Git | GitHub PAT (`ghp_*`), GitLab Token, npm Token, PyPI Token | Critical |
| 💬 Messaging | Slack Token (`xox*`), Discord Bot Token, Telegram Bot Token | Critical |
| 💳 Payment | Stripe Live Key (`sk_live_*`), Stripe Test Key | Critical |
| 🔐 Auth | JWT Token, OAuth tokens, Service Accounts | Critical |
| 🗝️ Crypto | RSA Private Key, SSH Private Key (`-----BEGIN * PRIVATE KEY-----`) | Critical |
| 🗄️ Database | MongoDB, PostgreSQL, MySQL, Redis connection strings | Critical |
| 📝 Generic | Hardcoded passwords, secrets, API keys, tokens | Varies |
| 🎲 Entropy | High-entropy strings (Shannon >4.0) — likely secrets | Medium |

**70+ regex patterns total.** See full list in [PATTERNS.md](PATTERNS.md) (or just read `cli.js` line 30-92).

---

## 🚀 Quick Start

### Scan your project (local)

```bash
cd my-project
npx secret-snitch scan
```

Output:
```
╔══════════════════════════════════════════════╗
║           SECRET SNITCH — Scan Results       ║
╚══════════════════════════════════════════════╝

  ╔══════════════════════════════════════════════════╗
  ║ ███ CRITICAL (3) ███████████████████████
  ║──────────────────────────────────────────────────║
  ║ ! config.js:15
  ║   AWS Access Key ID
  ║   AKIAIOSFODNN7EXAMPLE
  ║ ! .env:1
  ║   Hardcoded Password
  ║   DATABASE_URL=postgres://admin:secret@...
  ║ ! src/bot.js:42
  ║   Telegram Bot Token
  ║   1234567890:ABCdefGHIjklMNOpqrsTUVwxyz
  ╚══════════════════════════════════════════════════╝
```

### Scan a remote GitHub repo

```bash
npx secret-snitch url https://github.com/expressjs/express
```

Clones depth 1, scans, cleans up. No trace left.

### Scan git history (deep scan)

Finds secrets that **were** in the codebase but got removed:

```bash
npx secret-snitch gitlog
```

Checks every commit's diff for added secret patterns.

### High-entropy scan

Finds random-looking strings that are likely secrets even if they don't match known patterns:

```bash
npx secret-snitch entropy 4.0
```

---

## 📦 Install

### Via npx (no install)

```bash
npx secret-snitch scan
```

### Global install

```bash
npm install -g secret-snitch
secret-snitch scan
```

### Run locally

```bash
git clone https://github.com/YOUR_USERNAME/secret-snitch.git
cd secret-snitch
node cli.js scan
```

---

## 📖 Usage Guide

### Commands

| Command | Description |
|---------|-------------|
| `scan [path]` | Scan filesystem for secrets (default: current dir) |
| `url <github-url>` | Scan remote GitHub repo |
| `gitlog [path]` | Scan git commit history |
| `entropy [threshold]` | High-entropy string detection (default: 4.0) |
| `report [path]` | Generate markdown report |
| `help` | Show help screen |

### Flags

| Flag | Description |
|------|-------------|
| `--git` | Only scan git-tracked files (respects .gitignore) |
| `--json` | Machine-readable JSON output |
| `--min-entropy 3.5` | Set entropy threshold (default: off for scan, 4.0 for entropy command) |
| `--ignore PATH` | Skip a specific path |
| `--full` | Show all results (no truncation) |

### Examples

```bash
# Basic scan
secret-snitch scan

# Scan specific directory
secret-snitch scan ~/projects/my-app

# Scan only git-tracked files (respects .gitignore)
secret-snitch scan --git

# Scan remote repo
secret-snitch url https://github.com/facebook/react

# Deep git history scan
secret-snitch gitlog

# High-entropy detection
secret-snitch entropy 4.5

# JSON output for CI/CD
secret-snitch scan --json > report.json

# Skip node_modules and vendor
secret-snitch scan --ignore node_modules --ignore vendor

# Generate markdown report
secret-snitch report > security-audit.md
```

---

## 🔧 How it works

```
File → read line by line
        │
        ├─ Regex match (70+ patterns)
        │   └─ Match? → { file, line, value, label, severity }
        │
        └─ Entropy check (Shannon > threshold)
            └─ High? → { file, line, value, entropy, severity: "medium" }

Git history:
  git log → git diff each commit → filter "+" lines → same regex
```

### Detection methods

1. **Regex pattern matching** — 70+ hardcoded regex patterns for known secret formats. Each has a severity level (critical / high / medium).

2. **Shannon entropy detection** — Calculates how "random" a string is. High-entropy strings (like `sk_live_4eC39HqLyjWDarjtT1zdp7dc`) are likely secrets even if they don't match known patterns.

3. **Git history scanning** — Runs `git diff` on every commit, checks only added lines (`+`). Catches secrets that were committed then removed.

### Pattern format

```js
[/regex_pattern/g, "Name", "severity"]
```

Example:
```js
[/ghp_[A-Za-z0-9]{36}/g, "GitHub Personal Access Token", "critical"]
```

---

## 🔑 Provider Coverage

| Provider | Patterns |
|----------|----------|
| AWS | Access Key ID, Secret Access Key |
| GitHub | PAT, OAuth, User, Server, Refresh tokens |
| GitLab | Personal Access Token |
| Slack | All token types (`xoxb`, `xoxp`, `xoxa`, `xoxr`, `xoxs`) |
| Discord | Bot Token, Webhook URL |
| Telegram | Bot Token |
| Stripe | Secret Key (live & test), Publishable Key |
| Google | API Key, Service Account |
| Azure | Connection strings, secrets |
| JWT | All JWT tokens (any algorithm) |
| SSH | RSA, DSA, EC, OPENSSH private keys |
| Database | MongoDB, PostgreSQL, MySQL, Redis |
| Heroku | API Key |
| npm | Access Token |
| PyPI | Token |
| Docker | Auth Token |
| Twilio | API Key |
| Generic | Passwords, secrets, API keys, auth tokens |

---

## 🧪 Test with sample data

```bash
# Create a test file
echo 'const key = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"' > test-leak.js

# Scan it
npx secret-snitch scan

# Clean up
rm test-leak.js
```

---

## 🤖 CI/CD Integration

### GitHub Actions

```yaml
# .github/workflows/secret-scan.yml
name: Secret Scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0  # needed for gitlog
      - uses: actions/setup-node@v4
      - run: npx secret-snitch scan --git --json
```

### Pre-commit hook

```bash
#!/bin/sh
# .git/hooks/pre-commit
npx secret-snitch scan --git --json
if [ $? -ne 0 ]; then
  echo "❌ Secrets detected! Commit blocked."
  exit 1
fi
```

---

## 📊 Output Formats

### Terminal (default)

Box-drawing characters, color-coded severity:

```
╔══════════════════════════════════════════════╗
║ ███ CRITICAL (2) █████████████████
║──────────────────────────────────────────────║
║ ! config.js:15
║   AWS Access Key ID
║   AKIAIOSFODNN7EXAMPLE
╚══════════════════════════════════════════════╝
```

### JSON (--json)

```json
[
  {
    "file": "config.js",
    "line": 15,
    "value": "AKIAIOSFODNN7EXAMPLE",
    "label": "AWS Access Key ID",
    "severity": "high",
    "type": "pattern"
  }
]
```

---

## 📁 What gets scanned

### Included
- All text files: `.js`, `.ts`, `.py`, `.go`, `.rs`, `.java`, `.php`, `.rb`, `.swift`, `.kt`, `.c`, `.cpp`, `.cs`, `.yaml`, `.json`, `.xml`, `.toml`, `.ini`, `.env`, `.sh`, `.ps1`, `.sql`, `.tf`, `.md`, `.html`, `.css`, and more
- Hidden files: `.env`, `.env.example`
- Git history (with `gitlog` command)

### Excluded
- Binary files: `.png`, `.jpg`, `.gif`, `.pdf`, `.zip`, `.exe`, `.dll`, `.so`, `.pyc`, `.class`, etc.
- Directories: `node_modules`, `.git`, `.venv`, `venv`, `__pycache__`, `dist`, `build`, `.next`, `.nuxt`, `.cache`, `vendor`, `.gradle`, `target`, `bin`, `obj`

---

## 🧱 Architecture

```
cli.js  →  1 file  →  ~460 lines  →  4 commands  →  0 dependencies
```

- **Zero npm dependencies** — uses only Node.js built-ins (`fs`, `os`, `path`, `child_process`, `fetch`)
- **No database** — patterns are hardcoded, files scanned directly
- **No telemetry** — runs entirely locally, no network calls (except `url` command)
- **No config files** — works out of the box
- **Cross-platform** — Windows, macOS, Linux

---

## 🔒 Security Notes

- `secret-snitch` does NOT send your code anywhere
- All scanning is done locally
- The `url` command clones the repo to a temp directory and deletes it after scanning
- The tool itself contains false positive patterns (it detects hardcoded regex patterns in its own source code — this is expected)

---


## ⭐ Support

If this tool helped you find a secret before it got exploited, give it a star ⭐
