# secret-snitch

Scan your codebase and git history for leaked secrets — API keys, tokens, passwords, SSH keys, and more. 70+ provider patterns. Zero dependencies.

```bash
npx secret-snitch scan
```

## What it detects

| Category | Examples |
|----------|----------|
| Cloud | AWS Access Key, AWS Secret, Google API Key, Azure Secret |
| Git | GitHub PAT, GitLab Token, npm Token, PyPI Token |
| Messaging | Slack Token, Discord Bot Token, Telegram Bot Token |
| Payment | Stripe Live/Test Key |
| Auth | JWT, OAuth tokens, service accounts |
| Crypto | RSA Private Key, SSH Private Key |
| Database | MongoDB, PostgreSQL, MySQL, Redis connection strings |
| Generic | Hardcoded passwords, secrets, API keys, tokens |
| Entropy | High-entropy strings (Shannon >4.0) |

## Usage

```bash
secret-snitch scan [path]           Scan filesystem for secrets
secret-snitch gitlog [path]         Scan git history (deep)
secret-snitch entropy [path]        High-entropy string detection
secret-snitch report [path]         Generate markdown report

Flags:
  --min-entropy 4.0   Entropy threshold (default: off)
  --git               Only scan git-tracked files
  --ignore PATH       Skip a path
  --json              Machine-readable output
```

## Why

97% of API key leaks come from git repos. Most developers don't know they leaked until it's too late. Run `secret-snitch` before `git push`.

## Install

```bash
npm install -g secret-snitch
# or
npx secret-snitch scan
```
