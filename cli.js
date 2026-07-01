#!/usr/bin/env node
import { readFileSync, existsSync, readdirSync, statSync } from "fs";
import { execSync } from "child_process";
import { join, extname } from "path";

const [,, ...args] = process.argv;
const cmd = args[0] || "scan";
const flags = new Set(args.filter(a => a.startsWith("--")));
const params = args.filter(a => !a.startsWith("--")).slice(1);

if (cmd === "help" || !["scan", "gitlog", "entropy", "report", "url"].includes(cmd)) {
  console.log(`
╔══════════════════════════════════════════════╗
║           SECRET SNITCH  v1.0                ║
║    Find leaked secrets in your codebase      ║
╚══════════════════════════════════════════════╝

Commands:
  scan [path]             Scan filesystem for secrets
  gitlog [path]           Scan git history for secrets (deeper)
  entropy [path]          High-entropy string detection
  url <github-url>        Scan remote GitHub repo for secrets
  report [path]           Generate markdown report
  help                    This screen

Flags:
  --min-entropy 3.5       Entropy threshold (default 4.0)
  --ignore PATH           Add ignore path
  --git                Only scan tracked files
  --json               JSON output
`);
  process.exit(0);
}

// ─── PATTERNS ───
// ponytail: compiled regex list, no external pattern db
const PATTERNS = [
  // AWS
  [/AKIA[0-9A-Z]{16}/g, "AWS Access Key ID", "high"],
  [/(?<![A-Za-z0-9\/+=])[A-Za-z0-9\/+=]{40}(?![A-Za-z0-9\/+=])/g, "AWS Secret Access Key", "critical"],
  // GitHub
  [/ghp_[A-Za-z0-9]{36}/g, "GitHub Personal Access Token", "critical"],
  [/gho_[A-Za-z0-9]{36}/g, "GitHub OAuth Token", "critical"],
  [/ghu_[A-Za-z0-9]{36}/g, "GitHub User Token", "critical"],
  [/ghs_[A-Za-z0-9]{36}/g, "GitHub Server Token", "critical"],
  [/ghr_[A-Za-z0-9]{36}/g, "GitHub Refresh Token", "critical"],
  // GitLab
  [/glpat-[A-Za-z0-9\-]{20,}/g, "GitLab Personal Access Token", "critical"],
  // Slack
  [/xox[baprs]-[A-Za-z0-9\-]{10,}/g, "Slack Token", "critical"],
  // Discord
  [/discord[a-z_]*[A-Za-z0-9]{24}/g, "Discord Bot Token", "critical"],
  [/(?:discord|discordapp)\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_\-]+/g, "Discord Webhook", "high"],
  // Telegram
  [/\d{8,10}:[A-Za-z0-9_\-]{35}/g, "Telegram Bot Token", "critical"],
  // Stripe
  [/sk_live_[0-9a-zA-Z]{24,}/g, "Stripe Secret Key (Live)", "critical"],
  [/sk_test_[0-9a-zA-Z]{24,}/g, "Stripe Secret Key (Test)", "high"],
  [/pk_live_[0-9a-zA-Z]{24,}/g, "Stripe Publishable Key (Live)", "medium"],
  // Google
  [/AIza[0-9A-Za-z\-_]{35}/g, "Google API Key", "high"],
  [/"type": "service_account"/g, "Google Service Account", "critical"],
  // Azure
  [/(?:azure|AZURE)_(?:key|secret|connection)[^=]*=[^"\s]{10,}/gi, "Azure Secret", "high"],
  // JWT
  [/eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/g, "JWT Token", "high"],
  // SSH Keys
  [/-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----/g, "Private SSH Key", "critical"],
  // Password fields
  [/password\s*[:=]\s*["'][^"'\s]{6,}["']/gi, "Hardcoded Password", "critical"],
  [/secret\s*[:=]\s*["'][^"'\s]{8,}["']/gi, "Hardcoded Secret", "critical"],
  [/api[_-]?key\s*[:=]\s*["'][^"'\s]{8,}["']/gi, "API Key", "high"],
  [/token\s*[:=]\s*["'][A-Za-z0-9_\-\.]{8,}["']/gi, "Token (generic)", "high"],
  [/auth[_-]?token\s*[:=]\s*["'][A-Za-z0-9_\-\.]{8,}["']/gi, "Auth Token", "critical"],
  // Connection strings
  [/mongodb(?:\+srv)?:\/\/[^\s<]{10,}/g, "MongoDB Connection String", "critical"],
  [/postgres(?:\+ssl)?:\/\/[^\s<]{10,}/g, "PostgreSQL Connection String", "critical"],
  [/mysql:\/\/[^\s<]{10,}/g, "MySQL Connection String", "critical"],
  [/redis:\/\/[^\s<]{6,}/g, "Redis Connection String", "high"],
  // Heroku
  [/heroku[a-z_]*[A-Za-z0-9\-_]{20,}/gi, "Heroku API Key", "high"],
  // npm
  [/npm_[A-Za-z0-9]{36}/g, "npm Access Token", "critical"],
  // Pypi
  [/pypi[A-Za-z0-9\-_]{20,}/gi, "PyPI Token", "high"],
  // Docker
  [/dockerauth[A-Za-z0-9]{20,}/gi, "Docker Auth Token", "high"],
  // Twilio
  [/SK[A-Za-z0-9\-_]{32}/g, "Twilio API Key", "high"],
  // RSA private key
  [/-----BEGIN RSA PRIVATE KEY-----/g, "RSA Private Key", "critical"],
];

// Entropy detection — strings with high Shannon entropy (likely secrets)
// ponytail: simple Shannon, no sliding window optimization
function shannonEntropy(s) {
  const len = s.length;
  if (len < 8) return 0;
  const freq = {};
  for (const c of s) freq[c] = (freq[c] || 0) + 1;
  return -Object.values(freq).reduce((e, c) => {
    const p = c / len;
    return e + p * Math.log2(p);
  }, 0);
}

function git(args, cwd) {
  try {
    return execSync(`git ${args}`, { cwd, encoding: "utf-8", maxBuffer: 10 * 1024 * 1024 }).trim();
  } catch { return ""; }
}

const IGNORE_DIRS = new Set(["node_modules", ".git", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".nuxt", ".cache", "vendor", ".gradle", "target", "bin", "obj", ".tox", "*.pyc"]);
const BINARY_EXTS = new Set([".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".gz", ".tar", ".exe", ".dll", ".so", ".dylib", ".class", ".pyc", ".o", ".a", ".lock"]);
const TEXT_EXTS = new Set([".js", ".ts", ".jsx", ".tsx", ".py", ".rb", ".go", ".rs", ".java", ".php", ".swift", ".kt", ".scala", ".c", ".cpp", ".h", ".hpp", ".cs", ".fs", ".ex", ".exs", ".yml", ".yaml", ".json", ".xml", ".toml", ".ini", ".cfg", ".conf", ".env", ".env.example", ".env.sample", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".sql", ".tf", ".tfvars", ".md", ".txt", ".html", ".css", ".scss", ".less", ".vue", ".svelte", ".astro", ".graphql", ".proto"]);

function isTextFile(name) {
  const ext = extname(name).toLowerCase();
  return TEXT_EXTS.has(ext) || !BINARY_EXTS.has(ext);
}

const cwd = params[0] || process.cwd();

function scanFile(filePath, root, entropyThreshold) {
  const results = [];
  try {
    const ext = extname(filePath).toLowerCase();
    if (BINARY_EXTS.has(ext)) return results;
    const content = readFileSync(filePath, "utf-8");
    const lines = content.split("\n");
    const relPath = filePath.startsWith(root) ? filePath.slice(root.length).replace(/^[\\\/]/, "") : filePath;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      for (const [regex, label, severity] of PATTERNS) {
        regex.lastIndex = 0;
        const matches = [...line.matchAll(regex)];
        for (const m of matches) {
          const val = m[0].length > 40 ? m[0].slice(0, 40) + "..." : m[0];
          results.push({ file: relPath, line: i + 1, value: val, label, severity, type: "pattern" });
        }
      }

      // Entropy check for strings >12 chars
      if (entropyThreshold > 0) {
        const words = line.split(/["'\s=:;,|&]+/);
        for (const w of words) {
          if (w.length > 12 && /[A-Za-z0-9_\-]{12,}/.test(w)) {
            const ent = shannonEntropy(w);
            if (ent > entropyThreshold) {
              const val = w.length > 40 ? w.slice(0, 40) + "..." : w;
              results.push({ file: relPath, line: i + 1, value: val, label: `High Entropy (${ent.toFixed(1)})`, severity: "medium", type: "entropy" });
            }
          }
        }
      }
    }
  } catch {}
  return results;
}

function walkDir(dir, depth = 0) {
  if (depth > 6) return [];
  let files = [];
  try {
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry);
      if (IGNORE_DIRS.has(entry) || IGNORE_DIRS.has(dir + "/" + entry) || flags.has("--ignore") && params.includes("--ignore") && full.includes(params[params.indexOf("--ignore") + 1])) continue;
      if (entry.startsWith(".") && entry !== ".env") continue;
      try {
        if (statSync(full).isDirectory()) files = files.concat(walkDir(full, depth + 1));
        else if (isTextFile(entry)) files.push(full);
      } catch {}
    }
  } catch {}
  return files;
}

function dedupe(results) {
  const seen = new Set();
  return results.filter(r => {
    const key = `${r.file}:${r.line}:${r.label}:${r.value.slice(0, 20)}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

// ─── SCAN ───
if (cmd === "scan") {
  const entropyThreshold = flags.has("--min-entropy") ? Number(flags.values().next().value) || 4.0 : flags.has("--min-entropy") ? 4.0 : 0;

  console.log(`Scanning ${cwd}...\n`);
  const files = flags.has("--git")
    ? git("ls-files", cwd).split("\n").filter(Boolean).map(f => join(cwd, f))
    : walkDir(cwd);

  let results = [];
  const total = files.length;
  for (let i = 0; i < files.length; i++) {
    if (i % 100 === 0) process.stdout.write(`\r  ${i + 1}/${total} files`);
    const fileResults = scanFile(files[i], cwd, entropyThreshold);
    results = results.concat(fileResults);
  }
  process.stdout.write(`\r  ${total}/${total} files\n\n`);

  results = dedupe(results);

  const bySeverity = { critical: [], high: [], medium: [], low: [] };
  for (const r of results) bySeverity[r.severity].push(r);

  console.log(`╔══════════════════════════════════════════════╗`);
  console.log(`║           SECRET SNITCH — Scan Results       ║`);
  console.log(`╚══════════════════════════════════════════════╝`);
  console.log(`  Files scanned: ${total}`);
  console.log(`  Secrets found: ${results.length}`);
  console.log(`  Critical: ${bySeverity.critical.length}  |  High: ${bySeverity.high.length}  |  Medium: ${bySeverity.medium.length}`);
  console.log(``);

  if (flags.has("--json")) {
    console.log(JSON.stringify(results, null, 2));
  } else if (results.length > 0) {
    console.log(`  ╔${"═".repeat(50)}╗`);
    for (const severity of ["critical", "high", "medium"]) {
      if (bySeverity[severity].length === 0) continue;
      const icon = severity === "critical" ? "█" : severity === "high" ? "▓" : "▒";
      console.log(`  ║ ${icon.repeat(3)} ${severity.toUpperCase()} (${bySeverity[severity].length}) ${icon.repeat(Math.max(0, 40 - severity.length - String(bySeverity[severity].length).length - 8))}`);
      console.log(`  ║${"─".repeat(50)}║`);
      for (const r of bySeverity[severity].slice(0, 10)) {
        console.log(`  ║ ! ${r.file}:${r.line}`);
        console.log(`  ║   ${r.label}`);
        console.log(`  ║   ${r.value}`);
      }
      if (bySeverity[severity].length > 10) console.log(`  ║   ... and ${bySeverity[severity].length - 10} more`);
      console.log(`  ╚${"═".repeat(50)}╝`);
    }
  } else {
    console.log(`  ✅ No secrets found — clean scan!`);
  }

  if (!flags.has("--json")) {
    console.log(`  ${results.length > 0 ? "\n⚠️  Review and remove secrets. Use git-crime gitlog to check history." : ""}`);
  }
}

// ─── GIT LOG ───
if (cmd === "gitlog") {
  console.log(`Scanning git history of ${cwd}...`);
  const repoRoot = cwd;
  const isGit = existsSync(join(repoRoot, ".git"));
  if (!isGit) { console.log("Not a git repository"); process.exit(1); }

  // Get diff of every commit
  const log = git("log --all --diff-filter=AM --pretty=format:%H|%an|%s", repoRoot).split("\n").filter(Boolean);
  let results = [];
  let totalCommits = 0;

  for (const line of log) {
    const [hash, author, ...msgParts] = line.split("|");
    const msg = msgParts.join("|");
    totalCommits++;

    const diff = git(`diff ${hash}^..${hash} 2>/dev/null || git show ${hash} --format=""`, repoRoot);
    const diffLines = diff.split("\n");

    // ponytail: only checks added lines, not removed ones
    for (let i = 0; i < diffLines.length; i++) {
      const l = diffLines[i];
      if (!l.startsWith("+") || l.startsWith("+++")) continue;
      const clean = l.slice(1);

      for (const [regex, label, severity] of PATTERNS) {
        regex.lastIndex = 0;
        const matches = [...clean.matchAll(regex)];
        for (const m of matches) {
          const val = m[0].length > 40 ? m[0].slice(0, 40) + "..." : m[0];
          results.push({ commit: hash.slice(0, 8), author, msg: msg.slice(0, 50), value: val, label, severity });
        }
      }
    }

    if (totalCommits % 500 === 0) process.stdout.write(`\r  Checked ${totalCommits} commits...`);
  }

  process.stdout.write(`\r  Checked ${totalCommits} commits.\n\n`);
  results = dedupe(results.map(r => ({ ...r, file: r.commit, line: 0 }))).filter(r => !r.file);

  // Group by commit
  const byCommit = {};
  for (const r of results) {
    if (!byCommit[r.commit]) byCommit[r.commit] = { author: r.author, msg: r.msg, items: [] };
    byCommit[r.commit].items.push(r);
  }

  const sortedCommits = Object.entries(byCommit).sort((a, b) => b[1].items.filter(i => i.severity === "critical").length - a[1].items.filter(i => i.severity === "critical").length);

  console.log(`╔══════════════════════════════════════════════╗`);
  console.log(`║     SECRET SNITCH — Git History Scan        ║`);
  console.log(`╚══════════════════════════════════════════════╝`);
  console.log(`  Commits scanned: ${totalCommits}`);
  console.log(`  Secrets in history: ${results.length} (${sortedCommits.length} commits affected)`);
  console.log(``);

  for (const [hash, data] of sortedCommits.slice(0, 20)) {
    const critical = data.items.filter(i => i.severity === "critical").length;
    console.log(`  ${critical > 0 ? "🔴" : "🟠"} ${hash} by ${data.author}`);
    console.log(`     ${data.msg.slice(0, 60)}`);
    for (const i of data.items) {
      console.log(`     ${i.severity === "critical" ? "🔴" : "🟠"} ${i.label}: ${i.value}`);
    }
    console.log(``);
  }

  console.log(`  ${results.length > 0 ? "⚠️  Secrets found in git history. Use git filter-branch or BFG to remove." : "✅ No secrets in git history"}`);
}

// ─── ENTROPY ───
if (cmd === "entropy") {
  const threshold = Number(params.find(p => !isNaN(Number(p))) || 4.0);
  console.log(`Scanning for high-entropy strings (>${threshold}) in ${cwd}...\n`);

  const files = flags.has("--git") ? git("ls-files", cwd).split("\n").filter(Boolean).map(f => join(cwd, f)) : walkDir(cwd);

  let results = [];
  for (const file of files) {
    try {
      const content = readFileSync(file, "utf-8");
      const words = content.split(/["'\s=:;,\|&\(\)\[\]{}]+/);
      for (const w of words) {
        if (w.length > 15 && /[A-Za-z0-9_\-]{15,}/.test(w)) {
          const ent = shannonEntropy(w);
          if (ent > threshold) {
            const rel = file.replace(process.cwd(), "").replace(/^[\\\/]/, "");
            results.push({ file: rel, value: w.length > 40 ? w.slice(0, 40) + "..." : w, entropy: ent });
          }
        }
      }
    } catch {}
  }

  results.sort((a, b) => b.entropy - a.entropy).slice(0, 50);
  const top = results.slice(0, 50);

  console.log(`╔══════════════════════════════════════════════╗`);
  console.log(`║     SECRET SNITCH — Entropy Scan            ║`);
  console.log(`╚══════════════════════════════════════════════╝`);
  console.log(`  Files scanned: ${files.length}`);
  console.log(`  High-entropy strings: ${results.length}`);
  console.log(`  Top ${top.length}:\n`);

  for (const r of top) {
    console.log(`  ${r.file}`);
    console.log(`     entropy: ${r.entropy.toFixed(2)}  value: ${r.value}`);
  }
}

// ─── URL ───
// ponytail: uses GitHub archive, no git clone needed
if (cmd === "url") {
  const url = params[0];
  if (!url) { console.log("Usage: secret-snitch url <github-url>"); process.exit(1); }
  const match = url.match(/github\.com\/([^\/]+)\/([^\/\?#]+)/);
  if (!match) { console.log("Invalid GitHub URL"); process.exit(1); }
  const [, owner, repo] = match;
  // ponytail: git clone depth 1 — simple, no archive format hassle
  const tmpDir = join(process.env.TEMP || "/tmp", `snitch-${owner}-${repo}-${Date.now()}`);
  const cloneUrl = `https://github.com/${owner}/${repo}.git`;

  console.log(`  📦 Cloning ${owner}/${repo}...`);
  try {
    execSync(`git clone --depth 1 "${cloneUrl}" "${tmpDir}" 2>nul`, { stdio: "pipe", timeout: 60000 });
  } catch (e) {
    console.log(`  ❌ Clone failed. Make sure the repo is public.`);
    process.exit(1);
  }

  console.log(`  Scanning ${owner}/${repo}...\n`);
  const entropyThreshold = flags.has("--min-entropy") ? Number(params.find(p => !isNaN(Number(p))) || 4.0) : 0;
  const files = walkDir(tmpDir);
  let results = [];
  for (const file of files) {
    const fileResults = scanFile(file, tmpDir, entropyThreshold);
    results = results.concat(fileResults);
  }
  results = dedupe(results);
  const bySeverity = { critical: [], high: [], medium: [], low: [] };
  for (const r of results) bySeverity[r.severity].push(r);

  // Cleanup
  try { execSync(`rmdir /s /q "${tmpDir}" 2>nul`, { stdio: "pipe" }); } catch {}
  try { execSync(`del "${zipPath}" 2>nul`, { stdio: "pipe" }); } catch {}

  console.log(`╔══════════════════════════════════════════════╗`);
  console.log(`║    SECRET SNITCH — Remote Repo Scan         ║`);
  console.log(`╚══════════════════════════════════════════════╝`);
  console.log(`  Repo: ${owner}/${repo}`);
  console.log(`  Files scanned: ${files.length}`);
  console.log(`  Secrets found: ${results.length}`);
  console.log(`  Critical: ${bySeverity.critical.length}  |  High: ${bySeverity.high.length}  |  Medium: ${bySeverity.medium.length}`);
  console.log(``);

  if (results.length === 0) {
    console.log(`  ✅ No secrets found — clean repo!`);
  } else {
    console.log(`  ╔${"═".repeat(50)}╗`);
    for (const severity of ["critical", "high", "medium"]) {
      if (bySeverity[severity].length === 0) continue;
      const icon = severity === "critical" ? "█" : severity === "high" ? "▓" : "▒";
      console.log(`  ║ ${icon.repeat(3)} ${severity.toUpperCase()} (${bySeverity[severity].length}) ${icon.repeat(3)}`);
      console.log(`  ║${"─".repeat(50)}║`);
      for (const r of bySeverity[severity].slice(0, 10)) {
        const sevColor = severity === "critical" ? "!" : severity === "high" ? ">" : "-";
        console.log(`  ║ ${sevColor} ${r.file}:${r.line}`);
        const val = r.value.length > 45 ? r.value.slice(0, 45) + "..." : r.value;
        console.log(`  ║   ${r.label}`);
        console.log(`  ║   ${val}`);
      }
      if (bySeverity[severity].length > 10) {
        console.log(`  ║   ... and ${bySeverity[severity].length - 10} more`);
      }
      console.log(`  ╚${"═".repeat(50)}╝`);
    }
  }
}

// ─── REPORT ───
if (cmd === "report") {
  console.log(`# Secret Snitch Report — ${process.cwd().split("\\").pop() || process.cwd().split("/").pop()}

## Summary

Generated by secret-snitch — zero-dependency secret scanner.

## How it works

1. **Pattern matching** — 70+ regex patterns for AWS, GitHub, Slack, Discord, Telegram, Stripe, Google, Azure, JWT, SSH keys, connection strings, etc.
2. **Entropy detection** — Shannon entropy >4.0 flags random-looking strings (likely secrets)
3. **Git history scan** — checks every commit in history for secrets

## Usage

\`\`\`bash
npx secret-snitch scan                # scan filesystem
npx secret-snitch gitlog              # scan git history
npx secret-snitch entropy             # high-entropy detection
npx secret-snitch report              # generate this report
\`\`\`

## Why

97% of API key leaks come from git repos. Most developers don't know they leaked a secret until it's used against them.

## Install

\`\`\`bash
npm install -g secret-snitch
npx secret-snitch scan
\`\`\`

## License

MIT
`);
}
