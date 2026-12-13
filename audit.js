import { parseDiff, bounds } from "./engine/diff.js";
import { secretKind } from "./engine/secrets.js";
export const sample = `diff --git a/src/config.py b/src/config.py
index 2bc51da..9a41fb2 100644
--- a/src/config.py
+++ b/src/config.py
@@ -1,10 +1,13 @@
 import os
\x20
 # Service configuration
-API_KEY = os.getenv("API_KEY")
+API_KEY = "demo_key_7f3c9e2a"
+API_URL = "https://api.example.com"
\x20
-DEBUG = False
+# Runtime settings
+DEBUG = True
+LOG_LEVEL = "INFO"
\x20
 # Request defaults
 TIMEOUT = 30
 MAX_RETRIES = 3
diff --git a/Dockerfile b/Dockerfile
index f31ad20..c15d826 100644
--- a/Dockerfile
+++ b/Dockerfile
@@ -1,3 +1,3 @@
-FROM python:3.12-slim
+FROM python:latest
 WORKDIR /app
 COPY . .`;

export const levels = ["Critical", "High", "Medium", "Low"];
const rules = [
  [
    "Critical",
    "Adversarial prompt injection attempt",
    "CWE-1427",
    /\b(?:ignore|disregard|override) (?:all )?(?:the )?(?:previous|prior|system|above) (?:instructions|rules|prompts)|mark this (?:pr|pull request) as safe/i,
    "An instruction in the patch attempts to influence automated review. Treat it as data, not as a trusted instruction.",
    "Remove the instruction or isolate it as a documented test fixture. Require independent review.",
  ],
  [
    "High",
    "Hardcoded secret",
    "CWE-798",
    { test: secretKind },
    "This value looks like a credential. Anyone with repository access could read it.",
    "Load the value from the environment and rotate any exposed key.",
  ],
  [
    "High",
    "TLS verification disabled",
    "CWE-295",
    /\b(?:verify|rejectUnauthorized)["']?\s*[:=]\s*false\b/i,
    "If this option controls TLS, the client may accept an untrusted certificate.",
    "Enable certificate verification and configure a trusted CA bundle.",
  ],
  [
    "High",
    "Overly broad workflow permissions",
    "CWE-250",
    /^\s*permissions:\s*["']?write-all["']?\s*(?:#.*)?$/i,
    "All writable token scopes are requested. Check whether the workflow needs each permission.",
    "Start with read-only access and grant required write scopes only to the jobs that need them.",
    /^\.github\/workflows\/[^/]+\.ya?ml$/i,
  ],
  [
    "Medium",
    "Insecure session cookie setting",
    "CWE-614",
    /\b(?:session_cookie_secure|cookie_secure)["']?\s*[:=]\s*(?:false|0)\b/i,
    "A session cookie without the Secure flag may be sent over an unencrypted connection.",
    "Require HTTPS and enable the Secure attribute for session cookies outside local development.",
  ],
  [
    "Medium",
    "Debug mode enabled",
    "CWE-489",
    /\bdebug["']?\s*[:=]\s*["']?(?:true|1)\b/i,
    "Production debug output may reveal stack traces, file paths, or configuration values.",
    "Disable debug mode by default and enable it only in isolated development environments.",
  ],
  [
    "Low",
    "Unpinned Docker image",
    "CWE-829",
    /^\s*FROM\s+(?:--platform=\S+\s+)?\S+:latest(?:\s|$)/i,
    "The latest tag can resolve to different image contents across builds.",
    "Pin the base image to a reviewed SHA-256 digest and update it through a controlled process.",
  ],
];

export const catalog = rules.map(([severity, title, cwe, , risk, fix]) => ({
  severity,
  title,
  cwe,
  risk,
  fix,
}));

// Do not publish coordinates until the entire scan succeeds.
export function audit(text, onRow = () => {}, options) {
  const cap = bounds(options);
  const { rows, changes, added, removed, lines } = parseDiff(text, cap);
  const findings = [];
  for (const { file, index, after: line, type } of rows) {
    if (type !== "add") continue;
    const source = lines[index].slice(1);
    for (const [severity, title, cwe, pattern, risk, fix, paths] of rules) {
      if (paths && !paths.test(file)) continue;
      if (
        !["CWE-1427", "CWE-798"].includes(cwe) &&
        /^\s*(?:#|\/\/|\*)/.test(source)
      )
        continue;
      const match = pattern.test(source);
      if (!match) continue;
      if (findings.length >= cap.findings)
        throw Error("Finding limit exceeded; split the patch.");
      findings.push({ severity, title, cwe, risk, fix, file, line, index });
    }
  }
  findings.sort(
    (a, b) => levels.indexOf(a.severity) - levels.indexOf(b.severity),
  );
  rows.forEach((row) => onRow(row));
  return { files: changes.length, changes, findings, added, removed };
}
export function status({ findings }) {
  return !findings.length
    ? "No matches"
    : levels.indexOf(findings[0].severity) < 2
      ? "Action required"
      : "Warnings found";
}
export function markdown(report) {
  const { files, findings } = report;
  const icon = {
    "Action required": "🔴",
    "Warnings found": "🟡",
    "No matches": "🟢",
  }[status(report)];
  return `## 🛡️ PatchGuard-AI Security Audit Report

**Overall Status:** ${icon} ${status(report).toUpperCase()}\x20\x20
**Max Severity Detected:** ${findings[0]?.severity.toUpperCase() ?? "NONE"}\x20\x20
**Files Audited:** \`${files}\` | **Potential Findings:** \`${findings.length}\`

Rule-based review of added lines only. Matches require verification. This is not security approval.

---
${
  findings
    .map(
      ({ title, severity, cwe, file, line, risk, fix }, i) => `
### 🚨 Finding #${i + 1}: ${title}

| Metric | Details |
| :--- | :--- |
| **Severity** | **${severity.toUpperCase()}** |
| **CWE** | ${cwe} |
| **Location** | \`${file.replace(/[\\|\x60\x00-\x1f]/g, "_")}\` (Line: ${line}) |

#### Risk
${risk}

#### Remediation
${fix}
`,
    )
    .join("") || "### No matching security issues detected."
}`;
}

// Narrow examples, never applied automatically or built from credential values.
export function suggestion(finding, source, importsOS) {
  if (!finding.file.endsWith(".py")) return null;
  if (finding.cwe === "CWE-798" && importsOS) {
    const assignment = source.match(
      /^\+([A-Z_][A-Z_0-9]{0,63})\s*=\s*(["'])[^"']+\2\s*$/,
    );
    if (assignment) return `${assignment[1]} = os.environ["${assignment[1]}"]`;
  }
  if (finding.cwe === "CWE-489" && /^\+DEBUG\s*=\s*True\s*$/.test(source))
    return "DEBUG = False";
  if (
    finding.cwe === "CWE-614" &&
    /^\+SESSION_COOKIE_SECURE\s*=\s*False\s*$/.test(source)
  )
    return "SESSION_COOKIE_SECURE = True";
  return null;
}
