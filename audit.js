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
    /\b(?:[\w-]{0,96}[_-])?(?:api[_-]?key|password|passwd|secret|access[_-]?token|token|private[_-]?key|client[_-]?secret|jwt[_-]?secret)["']?\s*[:=]\s*["'`][^"'`\s]{6,}["'`]|-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----|\b(?:AKIA[A-Z0-9]{16}|ghp_\w{36}|(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]+@)/i,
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

// Row callbacks carry coordinates only. Publish them after validating the entire patch.
export function audit(text, onRow = () => {}) {
  if (text.length > 500000) throw Error("Diff exceeds 500,000 characters.");
  const files = new Set(),
    findings = [];
  let file,
    old = 0,
    next = 0,
    line = 0,
    oldLine = 0,
    added = 0,
    removed = 0,
    hunks = 0;
  const rows = text.replace(/\r\n/g, "\n").split("\n");
  if (rows.length > 10000) throw Error("Diff exceeds 10,000 lines.");
  for (const [index, row] of rows.entries()) {
    if (row.startsWith("\\ No newline")) continue;
    if (old || next) {
      if (row.startsWith("+")) {
        onRow({ file, index, after: line, type: "add" });
        next--;
        added++;
        for (const [severity, title, cwe, pattern, risk, fix, paths] of rules) {
          if ((!paths || paths.test(file)) && pattern.test(row.slice(1)))
            findings.push({
              severity,
              title,
              cwe,
              risk,
              fix,
              file,
              line,
              index,
            });
        }
        line++;
      } else if (row.startsWith("-")) {
        onRow({ file, index, before: oldLine++, type: "del" });
        old--;
        removed++;
      } else if (row.startsWith(" ")) {
        old--;
        onRow({ file, index, before: oldLine++, after: line, type: "context" });
        next--;
        line++;
      } else
        throw Error(
          "Incomplete hunk. Check the line counts and context prefixes.",
        );
      if (old < 0 || next < 0)
        throw Error("Hunk line counts do not match the diff.");
    } else if (row.startsWith("diff --git ")) file = null;
    else if (row.startsWith("+++ ") && rows[index - 1]?.startsWith("--- ")) {
      file = row.slice(4).split("\t")[0].replace(/^b\//, "");
      if (file === "/dev/null")
        file = rows[index - 1].slice(4).split("\t")[0].replace(/^a\//, "");
      if (file.length > 1024) throw Error("File path too long.");
    } else if (row.startsWith("@@")) {
      const m = row.match(
        /^@@ -(\d{1,9})(?:,(\d{1,9}))? \+(\d{1,9})(?:,(\d{1,9}))? @@/,
      );
      if (!m || !file)
        throw Error("Expected unified Git diff headers before each hunk.");
      oldLine = Number(m[1]);
      onRow({ file, index, type: "hunk" });
      old = Number(m[2] ?? 1);
      next = Number(m[4] ?? 1);
      line = Number(m[3]);
      files.add(file);
      hunks++;
    } else if (
      (/^[+-]/.test(row) && !row.startsWith("--- ")) ||
      /^(?:GIT binary patch|Binary files )/.test(row)
    )
      throw Error("Unsupported or malformed patch. Use a unified text diff.");
  }
  if (!hunks || old || next || !added)
    throw Error(
      "Provide a complete unified diff with at least one added line.",
    );
  findings.sort(
    (a, b) => levels.indexOf(a.severity) - levels.indexOf(b.severity),
  );
  return { files: files.size, findings, added, removed };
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
