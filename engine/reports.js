import { levels } from "./rules.js";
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
