import { levels } from "./rules.js";
export function status({ findings, added }) {
  if (added === 0) return "No added lines";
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
    "No added lines": "⚪",
  }[status(report)];
  return `## 🛡️ PatchGuard-AI Security Audit Report

**Overall Status:** ${icon} ${status(report).toUpperCase()}\x20\x20
**Max Severity Detected:** ${findings[0]?.severity.toUpperCase() ?? "NONE"}\x20\x20
**Files Changed:** \`${files}\` | **Potential Findings:** \`${findings.length}\`

Added lines: ${report.added}. Removed lines: ${report.removed}. Dependency declarations recognized: ${report.dependencies.length}.

Rule-based review of added lines only. Matches require verification. This is not security approval.

---
${
  findings
    .map(
      (
        {
          title,
          severity,
          cwe,
          file,
          line,
          risk,
          fix,
          id,
          ruleId,
          owasp,
          review,
          confidence,
          source,
          evidence,
          aiStatus,
          references,
        },
        i,
      ) => `
### 🚨 Finding #${i + 1}: ${title}

| Metric | Details |
| :--- | :--- |
| **ID / Rule** | ${id} / ${ruleId} |
| **Review** | ${review} |
| **Confidence** | ${confidence} |
| **Evidence** | ${source}: ${evidence} |
| **AI** | ${aiStatus} |
| **OWASP** | ${owasp ?? "Not mapped"} |
| **Severity** | **${severity.toUpperCase()}** |
| **CWE** | ${cwe} |
| **Location** | \`${file.replace(/[\\|\x60\x00-\x1f]/g, "_")}\` (Line: ${line}) |

#### Risk
${risk}

#### Remediation
${fix}

References: ${references.join(", ")}
`,
    )
    .join("") ||
  (report.added
    ? "### No matching security issues detected."
    : "### No added lines to inspect.")
}`;
}
export function sarif(report) {
  const rules = new Map();
  const results = report.findings.map((f) => {
    if (!rules.has(f.ruleId))
      rules.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.title },
        fullDescription: { text: f.risk },
        help: { text: f.fix },
        helpUri: f.references[0],
        properties: { tags: [f.cwe, ...(f.owasp ? [f.owasp] : [])] },
      });
    const {
      ruleId,
      id,
      confidence,
      severity,
      cwe,
      owasp,
      evidence,
      source,
      review,
      aiStatus,
      startLine,
      endLine,
    } = f;
    return {
      ruleId,
      level:
        severity === "Low"
          ? "note"
          : severity === "Medium"
            ? "warning"
            : "error",
      message: { text: `${f.title}: ${f.risk} ${f.fix}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: f.file.split("/").map(encodeURIComponent).join("/"),
            },
            region: { startLine, endLine },
          },
        },
      ],
      properties: {
        id,
        severity,
        cwe,
        owasp,
        source,
        confidence,
        evidence,
        review,
        aiStatus,
      },
    };
  });
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "PatchGuard AI", rules: [...rules.values()] } },
        results,
        properties: {
          scope: report.scope,
          added: report.added,
          removed: report.removed,
        },
      },
    ],
  };
}
export function serialize(report, format) {
  if (format === "md") return markdown(report);
  if (format === "json") return JSON.stringify(report, null, 2);
  if (format === "sarif") return JSON.stringify(sarif(report), null, 2);
  throw Error("Unknown export format.");
}
