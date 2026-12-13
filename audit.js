import { parseDiff, bounds } from "./engine/diff.js";
import { catalog, rules, levels } from "./engine/rules.js";
import { language, booleanEvidence } from "./engine/language.js";
import { dependencyReview } from "./engine/dependencies.js";
export { status, markdown } from "./engine/reports.js";
export { catalog, levels, sample, suggestion } from "./engine/rules.js";

const owasp = {
  798: "A07",
  295: "A02",
  250: "A01",
  614: "A05",
  489: "A05",
  732: "A01",
  269: "A01",
  942: "A05",
  347: "A08",
};
function finding(rule, row, evidence, source, confidence) {
  const { file, after: line, index } = row;
  const cwe = rule.cwe.slice(4);
  return {
    ...rule,
    id: `${rule.ruleId}:${index + 1}`,
    file,
    index,
    line,
    startLine: line,
    endLine: line,
    language: language(file),
    evidence,
    source,
    confidence,
    description: rule.title,
    impact: rule.risk,
    remediation: rule.fix,
    owasp:
      source === "Offline advisory"
        ? "A06:2021"
        : owasp[cwe]
          ? `${owasp[cwe]}:2021`
          : null,
    references: rule.references ?? [
      `https://cwe.mitre.org/data/definitions/${cwe}.html`,
    ],
    aiStatus: "Not requested",
    review: "Open",
  };
}
/** @param {(row:import("./engine/diff.js").Coordinate)=>void} onRow */
export function audit(text, onRow = () => {}, options = {}) {
  const cap = bounds(options);
  const { rows, changes, lines, added, removed } = parseDiff(text, cap);
  const findings = [],
    dependencies = dependencyReview(rows, lines);
  const matches = new Map(
    dependencies.filter((d) => d.advisory).map((d) => [d.index, d.advisory]),
  );
  function add(...args) {
    if (findings.length >= cap.findings)
      throw Error("Finding limit exceeded; split the patch.");
    findings.push(finding(...args));
  }
  for (const row of rows) {
    if (row.type !== "add") continue;
    const { index, file } = row,
      source = lines[index].slice(1);
    if (matches.has(index))
      add(
        catalog.find((r) => r.ruleId === matches.get(index)),
        row,
        "Exact version in affected range",
        "Offline advisory",
        "High",
      );
    for (const [i, rule] of rules.entries()) {
      const [, , cwe, pattern, , , paths] = rule;
      if (paths && !paths.test(file)) continue;
      if (
        !["CWE-1427", "CWE-798"].includes(cwe) &&
        /^\s*(?:#|\/\/|\*)/.test(source)
      )
        continue;
      const match = pattern.test(source);
      if (!match) continue;
      const ast = booleanEvidence(language(file), source, cwe);
      if (ast === false) continue;
      const evidence =
        ast ||
        (typeof match === "string"
          ? match
          : "Added line matches the rule pattern");
      add(
        catalog[i],
        row,
        evidence,
        ast ? "Statement AST" : "Line heuristic",
        ast || match === "Recognized credential format" ? "High" : "Medium",
      );
    }
  }
  findings.sort(
    (a, b) => levels.indexOf(a.severity) - levels.indexOf(b.severity),
  );
  rows.forEach((row) => onRow(row));
  return {
    files: changes.length,
    changes,
    findings,
    added,
    removed,
    dependencies,
    scope: "Added lines only. No assurance of security.",
  };
}
