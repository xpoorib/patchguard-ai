// Narrow, offline GHSA snapshot. Only exact stable versions are compared.
// Reviewed against the GitHub advisory API on 2026-12-13. Upper bounds exclusive.
/** @type {[string,string,string,string,string,[string,string][]][]} */
const advisories = [
  [
    "npm",
    "lodash",
    "GHSA-35jh-r3h4-6jhm",
    "High",
    "CWE-77",
    [["0.0.0", "4.17.21"]],
  ],
  [
    "pip",
    "requests",
    "GHSA-j8r2-6x86-q33q",
    "Medium",
    "CWE-200",
    [["2.3.0", "2.31.0"]],
  ],
  [
    "go",
    "golang.org/x/crypto",
    "GHSA-v778-237x-gjrc",
    "Critical",
    "CWE-285",
    [["0.0.0", "0.31.0"]],
  ],
  [
    "cargo",
    "regex",
    "GHSA-m5pq-gvj9-9vr8",
    "High",
    "CWE-400",
    [["0.0.0", "1.5.5"]],
  ],
  [
    "composer",
    "laravel/framework",
    "GHSA-gv7v-rgg6-548h",
    "High",
    "CWE-88",
    [
      ["0.0.0", "6.20.45"],
      ["7.0.0", "7.30.7"],
      ["8.0.0", "8.83.28"],
      ["9.0.0", "9.52.17"],
      ["10.0.0", "10.48.23"],
      ["11.0.0", "11.31.0"],
    ],
  ],
];
export const advisoryRules = advisories.map(
  ([ecosystem, name, id, severity, cwe]) => ({
    ruleId: id,
    title: `Advisory match: ${name}`,
    severity,
    cwe,
    risk: `The exact ${ecosystem} declaration falls in the affected range of ${id}. Installed versions and reachability are not established.`,
    fix: "Check the lockfile and select a reviewed release outside the affected range.",
    references: [`https://github.com/advisories/${id}`],
  }),
);
function version(s) {
  return s.split(".").reduce((n, p) => n * 1e4 + Number(p), 0);
}
function declaration(file, line, section) {
  const base = file.split("/").at(-1);
  if (/^(?:package|composer)\.json$/.test(base)) {
    const npm = base === "package.json";
    if (
      !section ||
      !(
        npm
          ? /^(?:devDependencies|dependencies|optionalDependencies|peerDependencies)$/
          : /^require(?:-dev)?$/
      ).test(section)
    )
      return;
    const m = line.match(/^\s*"([@\w./-]+)"\s*:\s*"([^"\s]+)"\s*,?\s*$/);
    if (m) return [npm ? "npm" : "composer", m[1], m[2]];
  } else if (/^requirements(?:[-.][\w-]+)?\.txt$/.test(base)) {
    const m = line.match(
      /^\s*([\w.-]+)\s*((?:==|[~!=<>])[^\s;#]*)?\s*(?:#.*)?$/,
    );
    if (m)
      return [
        "pip",
        m[1].toLowerCase().replace(/[_.]+/g, "-"),
        (m[2] ?? "*").replace(/^==/, ""),
      ];
  } else if (base === "go.mod") {
    const m = line.match(
      /^\s*(require\s+)?([\w./-]+)\s+v([\w.+-]+)\s*(?:\/\/.*)?$/,
    );
    if (m && (m[1] || section === "require")) return ["go", m[2], m[3]];
  } else if (
    base === "Cargo.toml" &&
    /^(?:(?:dev|build)-)?dependencies$/.test(section ?? "")
  ) {
    const m = line.match(/^\s*([\w-]+)\s*=\s*"([^"\s]+)"\s*(?:#.*)?$/);
    if (m)
      return ["cargo", m[1], m[2].startsWith("=") ? m[2].slice(1) : "^" + m[2]];
  }
}
export function dependencyReview(rows, lines) {
  const items = [];
  let section;
  for (const { file, index, type, after: line } of rows) {
    if (type === "hunk") {
      section = lines[index]
        .split(" @@ ")[1]
        ?.match(/"([\w-]+)"\s*:\s*\{/)?.[1];
      continue;
    }
    if (!line) continue;
    const s = lines[index].slice(1).trim();
    if (/^\}|^\)/.test(s)) section = null;
    const heading = s.match(
      /^"([\w-]+)"\s*:\s*\{$|^\[([\w.-]+)\]$|^(require)\s+\($/,
    );
    if (heading) section = heading[1] || heading[2] || heading[3];
    if (type !== "add") continue;
    const dep = declaration(file, s, section);
    if (!dep) continue;
    const [ecosystem, name, requested] = dep;
    const exact = /^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(requested);
    const match = exact
      ? advisories.findIndex(
          ([eco, key, , , , ranges]) =>
            eco === ecosystem &&
            key === name &&
            ranges.some(
              ([min, max]) =>
                version(min) <= version(requested) &&
                version(requested) < version(max),
            ),
        )
      : -1;
    const rule = advisoryRules[match];
    // Do not copy arbitrary manifest values into reports.
    items.push({
      file,
      line,
      index,
      ecosystem,
      classification: rule
        ? "Known advisory"
        : exact
          ? "Unverified"
          : /^(?:[~^<>=*!\d]|latest)/.test(requested)
            ? "Unpinned"
            : "Unverified",
      advisory: rule?.ruleId ?? null,
    });
  }
  return items;
}
