import { parse } from "@babel/parser";
const extensions = {
  js: "JavaScript",
  mjs: "JavaScript",
  cjs: "JavaScript",
  jsx: "JavaScript",
  ts: "TypeScript",
  tsx: "TypeScript",
  py: "Python",
  php: "PHP",
  go: "Go",
  java: "Java",
  rs: "Rust",
  c: "C",
  cpp: "C++",
  cc: "C++",
  json: "JSON",
  yaml: "YAML",
  yml: "YAML",
  tf: "Terraform",
};
export function language(file) {
  return file.endsWith("Dockerfile")
    ? "Dockerfile"
    : Object.hasOwn(extensions, file.split(".").pop())
      ? extensions[file.split(".").pop()]
      : "Text";
}
// Only structurally confirm simple boolean settings on a complete JS/TS statement.
// Fragments without enough syntax stay explicitly classified as lexical matches.
export function booleanEvidence(lang, line, cwe) {
  const settings = {
    "CWE-489": ["debug", true],
    "CWE-295": ["rejectUnauthorized", false],
  };
  if (
    !["JavaScript", "TypeScript"].includes(lang) ||
    !settings[cwe] ||
    line.length > 2000
  )
    return;
  const [key, value] = settings[cwe];
  let tree;
  try {
    tree = parse(line, {
      sourceType: "unambiguous",
      plugins: lang === "TypeScript" ? ["typescript"] : [],
    }).program;
  } catch {
    return;
  }
  const nodes = [tree];
  while (nodes.length) {
    const n = nodes.pop();
    if (!n || typeof n !== "object") continue;
    if (
      ["ObjectProperty", "AssignmentExpression", "VariableDeclarator"].includes(
        n.type,
      )
    ) {
      const id = n.key ?? n.id ?? n.left?.property ?? n.left;
      const literal = n.init ?? n.right ?? n.value;
      if (
        (id?.name ?? id?.value)?.toString().toLowerCase() ===
          key.toLowerCase() &&
        literal?.type === "BooleanLiteral" &&
        literal.value === value
      )
        return "Boolean setting confirmed by statement AST";
    }
    if (
      n.type === "StringLiteral" &&
      tree.body.length === 1 &&
      tree.body[0].type === "ExpressionStatement"
    )
      return false;
    for (const [k, v] of Object.entries(n))
      if (
        !["loc", "extra", "tokens", "comments"].includes(k) &&
        v &&
        typeof v === "object"
      )
        nodes.push(v);
  }
  if (tree.directives.length || tree.body.length === 0) return false;
}
