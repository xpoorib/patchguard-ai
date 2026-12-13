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
  if (
    tree.body.length === 1 &&
    tree.body[0].type === "ExpressionStatement" &&
    tree.body[0].expression.type === "StringLiteral"
  )
    return false;
  /** @type {Record<string, unknown>[]} */
  const nodes = [{ ...tree }];
  while (nodes.length) {
    const n = nodes.pop();
    if (!n || typeof n !== "object") continue;
    if (
      ["ObjectProperty", "AssignmentExpression", "VariableDeclarator"].includes(
        String(n.type),
      )
    ) {
      const left = n.left;
      const id =
        n.key ??
        n.id ??
        (left && typeof left === "object" && "property" in left
          ? left.property
          : left);
      const literal = n.init ?? n.right ?? n.value;
      if (
        id &&
        typeof id === "object" &&
        literal &&
        typeof literal === "object" &&
        "type" in literal &&
        literal.type === "BooleanLiteral" &&
        "value" in literal &&
        literal.value === value
      ) {
        const name = "name" in id ? id.name : "value" in id ? id.value : null;
        if (
          typeof name === "string" &&
          name.toLowerCase() === key.toLowerCase()
        )
          return "Boolean setting confirmed by statement AST";
      }
    }
    for (const [k, v] of Object.entries(n))
      if (
        !["loc", "extra", "tokens", "comments"].includes(k) &&
        v &&
        typeof v === "object"
      )
        nodes.push({ ...v });
  }
  if (tree.directives.length || tree.body.length === 0) return false;
}
