// Indicators only. Never return the candidate or a fragment of its value.
const provider =
  /(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[\w-]{35}|gh[pousr]_\w{30,}|github_pat_[\w]{30,}|glpat-[\w-]{16,}|xox[baprs]-[\w-]{12,}|sk-(?:proj-)?[\w-]{20,}|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}|-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?):\/\/[^:\s/]{1,256}:[^@\s]{1,1024}@/i;
const assignment =
  /\b(?:[\w-]{0,96}[_-])?(?:api[_-]?key|password|passwd|secret|access[_-]?token|token|private[_-]?key|client[_-]?secret|jwt[_-]?secret|secret_access_key|accountkey|auth[_-]?key|credential)["']?\s*[:=]\s*(?:(["'`])([^\n"'`]{6,1024})\1|([\w./+=-]{8,1024}))/gi;
export function entropy(value) {
  const counts = new Map();
  for (const c of value) counts.set(c, (counts.get(c) || 0) + 1);
  let bits = 0;
  for (const n of counts.values()) {
    const p = n / value.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}
export function secretKind(line) {
  if (provider.test(line)) return "Recognized credential format";
  for (const [, quote, quoted, plain] of line.matchAll(assignment)) {
    const value = quoted ?? plain;
    if (
      /^(?:\$|\{\{|<[^>]+>|(?:process\.env|os\.environ|os\.getenv|import\.meta\.env|secrets\.|getenv\b|env\.)|(?:example|placeholder|changeme|redacted|replace[_-]?me|your[_-].*|x+|\*+)$)/i.test(
        value,
      )
    )
      continue;
    if (quote || /\d/.test(value) || entropy(value) >= 3.4)
      return "Credential assignment";
  }
  for (const [, value] of line.matchAll(
    /\b(?:auth|bearer|credential|signing|secret|token|key)\b[\s"':=]{1,12}([A-Za-z0-9+/_.-]{24,256})/gi,
  ))
    if (entropy(value) >= 4.1 && !/^(?:process\.|os\.|env\.)/.test(value))
      return "High-entropy credential context";
  return null;
}

// Continue masking PEM bodies across context, deletions and additions in the same file.
export function maskedRows(rows, lines) {
  const masked = new Set();
  let file,
    inside = false;
  for (const row of rows) {
    if (row.file !== file) {
      inside = false;
      file = row.file;
    }
    const line = lines[row.index].slice(1);
    if (/-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/.test(line)) inside = true;
    if (inside || secretKind(line)) masked.add(row.index);
    if (/-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/.test(line)) inside = false;
  }
  return masked;
}
