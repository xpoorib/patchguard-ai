import { parseDiff, safePath } from "./diff.js";
import { suggestion } from "./rules.js";
import { secretKind } from "./secrets.js";
// A preview is an inert transaction over the current editor buffer, not a file operation.
export function propose(text, finding) {
  const file = safePath(finding.file);
  const { rows, lines } = parseDiff(text);
  const row = rows.find(
    (r) =>
      r.index === finding.index &&
      r.file === file &&
      r.after === finding.line &&
      r.type === "add",
  );
  if (!row) throw Error("Finding is not an added line.");
  const imported = rows.some(
    (r) =>
      r.file === file &&
      r.after < row.after &&
      /^[ +]import os\s*$/.test(lines[r.index]),
  );
  const original = lines[row.index];
  const replacement = suggestion(finding, original, imported);
  if (!replacement || secretKind(replacement))
    throw Error("No supported replacement.");
  const before = secretKind(original.slice(1))
    ? "[credential redacted]"
    : original.slice(1);
  const header = `--- a/${file}\n+++ b/${file}\n@@ -${row.after} +${row.after} @@`;
  const preview = `${header}\n-${before}\n+${replacement}`;
  parseDiff(preview);
  const effect =
    finding.cwe === "CWE-798"
      ? "The environment variable must exist at startup. Rotate any exposed credential."
      : finding.cwe === "CWE-614"
        ? "Sessions will require HTTPS."
        : "Development diagnostics will be disabled.";
  return Object.freeze({
    preview,
    effect,
    apply(current, approved) {
      if (approved !== true || current !== text)
        throw Error("Approval required or context has changed.");
      const raw = current.split("\n");
      raw[row.index] =
        "+" + replacement + (raw[row.index].endsWith("\r") ? "\r" : "");
      const result = raw.join("\n");
      parseDiff(result);
      return result;
    },
  });
}
