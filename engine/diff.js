import { secretKind } from "./secrets.js";
export const limits = {
  characters: 500000,
  lines: 10000,
  files: 300,
  lineLength: 30000,
  findings: 2500,
};
export function bounds(options = {}) {
  const result = { ...limits };
  for (const [k, v] of Object.entries(options)) {
    if (
      !Object.hasOwn(limits, k) ||
      !Number.isSafeInteger(v) ||
      v < 1 ||
      v > limits[k]
    )
      throw Error("Invalid scan limit.");
    result[k] = v;
  }
  return result;
}
export function safePath(path) {
  if (
    typeof path !== "string" ||
    !path ||
    path.length > 1024 ||
    path.trim() !== path ||
    /[\\:\p{Cc}\p{Cf}\p{Cs}\u2028\u2029]/u.test(path) ||
    path.split("/").some((p) => !p || /^\.{1,2}$|^\.git$|[. ]$/i.test(p)) ||
    secretKind(path)
  )
    throw Error("Unsafe or sensitive file path.");
  return path;
}
function decode(raw) {
  if (!raw.startsWith('"')) return raw;
  if (!/^"(?:[^"\\]|\\(?:["\\]|[0-3][0-7]{2}))*"$/.test(raw))
    throw Error("Unsupported quoted path.");
  try {
    return raw
      .slice(1, -1)
      .replace(/(?:\\[0-3][0-7]{2})+|\\["\\]/g, (s) =>
        s.length === 2
          ? s[1]
          : decodeURIComponent(
              s.replace(
                /\\(...)/g,
                (_, n) => "%" + parseInt(n, 8).toString(16).padStart(2, "0"),
              ),
            ),
      );
  } catch {
    throw Error("Invalid UTF-8 path.");
  }
}
function pathOf(raw, prefix) {
  const path = decode(raw);
  return path === "/dev/null"
    ? null
    : safePath(path.startsWith(prefix) ? path.slice(2) : path);
}
function checkGit(header, a, b) {
  // An unquoted Git name may contain spaces. Split only at the expected second prefix.
  for (const m of header.matchAll(/ (?="?b\/)/g)) {
    try {
      if (
        pathOf(header.slice(0, m.index), "a/") === (a ?? b) &&
        pathOf(header.slice(m.index + 1), "b/") === (b ?? a)
      )
        return;
    } catch {
      continue;
    }
  }
  throw Error("Conflicting Git file names.");
}
/** @typedef {{file:string,index:number,type:string,after?:number,before?:number}} Coordinate */
export function parseDiff(text, options) {
  const cap = bounds(options);
  if (typeof text !== "string" || text.length > cap.characters)
    throw Error("Invalid input or character limit exceeded.");
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  if (lines.at(-1) === "") lines.pop();
  if (
    lines.length > cap.lines ||
    lines.some(
      (l) =>
        l.length > cap.lineLength || l.includes("\0") || /[\r\uFFFD]/.test(l),
    )
  )
    throw Error("Line limit exceeded or invalid text.");
  /** @type {Coordinate[]} */
  const rows = [],
    changes = [],
    seen = new Set();
  let i = 0,
    added = 0,
    removed = 0;
  const fail = (message = "Malformed or unsupported unified diff") => {
    throw Error(`${message} near row ${i + 1}.`);
  };
  const at = () => lines[i] ?? "";
  const take = (prefix) => {
    if (!at().startsWith(prefix)) fail();
    return lines[i++].slice(prefix.length);
  };
  while (i < lines.length) {
    if (/^(?:diff --(?:cc|combined)|@@@)/.test(at()))
      fail("Combined diffs are unsupported");
    let git,
      from,
      to,
      kind = "modified",
      similarity,
      indexEntry,
      mode = false;
    if (at().startsWith("diff --git ")) {
      git = take("diff --git ");
      if (!git || git.length > 8200) fail();
      if (/^(new file|deleted file) mode [0-7]{6}$/.test(at())) {
        kind = at().startsWith("new") ? "created" : "deleted";
        i++;
      } else if (/^old mode [0-7]{6}$/.test(at())) {
        i++;
        if (!/^new mode [0-7]{6}$/.test(at())) fail();
        i++;
        mode = true;
      }
      if (/^(?:dis)?similarity index (?:100|\d{1,2})%$/.test(at()))
        similarity = lines[i++];
      if (at().startsWith("rename from ")) {
        if (kind !== "modified") fail();
        from = safePath(decode(take("rename from ")));
        to = safePath(decode(take("rename to ")));
        kind = "renamed";
      }
      if (/^index [\da-f]+\.\.[\da-f]+(?: [0-7]{6})?$/i.test(at()))
        indexEntry = lines[i++];
    }
    if (/^(?:Binary files |GIT binary patch)/.test(at()))
      fail("Binary diffs are unsupported");
    const hasHeaders = at().startsWith("--- ");
    if (!hasHeaders) {
      if (from && (similarity !== "similarity index 100%" || indexEntry))
        fail("Incomplete rename");
      if (mode && indexEntry) fail("Missing file headers");
      if (
        kind === "created" &&
        !/^index 0+\.\.e69de29[a-f0-9]*$/.test(indexEntry ?? "")
      )
        fail("Incomplete new file");
      if (
        kind === "deleted" &&
        !/^index e69de29[a-f0-9]*\.\.0+$/.test(indexEntry ?? "")
      )
        fail("Incomplete deleted file");
    }
    if (hasHeaders) {
      const a = pathOf(take("--- ").split("\t")[0], "a/"),
        b = pathOf(take("+++ ").split("\t")[0], "b/");
      if (
        (!a && !b) ||
        (from && (a !== from || b !== to)) ||
        (kind === "created" && a) ||
        (kind === "deleted" && b)
      )
        fail("Conflicting file headers");
      from = a;
      to = b;
      kind = !a ? "created" : !b ? "deleted" : a !== b ? "renamed" : "modified";
    } else if (!from) {
      // Empty file and mode-only metadata must be unambiguous, never silently drop a header.
      if (!git || (!mode && kind === "modified")) fail();
      for (const m of git.matchAll(/ (?="?b\/)/g)) {
        try {
          const a = pathOf(git.slice(0, m.index), "a/"),
            b = pathOf(git.slice(m.index + 1), "b/");
          if (a && a === b) {
            from = kind === "created" ? null : a;
            to = kind === "deleted" ? null : b;
            break;
          }
        } catch {
          continue;
        }
      }
      if (!from && !to) fail();
    }
    if (git) checkGit(git, from, to);
    const file = to ?? from;
    if (seen.has(file) || seen.size >= cap.files)
      fail("Repeated file or file limit exceeded");
    seen.add(file);
    changes.push({ file, from, to, kind });
    if (!hasHeaders) {
      rows.push({ index: i - 1, file, type: "metadata" });
      continue;
    }
    let previous,
      oldEnd = false,
      newEnd = false;
    do {
      const m = at().match(
        /^@@ -(\d{1,9})(?:,(\d{1,9}))? \+(\d{1,9})(?:,(\d{1,9}))? @@(?: .*)?$/,
      );
      if (!m) fail("Expected a unified hunk");
      let a = +m[1],
        b = +m[3],
        left = +(m[2] ?? 1),
        right = +(m[4] ?? 1);
      const x = a - (left ? 1 : 0),
        y = b - (right ? 1 : 0);
      if (
        x < 0 ||
        y < 0 ||
        (!left && !right) ||
        (!from && (left || a || y)) ||
        (!to && (right || b || x)) ||
        (left && oldEnd) ||
        (right && newEnd)
      )
        fail("Invalid hunk range");
      if (
        previous &&
        (x < previous.x || y < previous.y || x - previous.x !== y - previous.y)
      )
        fail("Overlapping or inconsistent hunks");
      previous = { x: x + left, y: y + right };
      rows.push({ file, index: i++, type: "hunk" });
      let changed = false,
        adding = false;
      while (left || right) {
        const sign = at()[0],
          old = sign !== "+",
          next = sign !== "-";
        if (
          !["+", "-", " "].includes(sign) ||
          (old && (!left || oldEnd)) ||
          (next && (!right || newEnd)) ||
          (sign === "-" && adding)
        )
          fail("Incomplete or invalid hunk");
        const row = {
          file,
          index: i++,
          type: sign === "+" ? "add" : sign === "-" ? "del" : "context",
        };
        if (old) {
          row.before = a++;
          left--;
        }
        if (next) {
          row.after = b++;
          right--;
        }
        if (sign === "+") {
          added++;
          adding = true;
        } else if (sign === "-") removed++;
        else adding = false;
        if (sign !== " ") changed = true;
        rows.push(row);
        if (at() === "\\ No newline at end of file") {
          if (old) oldEnd = true;
          if (next) newEnd = true;
          i++;
        }
      }
      if (!changed) fail("Hunk has no changes");
    } while (at().startsWith("@@"));
  }
  if (!changes.length) fail("No file changes");
  return { rows, changes, added, removed, lines };
}
