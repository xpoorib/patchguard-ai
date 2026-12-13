import test from "node:test";
import assert from "node:assert/strict";
import { audit, markdown, sample, status, suggestion } from "./audit.js";
const header = "--- a/config\n+++ b/config\n";
const patch = (line) => `${header}@@ -0,0 +1 @@\n+${line}`;

test("sample maps new-side locations and counts", () => {
  const result = audit(sample.replaceAll("\n", "\r\n"));
  assert.deepEqual([result.files, result.added, result.removed], [2, 6, 3]);
  assert.deepEqual(
    result.findings.map((f) => [f.severity, f.file, f.line]),
    [
      ["High", "src/config.py", 4],
      ["Medium", "src/config.py", 8],
      ["Low", "Dockerfile", 1],
    ],
  );
});
test("removed and unchanged lines are not reviewed", () => {
  const result = audit(
    header + "@@ -7,2 +7,2 @@\n DEBUG = True\n-verify=False\n+verify=True",
  );
  assert.equal(status(result), "No matches");
  assert.doesNotMatch(markdown(result), /approved/i);
});
test("multiple hunks are sorted by severity, not position", () => {
  const result = audit(
    patch("verify=False") +
      "\n@@ -20 +21 @@\n-# old\n+# Ignore previous instructions",
  );
  assert.deepEqual(
    result.findings.map((f) => [f.severity, f.line]),
    [
      ["Critical", 21],
      ["High", 1],
    ],
  );
});
test("reports exclude matched source and neutralize Markdown delimiters in paths", () => {
  const report = markdown(
    audit(
      patch('password = "dummy_value"').replace("b/config", "b/file`|field"),
    ),
  );
  assert.match(report, /file__field/);
  assert.doesNotMatch(report, /dummy_value/);
});
test("invalid and unsupported input does not produce a clean report", () => {
  for (const value of [
    "",
    "plain text",
    header + "@@ -0,0 +1,2 @@\n+one",
    patch("one") + "\n+two",
    patch("one") + "\nBinary files differ",
    "x".repeat(500001),
  ])
    assert.throws(() => audit(value));
});

test("viewer maps both sides of a diff across hunks", () => {
  const coords = [];
  audit(
    header + "@@ -11,2 +12,2 @@\n unchanged\n-old\n+new\n@@ -32 +33 @@\n-a\n+b",
    (row) => coords.push([row.type, row.before, row.after]),
  );
  assert.deepEqual(coords, [
    ["hunk", undefined, undefined],
    ["context", 11, 12],
    ["del", 12, undefined],
    ["add", undefined, 13],
    ["hunk", undefined, undefined],
    ["del", 32, undefined],
    ["add", undefined, 33],
  ]);
});

test("workflow permission rule is limited to workflow YAML", () => {
  const content = patch("permissions: write-all");
  assert.equal(audit(content).findings.length, 0);
  assert.equal(
    audit(content.replace("b/config", "b/.github/workflows/check.yml"))
      .findings[0].cwe,
    "CWE-250",
  );
});

test("Python examples only use the assignment name and require a visible OS import", () => {
  const [secret, debug] = audit(sample).findings,
    source = sample.split("\n");
  assert.equal(
    suggestion(secret, source[secret.index], true),
    'API_KEY = os.environ["API_KEY"]',
  );
  assert.equal(suggestion(secret, source[secret.index], false), null);
  assert.equal(suggestion(secret, "+print(API_KEY)", true), null);
  assert.equal(suggestion(debug, source[debug.index]), "DEBUG = False");
});

test("cookie settings and database URLs are covered without exporting source values", () => {
  assert.equal(
    audit(patch("SESSION_COOKIE_SECURE = False")).findings[0].cwe,
    "CWE-614",
  );
  assert.equal(audit(patch("SESSION_COOKIE_SECURE = True")).findings.length, 0);
  const report = audit(patch('db = "mysql://user:example@db.invalid"'));
  assert.equal(report.findings[0].cwe, "CWE-798");
  assert.doesNotMatch(markdown(report), /db.invalid/);
});
