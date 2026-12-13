import test from "node:test";
import assert from "node:assert/strict";
import { audit, sample } from "../audit.js";
import { safePath } from "../engine/diff.js";
const hdr = "--- a/x\n+++ b/x\n";
const valid = hdr + "@@ -1 +1 @@\n-a\n+b";
test("all malformed sections fail atomically", () => {
  for (const bad of [
    "text",
    "--- a/z",
    "--- a/z\n+++ b/z",
    "diff --git a/z b/z",
    "@@ -1 +0 @@\n-a\n+b",
    "@@ -1 +1 @@\n-a\n+b",
    "@@ -2 +2 @@\n-a",
    "@@ -3 +4 @@\n hi",
    "GIT binary patch",
    "diff --cc x",
    "\\ No newline malformed",
    valid,
  ]) {
    const rows = [];
    assert.throws(
      () => audit(valid + "\n" + bad, (r) => rows.push(r)),
      undefined,
      bad,
    );
    assert.equal(rows.length, 0);
  }
});
test("reject unsafe paths and sensitive filenames without reflecting them", () => {
  for (const bad of [
    "../file",
    "x/../file",
    "/home",
    "C:/a",
    "a\\b",
    "a//b",
    ".git/config",
    "a\u202eb",
    "ghp_" + "A".repeat(36),
  ])
    assert.throws(() => safePath(bad), /Unsafe/);
});
test("quote decoding, rename, deletion and no-newline markers", () => {
  const rename =
    "diff --git a/first file b/new file\nsimilarity index 100%\nrename from first file\nrename to new file";
  const del =
    "diff --git a/old b/old\ndeleted file mode 100644\n--- a/old\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n\\ No newline at end of file";
  const add =
    '--- /dev/null\n+++ "b/\\303\\251.py"\n@@ -0,0 +1 @@\n+DEBUG=True\n\\ No newline at end of file';
  const r = audit([rename, del, add].join("\n"));
  assert.deepEqual(
    r.changes.map((c) => c.kind),
    ["renamed", "deleted", "created"],
  );
  assert.equal(r.findings[0].file, "é.py");
  assert.equal(audit(del).added, 0);
  assert.throws(() => audit(add + "\n\\ No newline at end of file"));
});
test("quoted workflow and bounded resources", () => {
  const file = ".github/workflows/main.yml";
  assert.equal(
    audit(
      `--- "a/${file}"\n+++ "b/${file}"\n@@ -0,0 +1 @@\n+permissions: write-all`,
    ).findings[0].cwe,
    "CWE-250",
  );
  for (const options of [
    { files: 1 },
    { lines: 2 },
    { findings: 1 },
    { lineLength: 4 },
    { characters: 500001 },
  ])
    assert.throws(() =>
      audit(sample, () => assert.fail("published rows"), options),
    );
});
test("credential heuristics with synthetic values and negative controls", () => {
  const run = (line) => audit(hdr + "@@ -0,0 +1 @@\n+" + line).findings;
  for (const s of [
    "glpat-" + "q".repeat(18),
    "xoxb-" + "a".repeat(19),
    "GITHUB_TOKEN=FakeToken1234",
    "bearer abCDEFGa1u7Pq0199_Zx4T2W%",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
  ])
    assert.equal(run(s)[0]?.cwe, "CWE-798");
  for (const s of [
    "# DEBUG=True",
    'secret="${ENV_VAR}"',
    "password=process.env.DB_PASSWORD",
    'api_key="changeme"',
  ])
    assert.deepEqual(run(s), []);
});

test("reject incomplete metadata, support empty Git files and mode-only changes", () => {
  const git = "diff --git a/x b/x\n";
  assert.throws(() =>
    audit(git + "new file mode 100644\nindex 0000000..abcd012"),
  );
  assert.throws(() =>
    audit(
      "diff --git a/x b/y\nsimilarity index 74%\nrename from x\nrename to y",
    ),
  );
  assert.equal(audit(git + "old mode 100644\nnew mode 100755").added, 0);
  assert.equal(
    audit(git + "new file mode 100644\nindex 0000000..e69de29").changes[0].kind,
    "created",
  );
});
