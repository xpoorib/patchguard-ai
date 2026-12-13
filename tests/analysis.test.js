import test from "node:test";
import assert from "node:assert/strict";
import { audit, catalog } from "../audit.js";
export const scan = (name, ...lines) =>
  audit(
    `--- a/${name}\n+++ b/${name}\n@@ -0,0 +1,${lines.length} @@\n` +
      lines.map((s) => "+" + s).join("\n"),
  );
test("unique catalog and structural confirmation for JS and TS only", () => {
  assert.equal(new Set(catalog.map((f) => f.ruleId)).size, catalog.length);
  for (const name of ["a.ts", "a.js"]) {
    const result = scan(
      name,
      "const options = { debug: true };",
      '"debug: true";',
      "// DEBUG=True",
    );
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].source, "Statement AST");
  }
  assert.equal(scan("a.py", "DEBUG=True").findings[0].source, "Line heuristic");
});
test("infrastructure scope and safe controls", () => {
  for (const [file, bad, good] of [
    ["a.yml", "privileged: true", "privileged: false"],
    ["a.tf", 'acl = "public-read"', 'acl = "private"'],
    ["Dockerfile", "USER root", "USER app"],
    [
      "config.py",
      "SESSION_COOKIE_HTTPONLY=False",
      "SESSION_COOKIE_HTTPONLY=True",
    ],
    ["settings.py", "verify_signature = False", "verify_signature = True"],
  ]) {
    assert.equal(scan(file, bad).findings.length, 1);
    assert.deepEqual(scan(file, good).findings, []);
  }
  assert.deepEqual(scan("readme.md", "privileged: true").findings, []);
});
test("five advisory snapshots: affected and boundary controls", () => {
  for (const [file, start, decl, bad, good] of [
    [
      "package.json",
      '"dependencies": {',
      '"lodash": "V"',
      "4.17.20",
      "4.17.21",
    ],
    ["requirements.txt", "# client", "requests==V", "2.30.0", "2.31.0"],
    ["go.mod", "require (", "golang.org/x/crypto vV", "0.30.0", "0.31.0"],
    [
      "composer.json",
      '"require": {',
      '"laravel/framework": "V"',
      "11.30.0",
      "11.31.0",
    ],
    ["Cargo.toml", "[dependencies]", 'regex = "=V"', "1.5.4", "1.5.5"],
  ]) {
    const run = (v) => scan(file, start, decl.replace("V", v));
    assert.match(run(bad).findings[0].ruleId, /^GHSA-/);
    assert.equal(run(good).findings.length, 0);
    assert.equal(run(good).dependencies[0].classification, "Unverified");
  }
  assert.equal(
    scan("Cargo.toml", "[dependencies]", 'regex = "1.5.4"').dependencies[0]
      .classification,
    "Unpinned",
  );
  assert.deepEqual(scan("package.json", '"lodash": "4.17.20"').findings, []);
});
