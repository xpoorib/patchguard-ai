import { execFileSync } from "node:child_process";
import { audit } from "../audit.js";
const real = execFileSync(
  "git",
  [
    "diff",
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--root",
    "HEAD",
    "--",
    "main.js",
    "index.html",
    "style.css",
  ],
  { encoding: "utf8" },
);
const head = execFileSync("git", ["show", "HEAD:main.js"], { encoding: "utf8" })
  .trimEnd()
  .split("\n");
const fixture = (name, rows) =>
  `--- /dev/null\n+++ b/${name}\n@@ -0,0 +1,${rows.length} @@\n` +
  rows.map((row) => "+" + row).join("\n");
const synthetic = Array.from({ length: 100 }, (_, i) =>
  fixture(
    `src/module-${i}.py`,
    Array.from({ length: 90 }, (_, j) =>
      j % 15 === 0 ? "DEBUG = True" : `setting_${j} = "public-${j}"`,
    ),
  ),
).join("\n");
for (const [name, patch] of [
  ["workspace entry", fixture("main.js", head)],
  ["100-file synthetic", synthetic],
  ...(real ? [["working UI diff", real]] : []),
]) {
  const times = [];
  for (let i = 0; i < 11; i++) {
    const start = performance.now();
    audit(patch);
    times.push(performance.now() - start);
  }
  console.log(
    `${name}: ${patch.length} characters, ${patch.split("\n").length} rows, median of 11 runs ${times.sort((a, b) => a - b)[5].toFixed(1)} ms`,
  );
}
