import test from "node:test";
import assert from "node:assert/strict";
import { readPatch, checkText } from "../engine/input.js";
test("imports accept UTF-8 patches only within bounds", async () => {
  assert.equal(await readPatch(new File(["text"], "review.PATCH")), "text");
  for (const file of [
    new File([], "empty.diff"),
    new File(["text"], "code.exe"),
    new File([new Uint8Array([0xff])], "bad.diff"),
    new File([new Uint8Array(2000001)], "huge.diff"),
  ])
    await assert.rejects(readPatch(file));
  for (const value of ["bad\0", "bad\r", "a".repeat(500001)])
    assert.throws(() => checkText(value));
});

import { maskedRows } from "../engine/secrets.js";
test("the viewer masks private key bodies as well as headers", () => {
  const lines = [
    "+-----BEGIN PRIVATE KEY-----",
    " synthetic",
    "+-----END PRIVATE KEY-----",
    "+public",
  ];
  assert.deepEqual(
    [
      ...maskedRows(
        lines.map((_, index) => ({ index, file: "file" })),
        lines,
      ),
    ],
    [0, 1, 2],
  );
});
