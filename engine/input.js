import { limits } from "./diff.js";
export function checkText(text) {
  if (
    typeof text !== "string" ||
    text.length > limits.characters ||
    text.includes("\0") ||
    /\r(?!\n)/.test(text)
  )
    throw Error("Use a UTF-8 text patch up to 500,000 characters.");
  return text;
}
export async function readPatch(file) {
  if (
    !/\.(?:diff|patch|txt)$/i.test(file.name) ||
    !file.size ||
    file.size > 2000000
  )
    throw Error("Choose a nonempty .diff, .patch or .txt file up to 2 MB.");
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(
      await file.arrayBuffer(),
    );
  } catch {
    throw Error("Cannot read a valid UTF-8 file.");
  }
  return checkText(text);
}
