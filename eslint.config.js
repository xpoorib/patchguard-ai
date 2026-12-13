import js from "@eslint/js";
import globals from "globals";
export default [
  { ignores: ["dist/**", "coverage/**"] },
  js.configs.recommended,
  { languageOptions: { globals: globals.node } },
  {
    files: ["main.js", "engine/*.js", "scripts/browser.mjs"],
    languageOptions: { globals: globals.browser },
  },
];
