# PatchGuard AI

A browser-based, rule-based review tool for unified Git diffs. It requires no API key, external model, or backend.

## Run locally

Use Node.js 22.12 or later and npm:

```sh
npm ci
npm run dev -- --host 127.0.0.1
```

Open the URL printed by Vite. The first report uses a synthetic sample. Select **Import diff** to paste the output of `git diff HEAD` or drop a patch onto the page. Use **Edit diff** to modify the raw patch, then **Run audit** (Ctrl or ⌘ + Enter).

Select a severity to filter findings. Use file tabs to navigate changes, select a warning marker to open its finding, or use **View in diff** to jump back to the code. Suggested code examples for supported Python assignments are for review only; they are not applied automatically. Use the download icon to export a GitHub-Flavored Markdown report.

Run `npm test` for unit tests and `npm run build` to produce a static site in `dist/`.

## Scope and privacy

- Only added lines in unified text hunks are checked. Binary patches, combined diffs, and deletion-only submissions are unsupported. Limits: 500,000 characters, 10,000 lines, 2 MB per upload.
- Patterns cover selected credential formats, review manipulation phrases, debug flags, TLS verification flags, session cookie settings, broad workflow permissions, and `:latest` Docker images. Severity is a review priority, not a validated impact score. No model inference, semantic data-flow analysis, dependency scanning, or credential verification is performed. Matches may be benign and missed issues are possible. No matches does not imply approval.
- Diff processing stays in the browser. The last ten manual reports remain in tab memory until reload. Reports include filenames and line numbers, not source lines. Review filenames before sharing exports.
