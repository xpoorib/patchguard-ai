# PatchGuard AI 2.0 beta

Review a unified Git patch in a local browser workspace or from a Node CLI. The deterministic scanner works without credentials or a provider. Optional CLI features explain a rule through a compatible model API or prepare a GitHub PR comment for human review. **A clean scan is not security approval.** This is a bounded patch reviewer, not a whole-repository SAST service.

[Baseline audit](docs/AUDIT.md) · [Architecture](docs/ARCHITECTURE.md) · [Verification and gaps](docs/VERIFICATION.md) · [Security policy](SECURITY.md)

## Run the workspace

Use Node 22.14+ on the 22 LTS line and npm. Install dependencies from the lockfile in this trusted checkout, not in the repository being reviewed.

```sh
npm ci
npm run dev -- --host 127.0.0.1
```

Open the printed URL. The initial report is explicitly a synthetic sample. For a tracked working-tree patch, use `git diff --no-ext-diff --no-textconv --no-color HEAD` in the repository you are authorized to review. Copy the output into **Import diff** or choose one UTF-8 `.diff`, `.patch` or `.txt` file. Do not include unrelated sensitive data. Untracked files are not part of that Git command.

- Select a severity or use **Filters** to narrow by language, CWE and review status. Search titles, paths, CWE or rule IDs. Sort by severity, file or confidence. A marker opens the corresponding finding; **View in diff** navigates back. Large views use pages of 300 rows or 30 findings.
- **Edit diff** exposes the original source, including credentials. Changing it invalidates the report. Run again with Ctrl/Command + Enter. Cancel ends the worker. **Packages** lists recognized dependency locations and evidence status.
- **Review fix** is available only for narrow Python assignments. A redacted preview explains the side effect. **Apply to editor and rescan** changes one added line in memory only. **Undo fix** restores the previous buffer until the next edit, new import, or another fix. No checkout, tests from the reviewed project, disk write, push or merge occurs. Review the result and test any changes separately.
- Set individual items to Open, False positive or Resolved. Labels annotate the current scan and its in-memory history entry, not future scans. They do not lower the original severity or suppress exports.
- The download icon exports the full report, not only filtered items: Markdown, JSON or SARIF 2.1.0. History shows count differences between successive manual scans; these may be unrelated patches. **Local only** adjusts file limits and session retention. Reload clears browser state. Review paths before sharing exports.

## Local CLI

From this checkout, with `review.diff` as a previously prepared patch:

```sh
node scripts/review.js scan md < review.diff
node scripts/review.js scan json < review.diff
node scripts/review.js scan sarif < review.diff
```

Output goes to stdout. Exit status indicates execution success, **not** a merge gate. Invalid input is rejected before reporting. Each finding ID is a rule ID and one-based patch row, not a stable cross-revision identity.

### Optional AI guidance

Configure the CLI process environment via your own secret manager. No `.env` loader, frontend key, SDK, or model is required. Set `PG_AI_URL` to a trusted full OpenAI-compatible chat completions URL, `PG_AI_MODEL` to its model identifier and `PG_AI_KEY` only when required. HTTPS is required except for loopback HTTP, e.g. `http://127.0.0.1:11434/v1/chat/completions` for a compatible local service. Never put credentials in the URL or use a `VITE_` secret.

First run `scan json`. Substitute an actual ID from **that same patch**:

```sh
node scripts/review.js explain 'PG-debug:15' --consent < review.diff
```

Each invocation requires `--consent`. The provider receives a predefined rule summary and detection category, not the diff, path, line, PR metadata or user comments. Rule choice can still reveal sensitive context. Output is separate, unverified guidance, not a new finding. A compatible provider must return a chat completion containing JSON string fields `explanation`, `uncertainty`, `priority` and `remediation`. Invalid, oversized, rate-limited and timed-out replies fail closed. No automatic retries or execution. The model cannot assess reachability in your project, generate executable patches, or change reports. Offline scan exports therefore retain `Not requested` as the AI status.

### Optional GitHub review

Install GitHub CLI, authenticate it separately using its secure authentication flow, and check `gh auth status`. Use an authorized, least-privileged account. Repository contents and PR read access are needed for review; grant comment permission only to a reviewer who needs it. The CLI uses github.com, not an embedded OAuth client. Example syntax:

```sh
node scripts/review.js pr OWNER/REPOSITORY 123
```

This fetches metadata and a patch, compares filenames and totals, checks the head revision and prints the proposed report with commit-specific line links. It does not check out the PR. Only if you intend to publish a **visible PR comment**, run the same command with `--publish`, read the complete output, then type the full reviewed head SHA at the interactive prompt. Rechecking the head narrows but cannot eliminate the race with subsequent updates. It is not formal GitHub review approval. No background synchronization, webhook endpoint, token store, automatic branch updates or automatic merges.

## Scope

| Input                                   | Implemented depth                                                                                                                                                                                                   |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| JavaScript, TypeScript                  | Added-line policies plus Babel confirmation for literal boolean `debug` and `rejectUnauthorized` settings on parseable single statements up to 2,000 characters. Incomplete statements fall back to lexical review. |
| Python                                  | Lexical policies and limited suggested replacements for uppercase credential literals with visible prior `import os`, `DEBUG = True`, and `SESSION_COOKIE_SECURE = False`. No Python AST.                           |
| PHP, Java, Go, Rust, C, C++, other text | Applicable generic line indicators only. File labels do not imply native parsers.                                                                                                                                   |
| Dockerfiles, YAML, Terraform, workflows | Selected line policies for `:latest`, explicit root, privileged containers, privilege escalation, public ACLs and `permissions: write-all` in GitHub workflow paths. No deployment or template evaluation.          |
| Generic policy checks                   | Review-manipulation phrases, credential indicators, TLS settings, debug flags, session cookie flags, JWT verification settings and wildcard CORS headers. See Rule library for actual rules.                        |

Credential heuristics include selected AWS/Google, GitHub, GitLab, Slack and other token shapes, private-key headers, database URIs, named credentials, JWT-like tokens and contextual entropy. No live credential verification. Confidence describes the signal, not impact. Examples, comments and documentation can match. Missing context can hide real risks. There is no cross-file analysis, taint tracking, exploitability proof or general injection/access-control detection.

### Dependency evidence

Five offline entries, checked against GitHub advisories on 2026-12-13. Only direct, recognized stable `major.minor.patch` declarations in added lines can produce advisory findings. JSON dependency blocks and Cargo sections must be visible; use one declaration per line. In Go use `require` or a visible require block. Cargo bare versions are ranges, not exact pins.

| Manifest          | Snapshot entry                                                                                 |
| ----------------- | ---------------------------------------------------------------------------------------------- |
| package.json      | [lodash · GHSA-35jh-r3h4-6jhm](https://github.com/advisories/GHSA-35jh-r3h4-6jhm)              |
| requirements*.txt | [requests · GHSA-j8r2-6x86-q33q](https://github.com/advisories/GHSA-j8r2-6x86-q33q)            |
| go.mod            | [golang.org/x/crypto · GHSA-v778-237x-gjrc](https://github.com/advisories/GHSA-v778-237x-gjrc) |
| composer.json     | [laravel/framework · GHSA-gv7v-rgg6-548h](https://github.com/advisories/GHSA-gv7v-rgg6-548h)   |
| Cargo.toml        | [regex · GHSA-m5pq-gvj9-9vr8](https://github.com/advisories/GHSA-m5pq-gvj9-9vr8)               |

A range is not an installed version. Other recognized declarations are **Unpinned** or **Unverified**, never presumed safe, outdated or malicious. No live refresh, dependency resolution, lockfile graph, transitive coverage or typosquatting assessment. Use maintained ecosystem tooling alongside this limited snapshot. `npm audit` in this project's checks reviews **PatchGuard's own** lockfile, not imported files.

## Development and release checks

```sh
npm test
npm run build
npm run bench
CHROME_PATH=/path/to/chromium npm run check
```

`check` runs ESLint, checked JavaScript for the engine and integrations, Prettier, Node tests, npm audit (network required), Vite build and Playwright Core workflows using an installed Chromium. The browser tests temporarily serve `dist/` on loopback. Serve `dist/` at the root of a trusted static HTTPS origin with module worker support; do not deploy the Vite development server. See [architecture](docs/ARCHITECTURE.md) for input limits and data flow.

## Contributing and roadmap

Use small changes with both positive and negative synthetic fixtures. Preserve existing report fields, test malformed input and redaction, include sources and boundaries for advisory changes, and run the quality gate. Do not use actual credentials, external provider calls, or published comments in tests. Report security concerns privately.

Priorities: broaden independently verified advisory coverage, evaluate false-positive rates on consented datasets, improve accessibility testing across browsers, and run separate opt-in provider and GitHub sandbox acceptance tests before release. This beta does not provide hosted repository management or a production assurance guarantee.
