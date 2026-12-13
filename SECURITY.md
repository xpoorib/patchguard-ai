# Security policy

PatchGuard AI 2.0 is a beta. The current development branch is the review target; older snapshots do not have a backport guarantee. No independent security certification is claimed.

## Reporting a concern

Use the repository's **Security → Report a vulnerability** option if enabled. Otherwise contact the maintainer privately through a verified channel. Do not post sensitive reports to public issues. Include the affected revision, runtime, expected and observed behavior, and a minimal synthetic fixture. Never include real secrets, proprietary patches or personal data. Rotate potentially exposed credentials through your organization's normal response process.

## Safe operation

- Use only trusted builds and authorized patches. Run local development on loopback. Serve only the built assets, not the repository, environment files or development server. Restrict access to the hosting origin and its scripts.
- Scans treat patches as text. Do not install packages, invoke hooks, execute suggested code or run tests supplied by untrusted patches. Validate any accepted change separately in an isolated environment.
- Raw editor text and one undo snapshot can contain credentials. Detected values are masked in review, but detection is incomplete. The editor intentionally shows the original input. Paths and review metadata are included in exports. Check them before sharing. Browser extensions, clipboard managers, terminal capture and downloads are outside this app's control.
- Reports remain in tab memory, at most ten manual scans, until cleared, evicted or reloaded. Clearing history does not erase the active patch. Reload to discard the active buffer. The app does not guarantee forensic memory erasure. User-created downloads and redirections remain until the user removes them.
- Use a trusted provider only with explicit consent and an approved retention policy. Keep `PG_AI_KEY` in the CLI environment, never browser configuration, logs or committed files. A local endpoint can still forward requests. Treat every model response as untrusted guidance.
- Keep GitHub CLI credentials in secure OS storage, use read-only authorization unless publication is required, and review all paths, links and text before approving a public comment. GitHub retains posted comments independently of PatchGuard. No webhook receiver exists; adding one requires a separate security review including signature and replay protection.
- A finding is not proof of exploitation. No matches is not proof of safety. Review the entire intended change and use complementary established tools before release.
