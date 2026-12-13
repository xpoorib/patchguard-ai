import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { audit, markdown } from "../audit.js";
const exec = promisify(execFile);
async function gh(args) {
  let message;
  try {
    return (
      await exec("gh", args, {
        timeout: 30000,
        maxBuffer: 2000000,
        env: {
          ...Object.fromEntries(
            Object.entries(process.env).filter(
              ([name]) => !name.startsWith("PG_AI_"),
            ),
          ),
          GH_HOST: "github.com",
          GH_PROMPT_DISABLED: "1",
          GH_PAGER: "cat",
        },
      })
    ).stdout;
  } catch (e) {
    // Never propagate a subprocess error, which may contain the full command and report.
    message = /rate limit/i.test(e.stderr ?? "")
      ? "GitHub rate limit reached. Retry later."
      : "GitHub CLI request failed. Check authentication, permissions and patch size.";
  }
  throw new Error(message);
}
// Delegates interactive OAuth and token storage to gh. Never check out or run PR code.
export async function reviewPR(repo, number, request = gh) {
  if (
    !/^[a-z\d][a-z\d-]{0,38}\/[a-z\d_.-]{1,100}$/i.test(repo) ||
    repo.includes("..") ||
    !/^\d{1,9}$/.test(number) ||
    +number < 1
  )
    throw Error("Invalid repository or PR number.");
  const args = [String(number), "--repo", repo];
  const read = async () => {
    const raw = await request([
      "pr",
      "view",
      ...args,
      "--json",
      "number,state,headRefOid,changedFiles,additions,deletions,files,reviewDecision",
    ]);
    let meta;
    try {
      meta = JSON.parse(raw);
    } catch {
      throw Error("Invalid GitHub response.");
    }
    if (
      !meta ||
      meta.number !== +number ||
      !["OPEN", "MERGED", "CLOSED"].includes(meta.state) ||
      !/^([0-9a-f]{40})$/.test(meta.headRefOid) ||
      !Array.isArray(meta.files) ||
      meta.files.length !== meta.changedFiles
    )
      throw Error("Incomplete GitHub metadata.");
    return meta;
  };
  const meta = await read();
  const patch = await request(["pr", "diff", ...args, "--color", "never"]);
  const report = audit(patch);
  const paths = new Set(meta.files.map((f) => f.path));
  if (
    meta.additions !== report.added ||
    meta.deletions !== report.removed ||
    report.files !== meta.changedFiles ||
    report.changes.some((c) => !paths.has(c.file)) ||
    (await read()).headRefOid !== meta.headRefOid
  )
    throw Error("Incomplete or stale PR. Request a fresh review.");
  const sha = meta.headRefOid;
  const links = report.findings.map(
    (f) =>
      `[${f.id}](https://github.com/${repo}/blob/${sha}/${f.file
        .split("/")
        .map((s) =>
          encodeURIComponent(s).replaceAll("(", "%28").replaceAll(")", "%29"),
        )
        .join("/")}#L${f.line})`,
  );
  const comment = `Review of ${sha}\n\n${markdown(report)}\n\n${links.join(" · ")}`;
  let sent = false;
  return {
    repo,
    number: meta.number,
    state: meta.state,
    reviewDecision: [
      "APPROVED",
      "CHANGES_REQUESTED",
      "REVIEW_REQUIRED",
    ].includes(meta.reviewDecision)
      ? meta.reviewDecision
      : null,
    sha,
    report,
    comment,
    async publish(approval) {
      if (sent || approval !== sha || comment.length > 60000)
        throw Error(
          "Explicit approval of the reviewed commit is required; maximum 60,000 characters.",
        );
      sent = true;
      const current = await read();
      if (current.state !== "OPEN" || current.headRefOid !== sha)
        throw Error("PR changed or closed.");
      await request(["pr", "comment", ...args, "--body", comment]);
    },
  };
}
