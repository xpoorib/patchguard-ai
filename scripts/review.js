import { audit } from "../audit.js";
import { explain } from "../integrations/ai.js";
import { reviewPR } from "../integrations/github.js";
import { createInterface } from "node:readline/promises";
import { serialize } from "../engine/reports.js";
async function main() {
  const [command, arg, option, flag] = process.argv.slice(2);
  if (command === "pr") {
    const pr = await reviewPR(arg, option);
    console.log(
      `${pr.repo} #${pr.number} · ${pr.state} · ${pr.reviewDecision ?? "No decision"}\n${pr.comment}`,
    );
    if (flag === "--publish") {
      if (!process.stdin.isTTY) throw Error("Interactive approval required.");
      const prompt = createInterface({
        input: process.stdin,
        output: process.stdout,
      });
      try {
        const approval = await prompt.question(
          "Review the entire comment above. To publish it, enter the full reviewed SHA: ",
        );
        await pr.publish(approval);
        console.log("Comment submitted.");
      } finally {
        prompt.close();
      }
    }
    return;
  }
  if (!["scan", "explain"].includes(command))
    throw Error(
      "Use scan md|json|sarif, explain ID --consent, or pr owner/repo number [--publish].",
    );
  let text = "";
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) {
    text += chunk;
    if (text.length > 500000) throw Error("Patch too large.");
  }
  const report = audit(text);
  if (command === "scan") {
    console.log(serialize(report, arg ?? "md"));
    return;
  }
  const finding = report.findings.find((f) => f.id === arg);
  if (!finding) throw Error("No matching finding ID.");
  const {
    PG_AI_URL: endpoint,
    PG_AI_MODEL: model,
    PG_AI_KEY: key,
  } = process.env;
  const guidance = await explain(finding, {
    consent: option === "--consent",
    endpoint,
    model,
    key,
  });
  console.log(JSON.stringify({ id: finding.id, guidance }, null, 2));
}
main().catch((e) => {
  console.error(e.message);
  process.exitCode = 1;
});
