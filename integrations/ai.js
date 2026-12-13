import { catalog } from "../engine/rules.js";
import { secretKind } from "../engine/secrets.js";
// Import only in the local CLI. Never serialize a finding or include any source text.
function context(finding) {
  const rule = catalog.find((r) => r.ruleId === finding.ruleId);
  if (!rule) throw Error("Unknown rule.");
  const detection = [
    "Statement AST",
    "Offline advisory",
    "Line heuristic",
  ].includes(finding.source)
    ? finding.source
    : "Unknown";
  return {
    rule: rule.ruleId,
    title: rule.title,
    priority: rule.severity,
    description: rule.risk,
    remediation: rule.fix,
    detection,
  };
}
async function bounded(response) {
  let size = 0;
  const chunks = [];
  for await (const part of response.body) {
    size += part.byteLength;
    if (size > 32768) throw Error();
    chunks.push(part);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}
export async function explain(
  finding,
  { consent, endpoint, model, key, request = fetch },
) {
  if (consent !== true) throw Error("Explicit consent required.");
  let url;
  try {
    url = new URL(endpoint);
  } catch {
    throw Error("Configure a provider URL.");
  }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    !(url.protocol === "https:" || (local && url.protocol === "http:")) ||
    !model ||
    model.length > 160
  )
    throw Error("Invalid AI configuration.");
  const body = JSON.stringify({
    model,
    messages: [
      {
        role: "system",
        content:
          "Give defensive review guidance based only on a rule summary. No repository code is available. Never claim exploitability or approval. Return a JSON object with plain text fields explanation, uncertainty, priority and remediation. No code, links or commands.",
      },
      { role: "user", content: JSON.stringify(context(finding)) },
    ],
    max_tokens: 600,
  });
  let response;
  try {
    response = await request(url, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(15000),
      headers: {
        "content-type": "application/json",
        ...(key ? { Authorization: `Bearer ${key}` } : {}),
      },
      body,
    });
  } catch {
    throw Error("AI request failed or timed out.");
  }
  if (!response.ok)
    throw Error(
      response.status === 429
        ? "AI rate limit reached. Retry later."
        : "AI provider rejected request.",
    );
  try {
    const json = await bounded(response);
    const value = JSON.parse(json.choices[0].message.content);
    const fields = ["explanation", "uncertainty", "priority", "remediation"];
    if (
      !value ||
      Object.keys(value).length !== fields.length ||
      fields.some(
        (k) =>
          typeof value[k] !== "string" ||
          !value[k].trim() ||
          value[k].length > 1600 ||
          /[\p{Cc}\p{Cf}<>`]|https?:/u.test(value[k]) ||
          secretKind(value[k]) ||
          (key && value[k].includes(key)),
      )
    )
      throw Error();
    return { status: "AI guidance — unverified", ...value };
  } catch {
    throw Error("Invalid AI response.");
  }
}
