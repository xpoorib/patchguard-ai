import "@fontsource/jetbrains-mono/latin-400.css";
import {
  createIcons,
  PanelsTopLeft,
  History,
  BookOpen,
  Sun,
  Moon,
  CircleHelp,
  Upload,
  ScanLine,
  FileDiff,
  Pencil,
  Maximize2,
  Minimize2,
  FileCode,
  Clipboard,
  Trash2,
  ListFilter,
  SlidersHorizontal,
  ChevronDown,
  Download,
  LockKeyhole,
  X,
  Files,
  TriangleAlert,
  ShieldCheck,
  ArrowUpRight,
  Lightbulb,
  Copy,
  ArrowLeft,
  Eye,
  Shield,
} from "lucide";
import { siPython, siDocker } from "simple-icons";
import { catalog, levels, sample, suggestion } from "./engine/rules.js";
import { status, markdown, serialize } from "./engine/reports.js";
import { readPatch, checkText } from "./engine/input.js";
import { propose } from "./engine/patch.js";
const icons = {
  PanelsTopLeft,
  History,
  BookOpen,
  Sun,
  Moon,
  CircleHelp,
  Upload,
  ScanLine,
  FileDiff,
  Pencil,
  Maximize2,
  Minimize2,
  FileCode,
  Clipboard,
  Trash2,
  ListFilter,
  SlidersHorizontal,
  ChevronDown,
  Download,
  LockKeyhole,
  X,
  Files,
  TriangleAlert,
  ShieldCheck,
  ArrowUpRight,
  Lightbulb,
  Copy,
  ArrowLeft,
  Eye,
  Shield,
};
const draw = () => createIcons({ icons });
const $ = (s) => document.querySelector(s);
const icon = (name) => `<i data-lucide="${name}"></i>`;
const esc = (s) =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
const diff = $("#diff"),
  modal = $("dialog"),
  filter = $(".filter select"),
  history = [];
let report, rows, selected, files, markers, timer;
let worker,
  previous,
  revision = 0,
  retention = 10,
  maxFiles = 300,
  timeout;
let masked = new Set();
const importsOS = new Map();
const reviews = ["Open", "False positive", "Resolved"];
function notify(message) {
  (modal.open ? modal : document.body).append($("#toast"));
  $("#toast").textContent = message;
  $("#toast").hidden = false;
  clearTimeout(timer);
  timer = setTimeout(() => ($("#toast").hidden = true), 2700);
}
function open(title, content) {
  $("dialog h2").textContent = title;
  $("article").innerHTML = content;
  draw();
  if (!modal.open) modal.showModal();
  else $("#close").focus();
}
$("#close").onclick = () => modal.close();
modal.onclick = (e) => {
  if (e.target === modal) modal.close();
};
function download(result, format = "md") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(
    new Blob([serialize(result, format)], {
      type: format === "md" ? "text/markdown" : "application/json",
    }),
  );
  a.download = `patchguard-audit.${format}`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    notify("Copied to clipboard");
  } catch {
    open("Copy manually", '<textarea id="manual" readonly></textarea>');
    $("#manual").value = text;
    $("#manual").select();
  }
}
function overview(error) {
  const findings = report?.findings ?? [],
    total = findings.length;
  const counts = levels.map(
    (level) => findings.filter((f) => f.severity === level).length,
  );
  let start = 0;
  const segments = counts
    .map((count, i) => {
      if (!count) return "";
      const size = (100 * count) / total,
        gap = size === 100 ? 0 : Math.min(1.3, size / 3);
      const arc = `<circle class="${levels[i]}" cx="54" cy="54" r="48" pathLength="100" stroke-dasharray="${size - gap} ${100 - size + gap}" stroke-dashoffset="${-start}"/>`;
      start += size;
      return arc;
    })
    .join("");
  const box = $("#overview");
  box.classList.toggle("idle", !total);
  box.innerHTML = `<div class="art">${total ? "" : icon(error ? "triangle-alert" : report ? "shield-check" : "shield")}</div>
 <div class="verdict"><div class="overline">Audit summary</div><h2>${report ? status(report) : error ? "Invalid diff" : "Ready to audit"}</h2>
 ${report ? `<div class="stats">${icon("files")}${report.files} ${report.files === 1 ? "file" : "files"} changed <span class="divider"></span><span class="added">+${report.added}</span><span class="removed">−${report.removed}</span></div>` : `<p>${esc(error || "Run an audit to review the current diff.")}</p>`}</div>
 <div class="ring"><svg viewBox="0 0 108 108" aria-hidden="true"><circle cx="54" cy="54" r="48"/>${segments}</svg><strong>${total}</strong><span>${total === 1 ? "Finding" : "Findings"}</span></div>
 <div class="legend">${levels.map((level, i) => `<button title="Filter ${level} findings" data-level="${i + 1}" class="${level}" ${!report ? "disabled" : ""}><b>${counts[i]}</b><span><i></i>${level}</span></button>`).join("")}</div>`;
}
$("#overview").onclick = (e) => {
  const button = e.target.closest("[data-level]");
  if (!button) return;
  const index = Number(button.dataset.level);
  filter.selectedIndex = filter.selectedIndex === index ? 0 : index;
  filter.onchange();
  if (innerWidth < 900) $(".findings").scrollIntoView({ behavior: "smooth" });
};
function fileIcon(path) {
  const logo = path.endsWith(".py")
    ? siPython
    : path.endsWith("Dockerfile")
      ? siDocker
      : null;
  return logo
    ? `<svg class="lang" viewBox="0 0 24 24" aria-hidden="true"><path d="${logo.path}"/></svg>`
    : icon("file-code");
}
function colorize(source) {
  // Highlight only escaped tokens, never interpret patch content as markup.
  if (source.length > 1500) return esc(source);
  return source
    .split(
      /("[^"\n]*"|'[^'\n]*'|#.*|\b(?:import|from|True|False|None|FROM|WORKDIR|COPY|return|const|let|false|true|\d+)\b)/g,
    )
    .map((s, i) =>
      i % 2
        ? `<span class="${s.startsWith("#") ? "comment" : /^['"]/.test(s) ? "string" : "keyword"}">${esc(s)}</span>`
        : esc(s),
    )
    .join("");
}
function viewFile(path, page = 0) {
  selected = path;
  const tabs = $("#tabs");
  tabs.innerHTML = Array.from(
    files.keys(),
    (name, i) =>
      `<button data-tab="${i}" aria-pressed="${path === name}">${fileIcon(name)}<span>${esc(name)}</span></button>`,
  ).join("");
  const tab = tabs.querySelector("[aria-pressed=true]");
  tabs.scrollLeft =
    tab.offsetLeft + tab.offsetWidth > tabs.clientWidth ? tab.offsetLeft : 0;
  const lines = $("#lines");
  const records = files.get(path);
  const pageButton = (n, label) =>
    `<button class="page" data-page="${n}">${label}</button>`;
  lines.innerHTML =
    (page ? pageButton(page - 1, "Previous lines") : "") +
    records
      .slice(page * 300, page * 300 + 300)
      .map(({ index, before, after, type }) => {
        const hunk = type === "hunk" || type === "metadata",
          issues = markers.get(index),
          issue = issues?.[0],
          line = masked.has(index)
            ? rows[index][0] + "[credential redacted]"
            : rows[index];
        return `<div id="row${index}" class="line ${type} ${issue?.severity ?? ""}"><span class="gutter"><span>${before ?? ""}</span><span>${after ?? ""}</span></span><span class="sign">${hunk ? "" : esc(line[0])}</span><code>${hunk ? esc(line) : colorize(line.slice(1))}</code>${issues?.map((m, n) => `<button style="right:${10 + n * 35}px;color:var(--color)" class="${m.severity}" data-issue="${m.id}" title="${esc(m.title)}" aria-label="View ${esc(m.title)}">${icon("triangle-alert")}</button>`).join("") ?? ""}</div>`;
      })
      .join("") +
    (records.length > (page + 1) * 300
      ? pageButton(page + 1, "Next lines")
      : "");
  lines.scrollTop = lines.scrollLeft = 0;
  draw();
}
$("#tabs").onclick = (e) => {
  const tab = e.target.closest("[data-tab]");
  if (tab) viewFile([...files.keys()][tab.dataset.tab]);
};
function jump(f) {
  mode(false);
  if (selected !== f.file || !$("#row" + f.index))
    viewFile(
      f.file,
      Math.floor(files.get(f.file).findIndex((r) => r.index === f.index) / 300),
    );
  $(".focused")?.classList.remove("focused");
  const line = $("#row" + f.index);
  line.classList.add("focused");
  line.tabIndex = -1;
  line.focus({ preventScroll: true });
  line.scrollIntoView({ block: "nearest", behavior: "smooth" });
}
const badge = (f) => `<span class="badge ${f.severity}">${f.severity}</span>`;
function finding(f, id, expanded = false) {
  const example = suggestion(f, rows[f.index], importsOS.get(f.file) < f.line);
  return `<details data-id="${id}" class="${f.severity}" ${expanded ? "open" : ""}>
 <summary><div class="title">${badge(f)}<strong>${esc(f.title)}</strong>${icon("chevron-down")}</div>
 <div class="where">${icon("file-code")}<code>${esc(f.file)}:${f.line}</code><span>·</span>${f.cwe}</div></summary>
 <section><p>${esc(f.risk)}</p><h3>${icon("lightbulb")}Suggested fix</h3><p>${esc(f.fix)}</p>
 ${example ? `<div class="snippet"><code>${colorize(example)}</code><button class="square" data-copy title="Copy example" aria-label="Copy example">${icon("copy")}</button></div>` : ""}
 <div class="meta">${esc(f.source)} · ${f.confidence} confidence · ${esc(f.ruleId)}</div><div class="findingActions"><button class="jump" data-line="${id}">View in diff ${icon("arrow-up-right")}</button>${example ? `<button data-patch="${id}">Review fix</button>` : ""}<select aria-label="Review status for ${f.id}" data-review="${id}">${reviews.map((r) => `<option ${r === f.review ? "selected" : ""}>${r}</option>`).join("")}</select></div></section></details>`;
}
let page = 0;
const fields = ["language", "cwe", "state"];
function resetFilters() {
  filter.selectedIndex = 0;
  $("#query").value = "";
  for (const k of [...fields, "order"]) $("#" + k).selectedIndex = 0;
  page = 0;
}
function renderList(target) {
  const all = report?.findings ?? [];
  const q = $("#query").value.trim().toLowerCase();
  const matches = all
    .map((f, id) => ({ f, id }))
    .filter(
      ({ f }) =>
        (!filter.selectedIndex || f.severity === filter.value) &&
        fields.every(
          (k) =>
            !$("#" + k).value ||
            $("#" + k).value === f[k === "state" ? "review" : k],
        ) &&
        (!q ||
          [f.title, f.file, f.cwe, f.ruleId].some((v) =>
            v.toLowerCase().includes(q),
          )),
    );
  if ($("#order").value === "File")
    matches.sort(
      (a, b) => a.f.file.localeCompare(b.f.file) || a.f.line - b.f.line,
    );
  if ($("#order").value === "Confidence")
    matches.sort((a, b) => a.f.confidence.localeCompare(b.f.confidence));
  if (target != null)
    page = Math.floor(matches.findIndex((m) => m.id === target) / 30);
  page = Math.max(0, Math.min(page, Math.ceil(matches.length / 30) - 1));
  const list = $("#list");
  $("#total").textContent = matches.length;
  const first = page * 30;
  if (matches.length)
    list.innerHTML =
      matches
        .slice(first, first + 30)
        .map(({ f, id }, i) =>
          finding(f, id, target == null ? i === 0 : id === target),
        )
        .join("") +
      (matches.length > 30
        ? `<div class="pages"><button id="prev" ${page ? "" : "disabled"}>Previous</button>${page + 1} / ${Math.ceil(matches.length / 30)}<button id="next" ${first + 30 < matches.length ? "" : "disabled"}>Next</button></div>`
        : "");
  else
    list.innerHTML = `<div class="empty">${icon("shield-check")}<h2>${report ? "No matching findings" : "Awaiting audit"}</h2><p>${all.length ? "Try different filters." : report ? (report.added ? "No rules matched the added lines. Manual review is still required." : "No added lines to inspect.") : "Run an audit to see results here."}</p>${all.length ? '<button id="reset">Clear filters</button>' : ""}</div>`;
  list.scrollTop = 0;
  draw();
}
$("#refine").onclick = () => {
  const panel = $("#advanced");
  panel.hidden = !panel.hidden;
  $("#refine").setAttribute("aria-expanded", String(!panel.hidden));
};
$("#resetFilters").onclick = () => {
  resetFilters();
  filter.onchange();
};
$("#query").oninput = () => filter.onchange();
$("#advanced").onchange = () => filter.onchange();
$("#list").onchange = (e) => {
  const id = e.target.dataset.review;
  if (report && id != null && reviews.includes(e.target.value)) {
    report.findings[id].review = e.target.value;
    if ($("#state").value) renderList();
    notify("Review status updated. Severity totals include all matches.");
  }
};
filter.onchange = () => {
  page = 0;
  renderList();
  document
    .querySelectorAll("[data-level]")
    .forEach((el) =>
      el.setAttribute(
        "aria-pressed",
        +el.dataset.level === filter.selectedIndex,
      ),
    );
};
$("#list").onclick = (e) => {
  const el = e.target.closest("button");
  if (!el) return;
  if (el.hasAttribute("data-line")) jump(report.findings[el.dataset.line]);
  if (el.hasAttribute("data-copy")) copy(el.previousElementSibling.textContent);
  if (el.id === "reset") $("#resetFilters").click();
  if (el.id === "next" || el.id === "prev") {
    page += el.id === "next" ? 1 : -1;
    renderList();
    $("#list summary")?.focus();
  }
  if (el.dataset.patch != null) {
    const f = report.findings[el.dataset.patch];
    try {
      const tx = propose(diff.value, f);
      open(
        "Review suggested fix",
        `<p>${esc(f.evidence)} · ${f.confidence} confidence</p><pre></pre><p>${esc(tx.effect)}</p><p>Preview only. Apply changes the current editor buffer, not your repository. No project tests run.</p><button class="primary" id="approve">Apply to editor and rescan</button>`,
      );
      $("article pre").textContent = tx.preview;
      $("#approve").onclick = () => {
        try {
          const original = diff.value;
          const next = tx.apply(original, true);
          modal.close();
          load(next);
          previous = original;
          $("#undo").hidden = false;
          run();
        } catch {
          notify("Patch context changed. Review again.");
        }
      };
    } catch {
      notify("No safe preview available.");
    }
  }
};
$("#undo").onclick = () => {
  if (previous != null) {
    load(previous);
    run();
  }
};
$("#lines").onclick = (e) => {
  const next = e.target.closest("[data-page]");
  if (next) return viewFile(selected, +next.dataset.page);
  const el = e.target.closest("[data-issue]");
  if (!el) return;
  const id = Number(el.dataset.issue);
  expand(false);
  resetFilters();
  overview();
  renderList(id);
  jump(report.findings[id]);
  $(`details[data-id="${id}"]`).scrollIntoView({
    block: "nearest",
    behavior: "smooth",
  });
};
function mode(editing) {
  $("#editor").hidden = !editing;
  $("#viewer").hidden = editing;
  $("#edit").disabled = !report;
  $("#edit").innerHTML = editing
    ? icon("eye") + "Review"
    : icon("pencil") + "Edit diff";
  draw();
  if (editing) diff.focus();
}
function refresh(error) {
  $("#sampleLabel").hidden = diff.value !== sample;
  filter.disabled = $("#export").disabled = $("#edit").disabled = !report;
  resetFilters();
  for (const key of ["language", "cwe"]) {
    const select = $("#" + key);
    select.replaceChildren(
      new Option(key === "cwe" ? "Any CWE" : "All languages", ""),
    );
    for (const v of new Set(report?.findings.map((f) => f[key])))
      select.add(new Option(v, v));
  }
  for (const id of ["#query", "#refine", "#inventory"])
    $(id).disabled = !report;
  $("#inventory").textContent =
    `Packages (${report?.dependencies.length ?? 0})`;
  $("#advanced").hidden = true;
  $("#refine").setAttribute("aria-expanded", "false");
  $("#run").disabled = $("#runExpanded").disabled = !diff.value.trim();
  overview(error);
  renderList();
}
function changed() {
  revision++;
  stop();
  previous = null;
  $("#undo").hidden = true;
  report = null;
  rows = [];
  masked.clear();
  importsOS.clear();
  files?.clear();
  markers?.clear();
  $("#tabs").replaceChildren();
  $("#lines").replaceChildren();
  $("#edit").disabled = true;
  refresh();
}
function stop() {
  worker?.terminate();
  worker = null;
  clearTimeout(timeout);
  $("#progress").hidden = true;
  $(".grid").removeAttribute("aria-busy");
}
$("#stop").onclick = () => {
  stop();
  if (!report) mode(true);
  notify("Scan cancelled");
};
function run(manual = true) {
  const text = diff.value;
  stop();
  revision++;
  expand(false);
  const fail = (message) => {
    stop();
    report = null;
    mode(true);
    refresh(message);
  };
  try {
    checkText(text);
    const job = new Worker(new URL("./engine/worker.js", import.meta.url), {
      type: "module",
    });
    worker = job;
    $("#progress").hidden = false;
    if (!report) mode(false);
    $(".grid").setAttribute("aria-busy", "true");
    timeout = setTimeout(() => fail("Scan timed out. Split the patch."), 20000);
    job.onerror = (e) => {
      e.preventDefault();
      if (job === worker) fail("Local scan worker unavailable.");
    };
    job.onmessage = ({ data }) => {
      if (worker !== job) return;
      if (data.error) return fail(data.error);
      stop();
      files = new Map();
      markers = new Map();
      importsOS.clear();
      rows = text.split("\n");
      report = data.report;
      masked = data.masked;
      for (const row of data.coordinates) {
        if (!files.has(row.file)) files.set(row.file, []);
        files.get(row.file).push(row);
        if (
          row.after &&
          /^[ +]import os\s*$/.test(rows[row.index]) &&
          !importsOS.has(row.file)
        )
          importsOS.set(row.file, row.after);
      }
      report.findings.forEach((f, id) => {
        if (!markers.has(f.index)) markers.set(f.index, []);
        markers.get(f.index).push({ ...f, id });
      });
      mode(false);
      viewFile(report.findings[0]?.file ?? files.keys().next().value);
      refresh();
      if (manual) {
        history.unshift({
          result: report,
          date: new Date().toLocaleTimeString("en-GB"),
        });
        history.length = Math.min(history.length, retention);
        notify("Audit complete");
        if (innerWidth < 900) $("#overview").scrollIntoView();
      }
    };
    job.postMessage({ text, limits: { files: maxFiles } });
  } catch {
    fail("Unable to start scan. Check the input size and worker support.");
  }
}
function expand(on) {
  if (!on && !$(".expanded")) return;
  $(".source").classList.toggle("expanded", on);
  for (const item of document.querySelectorAll(
    "header,.intro,#overview,.findings,footer",
  ))
    item.inert = on;
  $("#expand").innerHTML = icon(on ? "minimize-2" : "maximize-2");
  $("#expand").setAttribute("aria-label", on ? "Restore diff" : "Expand diff");
  $("#expand").title = $("#expand").ariaLabel;
  draw();
}
$("#expand").onclick = () => expand(!$(".expanded"));
$("#edit").onclick = () => mode($("#editor").hidden);
$("#run").onclick = $("#runExpanded").onclick = () => run();
diff.oninput = changed;
function load(value) {
  diff.value = value;
  diff.scrollTop = diff.scrollLeft = 0;
  changed();
  mode(true);
}
$("#clear").onclick = () => load("");
$("#sample").onclick = () => {
  load(sample);
  run(false);
};
$("#paste").onclick = async () => {
  const ticket = ++revision;
  try {
    const value = await navigator.clipboard.readText();
    if (ticket !== revision) return;
    load(checkText(value));
  } catch {
    if (ticket === revision) {
      diff.focus();
      notify(
        "Clipboard unavailable or too large. Paste a smaller diff manually.",
      );
    }
  }
};
async function upload(file) {
  if (!file) return;
  const ticket = ++revision;
  try {
    const text = await readPatch(file);
    if (ticket !== revision) return;
    modal.close();
    load(text);
    run();
  } catch (e) {
    if (ticket === revision) notify(e.message);
  }
}
$("#import").onclick = () => {
  open(
    "Import diff",
    `<button id="upload">${icon("upload")}<strong>Drop a patch or choose a file</strong><span>.diff, .patch or .txt · Up to 2 MB</span></button><input type="file" hidden id="file" accept=".diff,.patch,.txt,text/plain"><h3>Or paste a unified diff</h3><textarea aria-label="Paste a diff" id="incoming" placeholder="Paste the output of git diff HEAD…" spellcheck="false"></textarea><div class="modalActions"><button id="demo">${icon("file-code")}Load sample</button><button id="accept" class="primary" disabled>${icon("scan-line")}Run audit</button></div>`,
  );
  $("#upload").onclick = () => $("#file").click();
  $("#file").onchange = (e) => upload(e.target.files[0]);
  $("#demo").onclick = () => {
    modal.close();
    $("#sample").click();
  };
  $("#incoming").oninput = (e) => {
    revision++;
    $("#accept").disabled = !e.target.value.trim();
  };
  $("#accept").onclick = () => {
    const value = $("#incoming").value;
    modal.close();
    load(value);
    run();
  };
};
document.ondragover = (e) => {
  if (e.dataTransfer.types.includes("Files")) e.preventDefault();
};
document.ondrop = (e) => {
  if (e.dataTransfer.files.length) {
    e.preventDefault();
    if (e.dataTransfer.files.length !== 1)
      return notify("Choose one patch at a time.");
    if (modal.open && !$("#file"))
      return notify("Close this dialog before importing.");
    upload(e.dataTransfer.files[0]);
  }
};
function exportCenter(result) {
  open(
    "Export report",
    `<p>All ${result.findings.length} findings, including reviewed items. Paths are included. Source lines are omitted.</p>` +
      [
        ["md", "Markdown"],
        ["json", "JSON"],
        ["sarif", "SARIF 2.1.0"],
      ]
        .map(
          ([id, label]) =>
            `<button class="entry" data-format="${id}">${label}${icon("download")}</button>`,
        )
        .join(""),
  );
  document
    .querySelectorAll("[data-format]")
    .forEach((b) => (b.onclick = () => download(result, b.dataset.format)));
}
$("#export").onclick = () => exportCenter(report);
$("#inventory").onclick = () => {
  open(
    "Dependency review",
    `<p>Limited offline snapshot: five advisories. Only exact versions with a matching range generate findings. Unverified does not mean safe. No registry requests.</p><pre></pre>`,
  );
  $("article pre").textContent =
    report.dependencies
      .map(
        (d) =>
          `${d.file}:${d.line} · ${d.ecosystem} · ${d.classification} ${d.advisory ?? ""}`,
      )
      .join("\n") || "No supported declarations recognized in the added lines.";
};
$("#workspace").onclick = () => {
  expand(false);
  scrollTo({ top: 0, behavior: "smooth" });
};
$("#theme").onclick = () => {
  const light = document.body.classList.toggle("light");
  $("#theme").setAttribute("aria-pressed", String(light));
  $("#theme").innerHTML = icon(light ? "moon" : "sun");
  draw();
};
$("#help").onclick = () =>
  open(
    "Audit workspace",
    `<h3>Review a patch</h3><p>Generate a unified text diff with <code>git diff HEAD</code>. Use Import diff to paste it or drop a file on this page. Select Edit diff to change the patch and press Ctrl or ⌘ + Enter to audit.</p><h3>Explore the report</h3><p>Select a severity to filter results. Use the warning icons beside code to open the associated finding. Select View in diff to locate its source. The download icon opens Markdown, JSON and SARIF exports without source lines. Review labels do not remove findings.</p><h3>Scope</h3><p>Local rules inspect added lines only, with limited JS/TS statement checks and five offline advisories. No browser AI or data-flow analysis. Verify all matches manually. Maximum: 500,000 characters and 10,000 lines.</p>`,
  );
$("#privacy").onclick = () => {
  open(
    "Local processing settings",
    `<p>No uploads or telemetry. Raw editor text can contain credentials. Reports include filenames. History is discarded on reload.</p>
 <label class="setting">Keep manual reports <select id="retain"><option>0</option><option>1</option><option>5</option><option>10</option></select></label>
 <label class="setting">Maximum files <select id="cap"><option>25</option><option>100</option><option>300</option></select></label><p>Lowering retention discards older history immediately.</p><h3>Optional CLI integrations</h3><p>Browser scans never contact AI or GitHub. Configure PG_AI_URL, PG_AI_MODEL and optional PG_AI_KEY in the CLI environment only. AI explanations require consent and use rule metadata only. See README for provider and GitHub CLI setup.</p>`,
  );
  $("#retain").value = retention;
  $("#cap").value = maxFiles;
  $("#retain").onchange = (e) => {
    retention = Number(e.target.value);
    history.length = Math.min(history.length, retention);
  };
  $("#cap").onchange = (e) => (maxFiles = Number(e.target.value));
};
$("#rules").onclick = $("#coverage").onclick = () => {
  open(
    "Rule library",
    `<p>${catalog.length} local checks for newly added lines. Matches require manual review.</p><input id="search" type="search" placeholder="Search by title, severity or CWE" aria-label="Search rules"><div id="catalog"></div>`,
  );
  $("#search").oninput = () => {
    const term = $("#search").value.trim().toLowerCase();
    $("#catalog").innerHTML =
      catalog
        .filter((f) =>
          `${esc(f.title)} ${f.cwe} ${f.severity}`.toLowerCase().includes(term),
        )
        .map(
          (f) =>
            `<details><summary><div class="title">${badge(f)}<strong>${esc(f.title)}</strong>${icon("chevron-down")}</div></summary><section><b>${f.cwe}</b><p>${esc(f.risk)}</p><p>${esc(f.fix)}</p></section></details>`,
        )
        .join("") || "<p>No matching rules.</p>";
    draw();
  };
  $("#search").oninput();
  $("#search").focus();
};
$("#history").onclick = () => {
  open(
    "Audit history",
    `<p>Keeping up to ${retention} reports in this tab. Source code is not stored in history.</p>` +
      (history.length
        ? history
            .map(
              ({ result, date }, id) =>
                `<button class="entry" data-report="${id}"><span>${date} · ${status(result)}</span>${result.files} file(s) · ${result.findings.length} finding(s) ${history[id + 1] ? `(Δ ${result.findings.length - history[id + 1].result.findings.length} vs previous)` : ""}${icon("arrow-up-right")}</button>`,
            )
            .join("") + '<button id="forget">Clear history</button>'
        : '<div class="empty">No manual audits yet.</div>'),
  );
  if (!history.length) return;
  $("#forget").onclick = () => {
    history.length = 0;
    $("#history").click();
  };
  document.querySelectorAll(".entry").forEach(
    (el) =>
      (el.onclick = () => {
        const { result, date } = history[el.dataset.report];
        open(
          "Report · " + date,
          `<div class="modalActions"><button id="back">${icon("arrow-left")}History</button><button id="save" class="outline">${icon("download")}Export</button></div><pre></pre>`,
        );
        $("article pre").textContent = markdown(result);
        $("#back").onclick = () => $("#history").click();
        $("#save").onclick = () => exportCenter(result);
      }),
  );
};
modal.onclose = () => {
  if (!modal.open) {
    revision++;
    $("article").replaceChildren();
  }
};
document.onkeydown = (e) => {
  if (modal.open) return;
  if (e.key === "Escape") expand(false);
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
    e.preventDefault();
    $("#run").click();
  }
};
if (!/Mac|iPhone|iPad/.test(navigator.platform))
  $("kbd").textContent = "Ctrl ↵";
diff.value = sample;
refresh();
run(false);
