import { secretKind } from "./engine/secrets.js";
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
import {
  audit,
  suggestion,
  catalog,
  levels,
  status,
  markdown,
  sample,
} from "./audit.js";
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
  filter = $("select"),
  history = [];
let report, rows, selected, files, markers, timer;
const importsOS = new Set();
function notify(message) {
  $("#toast").textContent = message;
  $("#toast").hidden = false;
  clearTimeout(timer);
  timer = setTimeout(() => ($("#toast").hidden = true), 2700);
}
function open(title, content) {
  $("dialog h2").textContent = title;
  $("article").innerHTML = content;
  draw();
  modal.showModal();
}
$("#close").onclick = () => modal.close();
modal.onclick = (e) => {
  if (e.target === modal) modal.close();
};
function download(result) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(
    new Blob([markdown(result)], { type: "text/markdown" }),
  );
  a.download = "patchguard-audit.md";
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
function viewFile(path) {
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
  lines.innerHTML = files
    .get(path)
    .map(({ index, before, after, type }) => {
      const hunk = type === "hunk" || type === "metadata",
        issue = markers.get(index),
        line = secretKind(rows[index].slice(1))
          ? rows[index][0] + "[credential redacted]"
          : rows[index];
      return `<div id="row${index}" class="line ${type} ${issue?.severity ?? ""}"><span class="gutter"><span>${before ?? ""}</span><span>${after ?? ""}</span></span><span class="sign">${hunk ? "" : esc(line[0])}</span><code>${hunk ? esc(line) : colorize(line.slice(1))}</code>${issue ? `<button data-issue="${issue.id}" title="${issue.title}" aria-label="View ${issue.title}">${icon("triangle-alert")}</button>` : ""}</div>`;
    })
    .join("");
  lines.scrollTop = lines.scrollLeft = 0;
  draw();
}
$("#tabs").onclick = (e) => {
  const tab = e.target.closest("[data-tab]");
  if (tab) viewFile([...files.keys()][tab.dataset.tab]);
};
function jump(f) {
  mode(false);
  if (selected !== f.file) viewFile(f.file);
  $(".focused")?.classList.remove("focused");
  const line = $("#row" + f.index);
  line.classList.add("focused");
  line.scrollIntoView({ block: "nearest", behavior: "smooth" });
}
const badge = (f) => `<span class="badge ${f.severity}">${f.severity}</span>`;
function finding(f, id, expanded = false) {
  const example = suggestion(f, rows[f.index], importsOS.has(f.file));
  return `<details data-id="${id}" class="${f.severity}" ${expanded ? "open" : ""}>
 <summary><div class="title">${badge(f)}<strong>${f.title}</strong>${icon("chevron-down")}</div>
 <div class="where">${icon("file-code")}<code>${esc(f.file)}:${f.line}</code><span>·</span>${f.cwe}</div></summary>
 <section><p>${f.risk}</p><h3>${icon("lightbulb")}Suggested fix</h3><p>${f.fix}</p>
 ${example ? `<div class="snippet"><code>${colorize(example)}</code><button class="square" data-copy title="Copy example" aria-label="Copy example">${icon("copy")}</button></div>` : ""}
 <button class="jump" data-line="${id}">View in diff ${icon("arrow-up-right")}</button></section></details>`;
}
let limit = 50;
function renderList(target) {
  const all = report?.findings ?? [];
  const matches = all
    .map((f, id) => ({ f, id }))
    .filter(({ f }) => !filter.selectedIndex || f.severity === filter.value);
  const list = $("#list");
  $("#total").textContent = matches.length;
  if (matches.length) {
    const first = target ?? matches[0].id;
    if (target != null) limit = Math.max(limit, target + 1);
    list.innerHTML =
      matches
        .slice(0, limit)
        .map(({ f, id }) => finding(f, id, id === first))
        .join("") +
      (matches.length > limit ? '<button id="more">Show more</button>' : "");
  } else
    list.innerHTML = `<div class="empty">${icon("shield-check")}<h2>${report ? "No matching findings" : "Awaiting audit"}</h2><p>${filter.selectedIndex ? "Try a different severity." : report ? "No rules matched the added lines. Manual review is still required." : "Run the audit to see results here."}</p>${filter.selectedIndex ? '<button id="reset">Clear filter</button>' : ""}</div>`;
  list.scrollTop = 0;
  draw();
}
filter.onchange = () => {
  limit = 50;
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
  if (el.id === "reset") {
    filter.selectedIndex = 0;
    filter.onchange();
  }
  if (el.id === "more") {
    const scroll = $("#list").scrollTop;
    limit += 50;
    renderList();
    $("#list").scrollTop = scroll;
  }
};
$("#lines").onclick = (e) => {
  const el = e.target.closest("[data-issue]");
  if (!el) return;
  const id = Number(el.dataset.issue);
  expand(false);
  filter.selectedIndex = 0;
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
  filter.disabled = $("#export").disabled = !report;
  filter.selectedIndex = 0;
  limit = 50;
  $("#run").disabled = $("#runExpanded").disabled = !diff.value.trim();
  overview(error);
  renderList();
}
function changed() {
  report = null;
  rows = [];
  files?.clear();
  markers?.clear();
  $("#tabs").replaceChildren();
  $("#lines").replaceChildren();
  $("#edit").disabled = true;
  refresh();
}
function run(manual = true) {
  try {
    files = new Map();
    markers = new Map();
    importsOS.clear();
    rows = diff.value.split("\n");
    report = audit(diff.value, (row) => {
      if (!files.has(row.file)) files.set(row.file, []);
      files.get(row.file).push(row);
      if (row.after && /^[ +]import os\s*$/.test(rows[row.index]))
        importsOS.add(row.file);
    });
    report.findings.forEach((f, id) => {
      if (!markers.has(f.index)) markers.set(f.index, { ...f, id });
    });
  } catch (e) {
    report = null;
    mode(true);
    refresh(e.message);
    return;
  }
  expand(false);
  mode(false);
  viewFile(report.findings[0]?.file ?? files.keys().next().value);
  refresh();
  if (manual) {
    history.unshift({
      result: report,
      date: new Date().toLocaleTimeString("en-GB"),
    });
    history.length = Math.min(history.length, 10);
    notify("Audit complete");
    if (innerWidth < 900) $("#overview").scrollIntoView();
  }
}
function expand(on) {
  if (!on && !$(".expanded")) return;
  $(".source").classList.toggle("expanded", on);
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
  diff.value = sample;
  run(false);
};
$("#paste").onclick = async () => {
  try {
    load(await navigator.clipboard.readText());
  } catch {
    diff.focus();
    diff.select();
    notify("Use Ctrl+V or ⌘V to paste.");
  }
};
async function upload(file) {
  if (!file) return;
  if (file.size > 2000000) return notify("File exceeds 2 MB.");
  try {
    const text = await file.text();
    modal.close();
    load(text);
    run();
  } catch {
    notify("Unable to read file.");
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
  $("#incoming").oninput = (e) =>
    ($("#accept").disabled = !e.target.value.trim());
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
    upload(e.dataTransfer.files[0]);
  }
};
$("#export").onclick = () => download(report);
$("#workspace").onclick = () => {
  expand(false);
  scrollTo({ top: 0, behavior: "smooth" });
};
$("#theme").onclick = () => {
  const light = document.body.classList.toggle("light");
  $("#theme").innerHTML = icon(light ? "moon" : "sun");
  draw();
};
$("#help").onclick = () =>
  open(
    "Audit workspace",
    `<h3>Review a patch</h3><p>Generate a unified text diff with <code>git diff HEAD</code>. Use Import diff to paste it or drop a file on this page. Select Edit diff to change the patch and press Ctrl or ⌘ + Enter to audit.</p><h3>Explore the report</h3><p>Select a severity to filter results. Use the warning icons beside code to open the associated finding. Select View in diff to locate its source. The download icon exports a Markdown report without source lines.</p><h3>Scope</h3><p>Local rules inspect added lines only. No model inference, data-flow analysis or dependency lookup is performed. Verify all matches manually. Maximum: 500,000 characters and 10,000 lines.</p>`,
  );
$("#privacy").onclick = () =>
  open(
    "Local processing",
    `<p>All analysis runs in this tab. No diff content is uploaded. History keeps your last ten manual reports in memory until you clear it or reload. Reports contain file paths and line numbers but not the original diff.</p>`,
  );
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
          `${f.title} ${f.cwe} ${f.severity}`.toLowerCase().includes(term),
        )
        .map(
          (f) =>
            `<details><summary><div class="title">${badge(f)}<strong>${f.title}</strong>${icon("chevron-down")}</div></summary><section><b>${f.cwe}</b><p>${f.risk}</p><p>${f.fix}</p></section></details>`,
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
    `<p>Up to ten reports from this tab. Source code is not stored in history.</p>` +
      (history.length
        ? history
            .map(
              ({ result, date }, id) =>
                `<button class="entry" data-report="${id}"><span>${date} · ${status(result)}</span>${result.files} file(s) · ${result.findings.length} finding(s)${icon("arrow-up-right")}</button>`,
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
          `<div class="modalActions"><button id="back">${icon("arrow-left")}History</button><button id="save" class="outline">${icon("download")}Export .md</button></div><pre></pre>`,
        );
        $("article pre").textContent = markdown(result);
        $("#back").onclick = () => $("#history").click();
        $("#save").onclick = () => download(result);
      }),
  );
};
modal.onclose = () => $("article").replaceChildren();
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
run(false);
