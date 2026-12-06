"""
Build the blind coding package for the two-coder validation (codebook v3).

Draws a sample stratified by the classifier's v3 joint cell (trust x breadth),
then writes:

  <out>/share/coding_sheet.html   the blind coding page (send to the coder)
  <out>/private/keys.csv          item_id -> file, stratum, classifier codes,
                                  first coder's earlier labels  (DO NOT SEND)
  <out>/private/sample_design.csv stratum, population N, sample n
  <out>/private/seed.txt          seed and plan, for the paper

The page shows each file's path and content, never the repository name, the
classifier's codes, the stratum or anyone's earlier labels. Items are shuffled
so the order says nothing about the stratum.

Sample design
  * Census: every file the classifier puts in S2 x P3a, S2 x P3b or S2 x PCDK.
  * Every other cell group: a fixed quota drawn at random, after first
    including the 50 held-out items already in it. Files from the pass-1
    development round (used to tune the classifier) are never drawn, except
    in the census strata, which take every file.
  * S0 and S1 are rare and taken whole.

Run from the project folder:
    python3 src/classify_v3.py --data data          # once, writes coded_v3.csv
    python3 src/make_coder_package.py --data data --out data/coder2
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path

SEED = 20261130
MAX_FILE_CHARS = 30000
MAX_REPO_CHARS = 150000

P3S = ("P3a", "P3b", "PCDK")


def stratum_of(t: str, b: str) -> str:
    """The classifier's v3 joint cell, grouped into sampling strata."""
    if t == "S2" and b in P3S:
        return f"S2x{b}"                      # census strata
    if t in ("S0", "S1"):
        return "S0S1"                         # rare: census
    if t == "S2":
        return {"P2": "S2xP2", "P0": "S2xP0P1", "P1": "S2xP0P1"}.get(b, "S2xPU2")
    if t in ("S3p", "S3r", "S4"):
        lvl = "S3" if t.startswith("S3") else "S4"
        if b in P3S:
            return f"{lvl}xP3"
        if b in ("P0", "P1", "P2"):
            return "S3S4xP0P2"
        return "S3S4xPU2"
    if t == "U1":
        return "U1"
    return "U3"                               # U3 and the one parse error


QUOTA = {  # None = take every file
    "S2xP3a": None, "S2xP3b": None, "S2xPCDK": None, "S0S1": None,
    "S2xP2": 12, "S2xP0P1": 12, "S2xPU2": 12,
    "S3xP3": 12, "S4xP3": 10,
    "S3S4xP0P2": 12, "S3S4xPU2": 10,
    "U1": 10, "U3": 12,
}

TRUST_LINE = re.compile(
    r'token\.actions\.githubusercontent\.com|:sub|:aud|repo:|StringLike|StringEquals|'
    r'ForAnyValue|job_workflow_ref|subjects?\b|sub_claim|assume_role|AssumeRole', re.I)
PERM_LINE = re.compile(
    r'"?Action"?\s*[:=]|actions\s*[:=]|policy_arn|managed_policy_arns|ManagedPolicyArns|'
    r'PolicyName|inline_policy|aws:policy/|iam:|PassRole|AdministratorAccess|PowerUser|'
    r'FullAccess|addToPolicy|PolicyStatement|grant\w*\(|"\*"', re.I)


def _key_lines(text: str, cap: int = 80) -> str:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        if TRUST_LINE.search(line) or PERM_LINE.search(line):
            out.append(f"{i:>5}: {line.rstrip()[:200]}")
            if len(out) >= cap:
                out.append("  ... more in the full file")
                break
    return "\n".join(out) or "(nothing matched: read the full file)"


def _read(p: Path | None, limit: int) -> str:
    if p is None or not p.exists():
        return ""
    t = p.read_text(encoding="utf-8-sig", errors="replace")
    return t if len(t) <= limit else t[:limit] + f"\n\n... [cut at {limit:,} characters]"


def _numbered(text: str) -> str:
    return "\n".join(f"{i:>5}  {l}" for i, l in enumerate(text.splitlines(), 1))


def _keys_from(path: Path) -> set[str]:
    return {r["key"] for r in csv.DictReader(path.open())} if path.exists() else set()


def build(data: Path, out: Path, seed: int, prior: Path | None):
    rows = [r for r in csv.DictReader((data / "coded_v3.csv").open()) if r["kept"] == "True"]
    pass1 = _keys_from(data / "label_sample.csv")
    holdout = _keys_from(data / "label_holdout_sample.csv")
    prior_lab = {}
    if prior and prior.exists():
        prior_lab = {r["key"]: r for r in csv.DictReader(prior.open())}

    by_s: dict[str, list] = defaultdict(list)
    for r in rows:
        r["_stratum"] = stratum_of(r["trust_v3"], r["breadth_v3"])
        by_s[r["_stratum"]].append(r)
    unknown = set(by_s) - set(QUOTA)
    if unknown:
        raise SystemExit(f"strata without a quota: {unknown}")

    rng = random.Random(seed)
    sample, design = [], []
    for s in QUOTA:
        pool = sorted(by_s.get(s, []), key=lambda r: r["key"])
        q = QUOTA[s]
        if q is None or len(pool) <= q:
            take = pool
        else:
            ho = [r for r in pool if r["key"] in holdout]
            rest = [r for r in pool if r["key"] not in holdout and r["key"] not in pass1]
            need = max(0, q - len(ho))
            take = ho + rng.sample(rest, min(need, len(rest)))
        design.append({"stratum": s, "N": len(pool), "n": len(take),
                       "census": len(take) == len(pool)})
        sample += take

    rng.shuffle(sample)
    blobs = {p.stem: p for p in (data / "blobs").iterdir() if p.is_file()}
    cache = data / "repo_cache"

    (out / "share").mkdir(parents=True, exist_ok=True)
    (out / "private").mkdir(parents=True, exist_ok=True)

    items, keys = [], []
    for i, r in enumerate(sample, 1):
        iid = f"C{i:03d}"
        ftxt = _read(blobs.get(r["key"]), MAX_FILE_CHARS) or "(file missing)"
        other = _read(cache / (r["repo"].replace("/", "__") + ".txt"), MAX_REPO_CHARS)
        items.append({"id": iid, "path": r["path"], "file": _numbered(ftxt),
                      "key_lines": _key_lines(ftxt), "other": other})
        pl = prior_lab.get(r["key"], {})
        keys.append({
            "item_id": iid, "key": r["key"], "repo": r["repo"], "path": r["path"],
            "stratum": r["_stratum"], "stratum_N": len(by_s[r["_stratum"]]),
            "in_holdout": r["key"] in holdout, "in_pass1": r["key"] in pass1,
            "clf_trust_v3": r["trust_v3"], "clf_breadth_v3": r["breadth_v3"],
            "clf_trust_v2": r["rung"], "clf_breadth_v2": r["perm_breadth_final"],
            "clf_breadth_evidence": r["breadth_v3_evidence"][:300],
            "prior_A_trust_v2": pl.get("human_rung", ""),
            "prior_A_breadth_v2": pl.get("human_breadth", ""),
        })

    page = _PAGE.replace("__DATA__", json.dumps(items).replace("</", "<\\/"))
    page = page.replace("__COUNT__", str(len(items)))
    (out / "share" / "coding_sheet.html").write_text(page)

    with (out / "private" / "keys.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(keys[0].keys()))
        w.writeheader(); w.writerows(keys)
    with (out / "private" / "sample_design.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["stratum", "N", "n", "census"])
        w.writeheader(); w.writerows(design)
    (out / "private" / "seed.txt").write_text(
        f"seed={seed}\nquota={json.dumps(QUOTA)}\nitems={len(items)}\n"
        f"pass1_excluded_from_draws={len(pass1)}\nholdout_items_included="
        f"{sum(k['in_holdout'] for k in keys)}\n")

    print(f"{len(items)} items")
    for d in design:
        print(f"   {d['stratum']:<10} N={d['N']:>4}  n={d['n']:>3}{'  (census)' if d['census'] else ''}")
    print(f"held-out items included: {sum(k['in_holdout'] for k in keys)} "
          f"(with earlier labels: {sum(bool(k['prior_A_trust_v2']) for k in keys)})")
    print(f"page: {out / 'share' / 'coding_sheet.html'}")


_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Blind coding sheet</title>
<style>
:root{--bg:#fbfaf7;--fg:#1d1d1b;--muted:#6b6a64;--line:#e3e0d8;--card:#fff;--accent:#1f5fb4;--code:#f3f1ec;--warn:#b4441f;--hit:#fff1a8}
@media (prefers-color-scheme:dark){:root{--bg:#171715;--fg:#ecebe6;--muted:#a19f97;--line:#33322e;--card:#1f1f1c;--accent:#7fb0f0;--code:#22221f;--warn:#e98a5f;--hit:#5a4d00}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,system-ui,sans-serif}
header{position:sticky;top:0;z-index:2;background:var(--bg);border-bottom:1px solid var(--line);padding:10px 16px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
header b{font-size:16px}.bar{flex:1;min-width:120px;height:6px;background:var(--line);border-radius:3px}.bar i{display:block;height:100%;background:var(--accent);border-radius:3px}
main{display:grid;grid-template-columns:minmax(0,1fr) 360px;gap:16px;padding:16px;max-width:1500px;margin:0 auto}
@media (max-width:900px){main{grid-template-columns:minmax(0,1fr)}}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
pre{background:var(--code);border-radius:8px;padding:12px;overflow:auto;max-height:64vh;font:12.5px/1.45 ui-monospace,Menlo,monospace;white-space:pre;margin:6px 0}
.meta{color:var(--muted);font-size:13px;word-break:break-all}
h3{margin:14px 0 6px;font-size:14px}.opts{display:flex;flex-wrap:wrap;gap:6px}
button{border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:7px;padding:6px 10px;font:600 13px system-ui;cursor:pointer}
.opts button.on{background:var(--accent);color:#fff;border-color:var(--accent)}
button.primary{background:var(--accent);color:#fff;border-color:var(--accent)}
input[type=text],input[type=number],textarea{width:100%;background:var(--code);color:var(--fg);border:1px solid var(--line);border-radius:7px;padding:7px;font:13px system-ui}
textarea{min-height:56px}.row2{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.nav{display:flex;gap:8px;margin-top:12px;flex-wrap:wrap}
details{margin-top:10px}summary{cursor:pointer;color:var(--muted);font-size:13px}
.cb{font-size:13px}.cb dt{font-weight:700;margin-top:6px}.cb dd{margin:0 0 2px 0;color:var(--muted)}
.done{color:var(--accent);font-weight:700}.warn{color:var(--warn);font-weight:600}
mark{background:var(--hit);color:inherit}
#gate{max-width:520px;margin:12vh auto;padding:16px}
</style></head><body>
<div id="gate" class="card" style="display:none">
  <h2 style="margin-top:0">Blind coding sheet</h2>
  <p>__COUNT__ items. Every click is saved to a CSV file on your computer, <code>labels_&lt;your ID&gt;.csv</code>.</p>
  <label>Your coder ID (initials, e.g. AB)<input type="text" id="cid" maxlength="8"></label>
  <div id="mServer" style="display:none">
    <p class="meta">Running through the local helper. Saving to:<br><code id="srvDir"></code></p>
    <div class="nav"><button class="primary" onclick="startServer()">Start</button></div>
  </div>
  <div id="mFile" style="display:none">
    <p class="meta">Click <b>Choose folder</b> and pick the folder that holds (or will hold) your labels file. The browser asks whether this page may view and edit files there: choose <b>Edit files</b> / <b>Allow</b>. Pick the same folder every session; your earlier codes load from the file.</p>
    <div class="nav"><button class="primary" onclick="startFolder()">Choose folder</button></div>
  </div>
  <div id="mNone" style="display:none">
    <p class="warn">This browser cannot save to a file.</p>
    <p class="meta">Open this page in Chrome or Edge, or start it with <code>python3 serve_coding.py</code> in this folder (see README).</p>
  </div>
</div>
<div id="app" style="display:none">
<header><b>Blind coding</b><span id="who" class="meta"></span><span id="pos"></span><div class="bar"><i id="prog"></i></div>
<span id="cnt" class="meta"></span>
<span id="saveState" class="meta"></span>
<button onclick="exportCsv()">Export CSV</button>
</header>
<main>
<section class="card">
  <div class="meta" id="where"></div>
  <h3>Lines that usually decide the codes (line numbers match the full file)</h3>
  <pre id="keylines"></pre>
  <details id="fileWrap" open><summary>Full file</summary><pre id="file"></pre></details>
  <details id="otherWrap"><summary>Other infrastructure files from the same repository (only for rule B6)</summary>
    <div class="row2" style="margin-top:8px"><input type="text" id="q" placeholder="Find in other files (role name, file name...)"><span id="qn" class="meta"></span></div>
    <pre id="hits" style="display:none"></pre>
    <pre id="other"></pre></details>
</section>
<aside class="card">
  <h3>Trust: who can assume the role</h3><div class="opts" id="trust"></div>
  <h3>Breadth: what the GitHub role can do</h3><div class="opts" id="breadth"></div>
  <div class="row2" style="margin-top:10px">
    <label class="meta">Trust line no.<input type="number" id="tline" min="0"></label>
    <label class="meta">Breadth line no.<input type="number" id="bline" min="0"></label>
  </div>
  <h3>How sure are you?</h3><div class="opts" id="conf"></div>
  <h3>Note (required if unsure)</h3><textarea id="note" placeholder="What made this hard?"></textarea>
  <div class="nav"><button onclick="go(-1)">&larr; Prev</button><button class="primary" onclick="go(1)">Next &rarr;</button><button onclick="jumpNext()">Next uncoded</button></div>
  <p class="meta">Keys: 1&ndash;8 trust, q w e r t y u i breadth, s sure / x unsure, &larr; &rarr; move.<br>Jump to item: <input type="text" id="jump" placeholder="C042" style="width:90px;display:inline-block"></p>
  <details><summary>Codes at a glance (the full rules are in CODING_RULES)</summary><dl class="cb">
    <dt>Trust</dt><dd>Several roles or subjects in the file: code the loosest. Resolve variables, locals, defaults and Fn::Sub from this file.</dd>
    <dt>S0</dt><dd>Anyone on GitHub: no sub condition, repo:*, or a wildcard in the owner</dd>
    <dt>S1</dt><dd>Any repository in one owner: repo:acme/* or repo:acme/web-*</dd>
    <dt>S2</dt><dd>One repository, any branch or tag: repo:acme/web:*, or any * in the ref or environment</dd>
    <dt>S3p</dt><dd>One repository + pull_request</dd>
    <dt>S3r</dt><dd>One repository + a literal branch or tag (ref:refs/heads/main)</dd>
    <dt>S4</dt><dd>One repository + a literal environment, or job_workflow_ref pinned to a literal ref</dd>
    <dt>U1</dt><dd>GitHub trust, but the subject's shape is not in this file</dd>
    <dt>U3</dt><dd>Not an AWS IAM trust for GitHub Actions</dd>
    <dt>Breadth (GitHub role only)</dt><dd>Ignore other roles and policies that carry a Principal.</dd>
    <dt>P0</dt><dd>Read actions only (the managed ReadOnlyAccess policy is P2)</dd>
    <dt>P1</dt><dd>Writes only on named resources</dd>
    <dt>P2</dt><dd>service:*, writes on * or every resource of a type, *FullAccess, ReadOnlyAccess, NotAction on named resources</dd>
    <dt>PCDK</dt><dd>sts:AssumeRole on the CDK bootstrap roles (role/cdk-*) is the broadest thing it has</dd>
    <dt>P3b</dt><dd>Escalation path: any iam: write incl. PassRole, iam:*, sts:*, IAMFullAccess, sts:AssumeRole on * or role/*</dd>
    <dt>P3a</dt><dd>Administrator-level: Action * or *:*, AdministratorAccess, PowerUserAccess, NotAction on *</dd>
    <dt>PU2</dt><dd>Nothing attached to the GitHub role is visible</dd>
    <dt>N/A</dt><dd>Use only with U3</dd>
  </dl></details>
</aside>
</main></div>
<script>
const ITEMS = __DATA__;
const TRUST = ["S0","S1","S2","S3p","S3r","S4","U1","U3"];
const BREADTH = ["P0","P1","P2","PCDK","P3b","P3a","PU2","N/A"];
const CONF = ["sure","unsure"];
let coder = "", store = {}, i = 0;
let mode = "none", dirHandle = null, fileHandle = null, target = "";
let timer = null, writing = false, again = false, failed = false;
const COLS = ["item_id","coder","trust","breadth","trust_line","breadth_line","confidence","note","saved_at"];
const $ = id => document.getElementById(id);
function sk(){ return "oidc-v3-" + coder; }
function cur(){ const id = ITEMS[i].id; return store[id] || (store[id] = {}); }
function readId(){
  const v = $("cid").value.trim().toUpperCase().replace(/[^A-Z0-9]/g,"");
  if (!v) { alert("Enter your coder ID first."); return false; }
  coder = v; try { localStorage.setItem("oidc-v3-last", coder); } catch(e) {}
  return true;
}
function setState(msg, bad){ const e = $("saveState"); e.textContent = msg; e.className = bad ? "warn" : "meta"; }
function save(){
  try { localStorage.setItem(sk(), JSON.stringify(store)); } catch(e) {}
  clearTimeout(timer); timer = setTimeout(flush, 250);
}
async function flush(){
  timer = null;
  if (mode === "none") { setState("not saved to a file: click Export CSV before closing", true); return; }
  if (writing) { again = true; return; }
  writing = true;
  try {
    const text = toCsv();
    if (mode === "folder") {
      const w = await fileHandle.createWritable(); await w.write(text); await w.close();
    } else {
      const r = await fetch("api/labels?coder=" + coder, {method:"POST",
        headers:{"Content-Type":"text/csv","X-Coding-Sheet":"1"}, body:text});
      if (!r.ok) throw new Error("helper said " + r.status);
    }
    failed = false; setState("saved to " + target + " at " + new Date().toLocaleTimeString());
  } catch(e) { failed = true; setState("SAVE FAILED (" + e.message + "): click Export CSV now", true); }
  writing = false;
  if (again) { again = false; flush(); }
}
window.addEventListener("beforeunload", e => {
  if (timer || writing || failed || (mode === "none" && Object.keys(store).length)) { e.preventDefault(); e.returnValue = ""; }
});
function enter(){
  $("gate").style.display = "none"; $("app").style.display = ""; render();
}
async function startServer(){
  if (!readId()) return;
  try {
    const r = await fetch("api/labels?coder=" + coder, {cache:"no-store"});
    if (!r.ok) throw new Error("helper said " + r.status);
    store = {}; const n = fromCsv(await r.text());
    mode = "server"; target = "labels_" + coder + ".csv"; enter();
    setState(n ? "loaded " + n + " coded items from " + target : "new file " + target + " will be created on the first click");
  } catch(e) { alert("Could not reach the helper: " + e.message); }
}
async function startFolder(){
  if (!readId()) return;
  try {
    dirHandle = await window.showDirectoryPicker({id:"oidc-coding", mode:"readwrite"});
    target = "labels_" + coder + ".csv";
    fileHandle = await dirHandle.getFileHandle(target, {create:true});
    const text = await (await fileHandle.getFile()).text();
    store = {}; const n = fromCsv(text);
    if (text.trim()) {  // keep a copy of what was there before this session
      const b = await dirHandle.getFileHandle("labels_" + coder + ".previous.csv", {create:true});
      const w = await b.createWritable(); await w.write(text); await w.close();
    }
    mode = "folder"; enter();
    setState(n ? "loaded " + n + " coded items from " + target : "created " + target + " in " + dirHandle.name);
  } catch(e) {
    if (e && e.name === "AbortError") return;
    alert("Could not use that folder: " + (e && e.message ? e.message : e) +
      "\n\nIf the browser refuses the folder, make a new subfolder (for example 'coding') and pick that.");
  }
}
function startNone(){
  if (!readId()) return;
  try { store = JSON.parse(localStorage.getItem(sk()) || "{}"); } catch(e) { store = {}; }
  mode = "none"; enter(); setState("not saved to a file: click Export CSV before closing", true);
}
function buttons(id, opts, field){
  const el = document.getElementById(id); el.innerHTML = "";
  opts.forEach(o => { const b = document.createElement("button"); b.textContent = o;
    if (cur()[field] === o) b.className = "on";
    b.onclick = () => set(field, o); el.appendChild(b); });
}
function set(field, v){
  const c = cur();
  if (field === "breadth" && v === "N/A" && c.trust !== "U3") { alert("N/A is only for trust U3 (rule T7)."); return; }
  if (field === "breadth" && v !== "N/A" && c.trust === "U3") { alert("A U3 file always has breadth N/A (rule T7)."); return; }
  c[field] = v;
  if (field === "trust" && v === "U3") c.breadth = "N/A";
  if (field === "trust" && v !== "U3" && c.breadth === "N/A") delete c.breadth;
  c.saved_at = new Date().toISOString(); save(); render();
}
function isDone(s){ return s && s.trust && s.breadth && s.conf && (s.conf === "sure" || (s.note||"").trim()); }
function render(){
  const it = ITEMS[i];
  document.getElementById("who").textContent = "coder " + coder;
  document.getElementById("where").textContent = it.id + "   ::   " + it.path;
  document.getElementById("file").textContent = it.file;
  document.getElementById("keylines").textContent = it.key_lines;
  const ow = document.getElementById("otherWrap");
  ow.style.display = it.other ? "" : "none"; ow.open = false;
  document.getElementById("other").textContent = it.other || "";
  document.getElementById("q").value = ""; document.getElementById("hits").style.display = "none"; document.getElementById("qn").textContent = "";
  buttons("trust", TRUST, "trust"); buttons("breadth", BREADTH, "breadth"); buttons("conf", CONF, "conf");
  const c = cur();
  [["tline","tline"],["bline","bline"],["note","note"]].forEach(([el,f]) => {
    const e = document.getElementById(el); e.value = c[f] || "";
    e.oninput = () => { cur()[f] = e.value; cur().saved_at = new Date().toISOString(); save(); counts(); }; });
  counts();
}
function counts(){
  const done = ITEMS.filter(x => isDone(store[x.id])).length;
  document.getElementById("pos").textContent = (i+1) + " / " + ITEMS.length;
  const s = store[ITEMS[i].id];
  let msg = done === ITEMS.length ? '<span class="done">All coded: export and send</span>' : done + " coded";
  if (s && (s.trust === "U3") !== (s.breadth === "N/A") && s.trust && s.breadth) msg += ' &middot; <span class="warn">U3 goes with N/A, and N/A only with U3</span>';
  if (s && s.conf === "unsure" && !(s.note||"").trim()) msg += ' &middot; <span class="warn">add a note</span>';
  document.getElementById("cnt").innerHTML = msg;
  document.getElementById("prog").style.width = (100*done/ITEMS.length) + "%";
}
function go(d){ i = Math.max(0, Math.min(ITEMS.length-1, i+d)); render(); window.scrollTo(0,0); }
function jumpNext(){ for (let k=1;k<=ITEMS.length;k++){ const j=(i+k)%ITEMS.length;
  if(!isDone(store[ITEMS[j].id])){ i=j; render(); window.scrollTo(0,0); return; } } }
document.getElementById("jump").addEventListener("keydown", e => { if (e.key !== "Enter") return;
  const j = ITEMS.findIndex(x => x.id === e.target.value.trim().toUpperCase()); if (j >= 0) { i = j; render(); } e.target.value = ""; });
document.getElementById("q").addEventListener("input", e => {
  const q = e.target.value.trim(), h = document.getElementById("hits"), it = ITEMS[i];
  if (q.length < 3) { h.style.display = "none"; document.getElementById("qn").textContent = ""; return; }
  const lines = (it.other || "").split("\n"), out = []; let n = 0;
  const ql = q.toLowerCase();
  lines.forEach((l, k) => { if (l.toLowerCase().includes(ql)) { n++; if (out.length < 400) {
    for (let j = Math.max(0,k-3); j <= Math.min(lines.length-1,k+3); j++) out.push((j===k?">> ":"   ") + lines[j]);
    out.push("   ----"); } } });
  document.getElementById("qn").textContent = n + " matching lines";
  h.textContent = out.join("\n") || "(no match)"; h.style.display = "";
});
const q = v => '"' + String(v ?? "").replace(/"/g,'""') + '"';
function toCsv(){
  const lines = [COLS.join(",")];
  ITEMS.forEach(it => { const s = store[it.id] || {};
    lines.push([it.id, coder, s.trust, s.breadth, s.tline, s.bline, s.conf, s.note, s.saved_at].map(q).join(",")); });
  return lines.join("\n") + "\n";
}
function exportCsv(){
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([toCsv()], {type:"text/csv"}));
  const d = new Date().toISOString().slice(0,16).replace(/[-:T]/g,"");
  a.download = "labels_" + coder + "_" + d + ".csv";
  document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
function parseCsv(t){ const rows=[]; let row=[], f="", qd=false;
  for (let k=0;k<t.length;k++){ const c=t[k];
    if (qd){ if (c=='"'){ if (t[k+1]=='"'){ f+='"'; k++; } else qd=false; } else f+=c; }
    else if (c=='"') qd=true; else if (c==','){ row.push(f); f=""; }
    else if (c=='\n'){ row.push(f); rows.push(row); row=[]; f=""; } else if (c!='\r') f+=c; }
  if (f || row.length){ row.push(f); rows.push(row); } return rows; }
const IDS = new Set(ITEMS.map(it => it.id));
function fromCsv(t){   // merge rows into store; returns how many rows carry a code
  if (!t || !t.trim()) return 0;
  const r = parseCsv(t), h = r.shift() || [], ix = n => h.indexOf(n);
  if (ix("item_id") < 0) throw new Error("not a labels file (no item_id column)");
  let n = 0;
  r.forEach(x => { const id = x[ix("item_id")]; if (!IDS.has(id)) return;
    const v = k => (ix(k) >= 0 ? x[ix(k)] : "") || undefined;
    if (!v("trust") && !v("breadth") && !v("confidence") && !v("note")) return;
    store[id] = {trust:v("trust"), breadth:v("breadth"), tline:v("trust_line"), bline:v("breadth_line"),
      conf:v("confidence"), note:v("note"), saved_at:v("saved_at")}; n++; });
  return n;
}

document.addEventListener("keydown", e => { if (["TEXTAREA","INPUT"].includes(e.target.tagName)) return;
  if (document.getElementById("app").style.display === "none") return;
  if (e.key === "ArrowRight") go(1); if (e.key === "ArrowLeft") go(-1);
  const t = "12345678".indexOf(e.key), b = "qwertyui".indexOf(e.key.toLowerCase());
  if (t >= 0) set("trust", TRUST[t]); if (b >= 0) set("breadth", BREADTH[b]);
  if (e.key.toLowerCase() === "s") set("conf", "sure"); if (e.key.toLowerCase() === "x") set("conf", "unsure"); });
let last = ""; try { last = localStorage.getItem("oidc-v3-last") || ""; } catch(e) {}
$("cid").value = last;
(async () => {
  if (location.protocol.startsWith("http")) {
    try { const r = await fetch("api/ping", {cache:"no-store"});
      if (r.ok) { $("srvDir").textContent = await r.text(); $("mServer").style.display = ""; $("gate").style.display = ""; return; } } catch(e) {}
  }
  $(window.showDirectoryPicker ? "mFile" : "mNone").style.display = "";
  $("gate").style.display = "";
})();
</script></body></html>"""


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--out", default="data/coder2")
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--prior", default="data/labels_holdout.csv",
                    help="first coder's held-out labels from October (codebook v2)")
    a = ap.parse_args()
    build(Path(a.data), Path(a.out), a.seed, Path(a.prior))
