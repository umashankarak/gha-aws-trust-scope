"""
RQ3: do Checkov, Trivy and KICS report the branch-open, administrator-level files?

Step 1 (prepare): copy every kept file into its own folder under data/rq3/tree/<key>/
Step 2 (scan): run each scanner once over the tree (commands printed by step 1)
Step 3 (score): read the three JSON reports and compute recall against
   (a) the reference labels in adjudication.csv (S2 with P3a / P3b), and
   (b) the classifier's codes for all kept files.

    python3 src/rq3_scanners.py prepare --coded data/coded_v3.csv --blobs data/blobs --out data/rq3
    (run the three scanner commands it prints)
    python3 src/rq3_scanners.py score --coded data/coded_v3.csv --out data/rq3 \
        --keys data/coder2/private/keys.csv --gold data/coder2/results/adjudication.csv

A file counts as reported at two levels:
  trust : a finding whose rule id or title concerns GitHub/OIDC/web-identity federation (e.g. CKV_AWS_358)
  iam   : any finding whose rule concerns IAM roles or policies, or that sits on an IAM resource (includes 'trust')
CDK TypeScript files cannot be read by these scanners; they are reported separately.
Python 3.8+, standard library only.
"""
from __future__ import annotations

import argparse, csv, json, re, shutil
from collections import Counter, defaultdict
from pathlib import Path

# Classified on the rule's own id and title only (descriptions are ignored), never on resource names (a role named "github" is not an OIDC finding).
TRUST_RE = re.compile(r"oidc|openid|github|web.?identity|assumerolewithwebidentity|federat|ckv_aws_358", re.I)
# A permission-breadth finding must be about what an IAM policy or role grants (admin, wildcards, escalation, exfiltration).
# Account-level or unrelated checks (Access Analyzer, password policy, S3 bucket policies, ECS privileged containers) do not count.
PERM_RE = re.compile(r'admin|full (iam )?(privileges|permissions)|"\*"|\*-\*|wildcard|privilege escalation|exfiltration|'
                     r'permissions management|credentials exposure|write access without constraints|pass ?role', re.I)
IAM_CTX_RE = re.compile(r"\biam\b|polic|\brole|permission|privilege escalation|administratoraccess", re.I)
IAM_RULE_RE = re.compile(r"(?=.*(" + PERM_RE.pattern + r"))(?=.*(" + IAM_CTX_RE.pattern + r"))", re.I | re.S)
IAM_RES_RE = re.compile(r"aws_iam_|AWS::IAM::", re.I)
NOT_AWS_RE = re.compile(r"CKV2?_(GCP|AZURE|GIT)_|\b(AVD-)?GIT-\d|github repositor|\bGCP\b|google|azure", re.I)   # other clouds and GitHub-repo checks
SCANNABLE = {".tf", ".json", ".yaml", ".yml", ".template"}


def prepare(a):
    out = Path(a.out); tree = out / "tree"
    if tree.exists():
        shutil.rmtree(tree)
    tree.mkdir(parents=True)
    blobs = {p.stem: p for p in Path(a.blobs).iterdir() if p.is_file()}
    rows = [r for r in csv.DictReader(open(a.coded)) if r["kept"] == "True"]
    n, skipped = 0, Counter()
    for r in rows:
        b = blobs.get(r["key"])
        suffix = Path(r["path"]).suffix.lower() or (b.suffix.lower() if b else "")
        if b is None:
            skipped["no_blob"] += 1; continue
        if suffix not in SCANNABLE:
            skipped[suffix or "none"] += 1; continue
        d = tree / r["key"]; d.mkdir()
        name = {".tf": "main.tf", ".template": "template.yaml"}.get(suffix, "template" + suffix)
        shutil.copy(b, d / name)
        n += 1
    print(f"{n} files placed under {tree}; not scannable: {dict(skipped)}")
    print("\nNow run, from the oidc-scope folder (record the versions printed by the first line of each):\n")
    print(f"checkov --version && checkov -d {tree} --framework terraform cloudformation -o json --quiet --compact > {out}/checkov.json")
    print(f"trivy --version && trivy config --format json --output {out}/trivy.json {tree}")
    print(f"kics version && kics scan -p {tree} -o {out}/kics --report-formats json --queries-path /opt/homebrew/opt/kics/share/kics/assets/queries --no-progress")


def key_of(path: str) -> str:
    parts = Path(path.replace("\\", "/")).parts
    if "tree" in parts:
        i = parts.index("tree")
        if i + 1 < len(parts):
            return parts[i + 1]
    # checkov sometimes reports paths relative to the tree root: /<key>/main.tf
    for p in parts:
        if re.fullmatch(r"[0-9a-f]{16,}", p) or len(p) >= 16 and "." not in p:
            return p
    return ""


def findings_checkov(p: Path):
    data = json.loads(p.read_text() or "[]")
    blocks = data if isinstance(data, list) else [data]
    for b in blocks:
        for f in (b.get("results") or {}).get("failed_checks", []):
            rule = f"{f.get('check_id', '')} {f.get('check_name', '')}"
            yield key_of(f.get("file_abs_path") or f.get("file_path", "")), f.get("check_id", ""), rule, str(f.get("resource", ""))


def findings_trivy(p: Path):
    data = json.loads(p.read_text() or "{}")
    for res in data.get("Results", []) or []:
        for m in res.get("Misconfigurations", []) or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            cm = m.get("CauseMetadata") or {}
            rule = " ".join(str(x) for x in (m.get("ID"), m.get("AVDID"), m.get("Title")))
            yield key_of(res.get("Target", "")), m.get("ID", ""), rule, str(cm.get("Resource", ""))


def findings_kics(p: Path):
    f = p / "results.json" if p.is_dir() else p
    data = json.loads(f.read_text() or "{}")
    for q in data.get("queries", []) or []:
        for fl in q.get("files", []) or []:
            rule = str(q.get("query_name", ""))
            yield key_of(fl.get("file_name", "")), q.get("query_name", ""), rule, str(fl.get("resource_type", ""))


def score(a):
    out = Path(a.out)
    rows = {r["key"]: r for r in csv.DictReader(open(a.coded)) if r["kept"] == "True"}
    scanned = {d.name for d in (out / "tree").iterdir()} if (out / "tree").exists() else set()
    sources = {"Checkov": (out / "checkov.json", findings_checkov),
               "Trivy": (out / "trivy.json", findings_trivy),
               "KICS": (out / "kics", findings_kics)}
    hit = {}
    check_counts = {}
    titles = defaultdict(lambda: defaultdict(set))
    for name, (path, fn) in sources.items():
        if not path.exists():
            print(f"missing {path}: skipping {name}"); continue
        lv = defaultdict(set); cc = Counter()
        for key, cid, rule, resource in fn(path):
            if key not in rows or NOT_AWS_RE.search(rule):
                continue
            is_trust = bool(TRUST_RE.search(rule))
            if is_trust:
                lv["trust"].add(key); cc[cid] += 1
            if is_trust or IAM_RULE_RE.search(rule):
                lv["iam"].add(key); titles[name][key].add(rule.strip())
        hit[name] = lv; check_counts[name] = cc

    gold = {}
    if a.keys and a.gold and Path(a.keys).exists() and Path(a.gold).exists():
        k2i = {r["item_id"]: r["key"] for r in csv.DictReader(open(a.keys))}
        for g in csv.DictReader(open(a.gold, encoding="utf-8-sig")):
            gold[k2i[g["item_id"]]] = (g["gold_trust"], g["gold_breadth"])

    def sets():
        s = {}
        s["Reference S2 with P3a"] = {k for k, v in gold.items() if v == ("S2", "P3a")}
        s["Reference S2 with P3b"] = {k for k, v in gold.items() if v == ("S2", "P3b")}
        s["Classifier S2 with P3a"] = {k for k, r in rows.items() if (r["trust_v3"], r["breadth_v3"]) == ("S2", "P3a")}
        s["Classifier S2 with P3b"] = {k for k, r in rows.items() if (r["trust_v3"], r["breadth_v3"]) == ("S2", "P3b")}
        s["Classifier S2, any breadth"] = {k for k, r in rows.items() if r["trust_v3"] == "S2"}
        s["Classifier S3r or S4, any breadth"] = {k for k, r in rows.items() if r["trust_v3"] in ("S3r", "S4")}
        return s

    L = ["# RQ3 summary (no repository names)", "",
         "Recall = files reported / files in the set. 'Scannable' excludes CDK TypeScript, which none of the tools reads. 'trust' = a check on the OIDC trust condition; 'permissions' = a check on what the role's IAM policy grants (admin, wildcards, escalation, exfiltration).", ""]
    names = [n for n in sources if n in hit]
    L.append("| Set | Files | Scannable | " + " | ".join(f"{n} trust | {n} permissions" for n in names) + " |")
    L.append("|---|---|---|" + "---|---|" * len(names))
    for label, s in sets().items():
        if not s:
            continue
        sc = s & scanned
        cells = []
        for n in names:
            for lvl in ("trust", "iam"):
                c = len(sc & hit[n][lvl])
                cells.append(f"{c}/{len(sc)} ({100*c/len(sc):.0f}%)" if sc else "–")
        L.append(f"| {label} | {len(s)} | {len(sc)} | " + " | ".join(cells) + " |")
    L += ["", "Checks counted as OIDC-trust findings (check id: findings):"]
    for n in names:
        L.append(f"- {n}: " + (", ".join(f"{c} {k}" for c, k in ((v, k) for k, v in check_counts[n].most_common(10))) or "none"))
    ref = sets()["Reference S2 with P3a"] & scanned
    if ref:
        L += ["", f"Permission-breadth checks that fired on the reference S2 with P3a files (files flagged, of {len(ref)}):"]
        for n in names:
            c = Counter(t for k in ref for t in titles[n].get(k, ()))
            L.append(f"- {n}: " + ("; ".join(f"{t} ({v})" for t, v in c.most_common(12)) or "none"))
    (out / "rq3_summary.md").write_text("\n".join(L))
    print("\n".join(L))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare"); p.add_argument("--coded", default="data/coded_v3.csv")
    p.add_argument("--blobs", default="data/blobs"); p.add_argument("--out", default="data/rq3")
    s = sub.add_parser("score"); s.add_argument("--coded", default="data/coded_v3.csv")
    s.add_argument("--out", default="data/rq3"); s.add_argument("--keys"); s.add_argument("--gold")
    a = ap.parse_args()
    prepare(a) if a.cmd == "prepare" else score(a)
