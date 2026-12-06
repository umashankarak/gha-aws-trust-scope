"""
Recompute every number in the paper from the released data, and compare each one
with the value printed in the manuscript.

    python3 src/reproduce.py

Python 3.9 or later, standard library only. Run from the repository root.
Writes results/ (reports and tables) and results/CHECK.md (paper value, recomputed
value, PASS or FAIL for each number). Exit code 0 means every number matched.

Inputs (all identifiers are salted hashes; see README):
  data/coded_v3.csv                     classifier output for the 6,716 candidate files
  data/validation/sample.csv            the 220-item stratified sample and its design
  data/validation/labels_A.csv          coder A's labels
  data/validation/labels_B.csv          coder B's labels
  data/validation/reference_labels.csv  the adjudicated reference labels
  data/rq2/{files.csv,repos.jsonl,runs.csv}   run-history metadata (RQ2)
  data/rq3/{scanned.csv,findings.csv}   scanner findings (RQ3)
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from math import comb
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
import validate_coding as VC  # noqa: E402
import rq2_detail  # noqa: E402
import rq3_scanners as RQ3  # noqa: E402

DATA = ROOT / "data"
RES = ROOT / "results"
T_GRADED = ["S0", "S1", "S2", "S3p", "S3r", "S4"]
B_GRADED = ["P0", "P1", "P2", "PCDK", "P3b", "P3a"]
P3 = ("P3a", "P3b", "PCDK")

checks: list[tuple[str, str, object, object, bool]] = []


def check(section, label, paper, got, tol=0.0):
    if isinstance(paper, float):
        ok = got is not None and abs(float(got) - paper) <= tol + 1e-9
    else:
        ok = paper == got
    checks.append((section, label, paper, got, ok))


def read_csv(p):
    with open(p, newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def pct(a, b, d=1):
    return round(100 * a / b, d) if b else None


# ------------------------------------------------------------------ classifier (RQ1)
def joint(rows):
    g = [r for r in rows if r["t"] in T_GRADED and r["b"] in B_GRADED]
    c = Counter((r["t"], r["b"]) for r in g)
    a, any3 = c[("S2", "P3a")], sum(c[("S2", b)] for b in P3)
    return {"graded": len(g), "S2xP3a": a, "S2xP3any": any3,
            "S2xP3a_pct": pct(a, len(g)), "S2xP3any_pct": pct(any3, len(g))}


def classifier_numbers():
    R = read_csv(DATA / "coded_v3.csv")
    kept = [r for r in R if r["kept"] == "True"]
    K = [{"t": r["trust_v3"], "b": r["breadth_v3"], "strict": r["kept_strict"] == "True",
          "pu": r["p3a_poweruser_only"] == "True"} for r in kept]
    S = "Classifier (Sections 3.1, 4.1, 4.2, 4.4; Tables 3, 4, 6)"
    check(S, "Candidate files", 6716, len(R))
    check(S, "Hard-excluded files", 1977, sum(1 for r in R if r["exclusions"]))
    check(S, "Kept files (at least 3 of 4 signals)", 806, len(kept))
    tc = Counter(r["t"] for r in K)
    graded = [r for r in K if r["t"] in T_GRADED]
    t3 = {"S0": 5, "S1": 14, "S2": 271, "S3p": 17, "S3r": 128, "S4": 88, "U1": 23, "U3": 259}
    for code, n in t3.items():
        check(S, f"Table 3: {code} files", n, tc[code])
    check(S, "Table 3: trust-graded files", 523, len(graded))
    check(S, "Table 3: S2 share of kept (%)", 33.6, pct(tc["S2"], len(K)))
    check(S, "Table 3: S2 share of graded (%)", 51.8, pct(tc["S2"], len(graded)))
    tab = Counter((r["t"], r["b"]) for r in graded if r["b"] in B_GRADED)
    t4 = {"S0": [0, 1, 0, 0, 1, 1], "S1": [0, 0, 4, 0, 2, 3], "S2": [10, 37, 27, 5, 55, 39],
          "S3p": [1, 1, 2, 0, 3, 2], "S3r": [6, 37, 11, 4, 17, 10], "S4": [1, 30, 3, 3, 8, 17]}
    for t, row in t4.items():
        check(S, f"Table 4: row {t}", row, [tab[(t, b)] for b in B_GRADED])
    m = joint(K)
    check(S, "Both axes graded", 341, m["graded"])
    check(S, "Headline S2 with P3a", 39, m["S2xP3a"])
    check(S, "Headline share (%)", 11.4, m["S2xP3a_pct"])
    check(S, "S2 with P3b", 55, tab[("S2", "P3b")])
    check(S, "S2 with any P3 code", 99, m["S2xP3any"])
    check(S, "S2 with any P3 code (%)", 29.0, m["S2xP3any_pct"])
    s0s1 = [r for r in K if r["t"] in ("S0", "S1")]
    check(S, "S0 or S1 files", 19, len(s0s1))
    check(S, "S0/S1 with P3a or P3b", 7, sum(r["b"] in ("P3a", "P3b") for r in s0s1))
    check(S, "S0/S1 with P2 or wider (owner notification)", 11,
          sum(r["b"] in ("P2", "PCDK", "P3b", "P3a") for r in s0s1))
    pu = sum(1 for r in K if r["t"] == "S2" and r["b"] == "P3a" and r["pu"])
    check(S, "Table 6: headline without PowerUserAccess-only files", 35, 39 - pu)
    check(S, "Table 6: that share (%)", 10.3, pct(39 - pu, m["graded"]))
    check(S, "Parse error files", 1, tc["PARSE_ERROR"])
    check(S, "Graded trust with no visible permissions (PU2)", 182, sum(1 for r in graded if r["b"] == "PU2"))
    for t, paper in (("S2", 22.5), ("S3r", 11.8), ("S4", 27.4)):
        row_n = sum(tab[(t, b)] for b in B_GRADED)
        check(S, f"P3a share of the {t} row (%)", paper, pct(tab[(t, "P3a")], row_n))
    check(S, "PCDK files in all / in the S2 row", [12, 5], [sum(tab[(t, "PCDK")] for t in T_GRADED), tab[("S2", "PCDK")]])
    check(S, "S2 with P3b and PCDK shares (%)", [16.1, 1.5], [pct(tab[("S2", "P3b")], m["graded"]), pct(tab[("S2", "PCDK")], m["graded"])])
    check(S, "PowerUserAccess-only files among the 39", 4, pu)
    st = joint([r for r in K if r["strict"]])
    check(S, "Table 6: all 4 signals, graded files", 32, st["graded"])
    check(S, "Table 6: all 4 signals, S2 with P3a", 2, st["S2xP3a"])
    check(S, "Table 6: all 4 signals, S2 with any P3", 8, st["S2xP3any"])
    check(S, "Table 6: all 4 signals, shares (%)", [6.2, 25.0], [st["S2xP3a_pct"], st["S2xP3any_pct"]])
    extra = [{"t": r["t2_trust"], "b": r["t2_breadth"]} for r in R if r["t2_trust"]]
    t2 = joint(K + extra)
    check(S, "Table 6: files added at 2 signals", 1936, len(extra))
    check(S, "Table 6: 2 signals, graded files", 1170, t2["graded"])
    check(S, "Table 6: 2 signals, S2 with P3a", 125, t2["S2xP3a"])
    check(S, "Table 6: 2 signals, S2 with P3a (%)", 10.7, t2["S2xP3a_pct"])
    check(S, "Table 6: 2 signals, S2 with any P3", 316, t2["S2xP3any"])
    check(S, "Table 6: 2 signals, S2 with any P3 (%)", 27.0, t2["S2xP3any_pct"])
    shares = [m["S2xP3any_pct"], t2["S2xP3any_pct"], st["S2xP3any_pct"]]
    check(S, "Any-P3 share across variants lies between 25% and 29%", True, all(25.0 <= x <= 29.05 for x in shares))
    check(S, "Below the signal threshold", 3933, sum(1 for r in R if not r["exclusions"] and r["kept"] != "True"))

    L = ["# Classifier tables (codebook v3)", "", "## Table 3: trust codes of the 806 kept files", "",
         "| Code | Files | % of kept | % of graded |", "|---|---|---|---|"]
    for code in T_GRADED + ["U1", "U3", "PARSE_ERROR"]:
        L.append(f"| {code} | {tc[code]} | {pct(tc[code], len(K))} | "
                 f"{pct(tc[code], len(graded)) if code in T_GRADED else ''} |")
    L += ["", "## Table 4: trust by permission breadth (files with both axes graded)", "",
          "| Trust | " + " | ".join(B_GRADED) + " | Total |", "|---|" + "---|" * (len(B_GRADED) + 1)]
    for t in T_GRADED:
        row = [tab[(t, b)] for b in B_GRADED]
        L.append(f"| {t} | " + " | ".join(map(str, row)) + f" | {sum(row)} |")
    L += ["", "## Table 6: sensitivity", "", "| Variant | Graded files | S2 with P3a | S2 with any P3 |",
          "|---|---|---|---|",
          f"| Main: at least 3 of 4 signals | {m['graded']} | {m['S2xP3a']} ({m['S2xP3a_pct']}%) | {m['S2xP3any']} ({m['S2xP3any_pct']}%) |",
          f"| At least 2 of 4 signals | {t2['graded']} | {t2['S2xP3a']} ({t2['S2xP3a_pct']}%) | {t2['S2xP3any']} ({t2['S2xP3any_pct']}%) |",
          f"| All 4 signals | {st['graded']} | {st['S2xP3a']} ({st['S2xP3a_pct']}%) | {st['S2xP3any']} ({st['S2xP3any_pct']}%) |",
          f"| PowerUserAccess not counted as P3a | {m['graded']} | {39 - pu} ({pct(39 - pu, m['graded'])}%) | {m['S2xP3any']} ({m['S2xP3any_pct']}%) |"]
    (RES / "classifier_tables.md").write_text("\n".join(L) + "\n")


# ------------------------------------------------------------------ validation
def validation_numbers():
    V = DATA / "validation"
    out = RES / "validation"
    ns = argparse.Namespace(keys=str(V / "sample.csv"), a=str(V / "labels_A.csv"), b=str(V / "labels_B.csv"),
                            out=str(out), gold=str(V / "reference_labels.csv"), coded=str(DATA / "coded_v3.csv"))
    import contextlib, io
    with contextlib.redirect_stdout(io.StringIO()):
        VC.stage1(ns)
        VC.stage2(ns)
    keys = read_csv(V / "sample.csv")
    ids = [k["item_id"] for k in keys]
    kk = {k["item_id"]: k for k in keys}
    A, B = VC.load_labels(V / "labels_A.csv", "A"), VC.load_labels(V / "labels_B.csv", "B")
    G = {r["item_id"]: {"trust": r["gold_trust"], "breadth": r["gold_breadth"]} for r in read_csv(V / "reference_labels.csv")}
    S = "Validation (Sections 3.5, 4.3; Table 5)"
    H = VC.is_head

    def kk_(pairs):
        k, _ = VC.kappa(pairs)
        lo, hi = VC.kappa_ci(pairs)
        return round(k, 2), round(lo, 2), round(hi, 2)

    gA = [i for i in ids if A[i]["trust"] != "U3" and B[i]["trust"] != "U3"]
    rows = [
        ("Coders, trust", (0.91, 0.86, 0.95), [(A[i]["trust"], B[i]["trust"]) for i in ids]),
        ("Coders, breadth (items neither coded U3)", (0.86, 0.80, 0.91), [(A[i]["breadth"], B[i]["breadth"]) for i in gA]),
        ("Coders, headline cell", (0.90, 0.82, 0.97), [(H(A[i]["trust"], A[i]["breadth"]), H(B[i]["trust"], B[i]["breadth"])) for i in ids]),
        ("Classifier vs reference, trust", (0.94, 0.89, 0.98), [(kk[i]["clf_trust_v3"], G[i]["trust"]) for i in ids]),
        ("Classifier vs reference, breadth (reference not U3)", (0.93, 0.88, 0.96),
         [(kk[i]["clf_breadth_v3"], G[i]["breadth"]) for i in ids if G[i]["trust"] != "U3"]),
        ("Classifier vs reference, headline cell", (0.94, 0.86, 0.99),
         [(H(kk[i]["clf_trust_v3"], kk[i]["clf_breadth_v3"]), H(G[i]["trust"], G[i]["breadth"])) for i in ids]),
        ("Classifier vs coder B, trust", (0.92, 0.87, 0.96), [(kk[i]["clf_trust_v3"], B[i]["trust"]) for i in ids]),
        ("Classifier vs coder B, breadth (B not U3)", (0.90, 0.86, 0.95),
         [(kk[i]["clf_breadth_v3"], B[i]["breadth"]) for i in ids if B[i]["trust"] != "U3"]),
        ("Classifier vs coder B, headline cell", (0.95, 0.89, 1.00),
         [(H(kk[i]["clf_trust_v3"], kk[i]["clf_breadth_v3"]), H(B[i]["trust"], B[i]["breadth"])) for i in ids]),
    ]
    for label, paper, pairs in rows:
        check(S, f"{label}: kappa, 95% CI", paper, kk_(pairs))
    check(S, "Items in the sample", 220, len(ids))
    sz = Counter(kk[i]["stratum"] for i in ids)
    census = {"S2xP3a": 39, "S2xP3b": 55, "S2xPCDK": 5, "S0S1": 19}
    check(S, "Census strata sizes S2xP3a, S2xP3b, S2xPCDK, S0S1", list(census.values()), [sz[c] for c in census])
    rand = {h: n for h, n in sz.items() if h not in census}
    check(S, "Random strata: number, files in all, smallest, largest", [9, 102, 10, 12],
          [len(rand), sum(rand.values()), min(rand.values()), max(rand.values())])
    check(S, "Items in breadth agreement: coders, classifier vs reference", [210, 209],
          [len(gA), sum(1 for i in ids if G[i]["trust"] != "U3")])
    miss = Counter((G[i]["trust"], G[i]["breadth"]) for i in ids if kk[i]["stratum"] == "S2xP3a"
                   and (G[i]["trust"], G[i]["breadth"]) != ("S2", "P3a"))
    check(S, "The 3 unconfirmed S2-with-P3a files are S2 with P3b", {("S2", "P3b"): 3}, dict(miss))
    dis_t = sum(A[i]["trust"] != B[i]["trust"] for i in ids)
    dis_b = sum(A[i]["breadth"] != B[i]["breadth"] for i in ids)
    dis = sum(A[i]["trust"] != B[i]["trust"] or A[i]["breadth"] != B[i]["breadth"] for i in ids)
    check(S, "Coder disagreements: items, trust, breadth, both", [32, 12, 25, 5], [dis, dis_t, dis_b, dis_t + dis_b - dis])
    for s, cell, paper in (("S2xP3a", ("S2", "P3a"), "36/39"), ("S2xP3b", ("S2", "P3b"), "52/55"), ("S2xPCDK", ("S2", "PCDK"), "4/5")):
        its = [i for i in ids if kk[i]["stratum"] == s]
        ok = sum((G[i]["trust"], G[i]["breadth"]) == cell for i in its)
        check(S, f"Census stratum {s}: confirmed", paper, f"{ok}/{len(its)}")
    # Read the shares as the stage-2 report prints them (from unrounded values).
    rep = {}
    for line in (out / "stage2_report.md").read_text().splitlines():
        c = [x.strip() for x in line.strip("|").split("|")]
        if len(c) == 6 and c[0] in ("S2xP3a", "S2xP3b", "S2xP3any"):
            lo, hi = c[5].split(" to ")
            rep[c[0]] = (float(c[4].rstrip("%")), float(lo.rstrip("%")), float(hi.rstrip("%")))
    for cell, paper in (("S2xP3a", (11.6, 10.5, 13.5)), ("S2xP3b", (18.9, 16.4, 21.8)), ("S2xP3any", (32.0, 29.1, 35.5))):
        check(S, f"Corrected share {cell} (%, 95% CI)", paper, rep.get(cell))


# ------------------------------------------------------------------ RQ2
def fisher_two_sided(a, n1, b, n2):
    """Fisher's exact test for successes a of n1 vs b of n2, two-sided (sum of tables no more likely)."""
    K, N = a + b, n1 + n2
    def p(x):
        return comb(n1, x) * comb(n2, K - x) / comb(N, K)
    p0 = p(a)
    return sum(p(x) for x in range(max(0, K - n2), min(K, n1) + 1) if p(x) <= p0 * (1 + 1e-7))


def rq2_numbers():
    ns = argparse.Namespace(coded=str(DATA / "coded_v3.csv"), out=str(DATA / "rq2"), report=str(RES / "rq2"), quiet=True)
    d = rq2_detail.main(ns)
    S = "RQ2 run history (Section 4.5; Table 7)"
    status = d["_status"]
    files = read_csv(DATA / "rq2" / "files.csv")
    check(S, "Target and control files; repositories", [158, 146], [len(files), len({f["repo"] for f in files})])
    t_, c_ = d["Target-only"]["row"], d["Control-only"]["row"]
    sk, wk = "Credential step succeeded on a non-default branch", "Has recorded runs of such a workflow"
    check(S, "Non-default credential success, target vs control (%)", [42, 39],
          [round(100 * t_[sk] / t_[wk]), round(100 * c_[sk] / c_[wk])])
    check(S, "Repositories reachable / gone", [140, 6], [status.get("ok", 0), status.get("gone", 0)])
    cols = {"Target-only": [89, 52, 22, 15, 5, 6, 5], "Target-only, single-trust": [76, 42, 17, 12, 2, 6, 4],
            "Control-only": [49, 41, 16, 3, 10, 5, 6], "Control-only, single-trust": [41, 34, 12, 2, 7, 3, 3]}
    keys = ["Reachable", "Has recorded runs of such a workflow", "Credential step succeeded on a non-default branch",
            "  of which from pull_request", "  of which from push", "  of which from workflow_dispatch",
            "Credential step failed on a non-default branch"]
    for name, paper in cols.items():
        check(S, f"Table 7 column '{name}'", paper, [d[name]["row"][k] for k in keys])
    check(S, "Mixed repositories left out", 2, d["Mixed"]["row"]["Repositories"])
    check(S, "Target repositories with a credential workflow on push to any branch", 16,
          d["Target-only"]["row"]["A credential workflow runs on push to any branch"])
    ev = d["Target-only, single-trust"]["events"]
    check(S, "Single-trust target: successful pull-request runs", 217, ev.get("pull_request", 0))
    ce = d["Control-only"]["events"]
    check(S, "Control: push runs / all successful non-default runs", [227, 359], [ce.get("push", 0), sum(ce.values())])
    pm = d["Control-only, pinned-main"]["row"]
    check(S, "Pinned-main control: with runs, with pull-request success", [5, 1],
          [pm["Has recorded runs of such a workflow"], pm["  of which from pull_request"]])
    check(S, "Pinned-main control: pull-request runs", 40, d["Control-only, pinned-main"]["events"].get("pull_request", 0))
    pr, wr = "  of which from pull_request", "Has recorded runs of such a workflow"
    row = {n: d[n]["row"] for n in cols}
    p1 = fisher_two_sided(row["Target-only"][pr], row["Target-only"][wr], row["Control-only"][pr], row["Control-only"][wr])
    p2 = fisher_two_sided(row["Target-only, single-trust"][pr], row["Target-only, single-trust"][wr],
                          row["Control-only, single-trust"][pr], row["Control-only, single-trust"][wr])
    check(S, "Fisher p, pull-request success, target vs control", 0.016, round(p1, 3), tol=0.0005)
    check(S, "Fisher p, same, single-trust", 0.016, round(p2, 3), tol=0.0005)


# ------------------------------------------------------------------ RQ3
def rq3_numbers():
    D = DATA / "rq3"
    coded = {r["key"]: r for r in read_csv(DATA / "coded_v3.csv") if r["kept"] == "True"}
    scanned = {r["key"] for r in read_csv(D / "scanned.csv")}
    hit = defaultdict(lambda: defaultdict(set))
    trust_ids = defaultdict(Counter)
    for f in read_csv(D / "findings.csv"):
        rule, key, tool = f["rule"], f["key"], f["tool"]
        if key not in coded or RQ3.NOT_AWS_RE.search(rule):
            continue
        is_trust = bool(RQ3.TRUST_RE.search(rule))
        if is_trust:
            hit[tool]["trust"].add(key); trust_ids[tool][f["check_id"]] += 1
        if is_trust or RQ3.IAM_RULE_RE.search(rule):
            hit[tool]["perm"].add(key)
    V = DATA / "validation"
    kk = {r["item_id"]: r["key"] for r in read_csv(V / "sample.csv")}
    gold = {kk[r["item_id"]]: (r["gold_trust"], r["gold_breadth"]) for r in read_csv(V / "reference_labels.csv")}
    sets = {"Reference S2 with P3a": {k for k, v in gold.items() if v == ("S2", "P3a")},
            "Reference S2 with P3b": {k for k, v in gold.items() if v == ("S2", "P3b")},
            "Classifier S2, any breadth": {k for k, r in coded.items() if r["trust_v3"] == "S2"},
            "Classifier S3r or S4, any breadth": {k for k, r in coded.items() if r["trust_v3"] in ("S3r", "S4")}}
    S = "RQ3 scanners (Section 4.6; Table 8)"
    check(S, "Scanned files; CDK TypeScript files not scanned", [630, 176],
          [len(scanned), sum(1 for k, r in coded.items() if k not in scanned and r["path"].lower().endswith(".ts"))])
    tools = ["Checkov", "Trivy", "KICS"]
    exp = {"Reference S2 with P3a": (37, 28, [0, 18, 0, 1, 0, 7]),
           "Reference S2 with P3b": (58, 49, [2, 33, 0, 5, 0, 30])}
    L = ["# RQ3: scanner recall", "", "| Set | Files | Scannable | " +
         " | ".join(f"{t} trust | {t} permissions" for t in tools) + " |", "|---|---|---|" + "---|---|" * 3]
    for label, s in sets.items():
        sc = s & scanned
        vals = [len(sc & hit[t][lv]) for t in tools for lv in ("trust", "perm")]
        L.append(f"| {label} | {len(s)} | {len(sc)} | " + " | ".join(f"{v}/{len(sc)}" for v in vals) + " |")
        if label in exp:
            n, nsc, paper = exp[label]
            check(S, f"Table 8 '{label}': files, scannable", [n, nsc], [len(s), len(sc)])
            check(S, f"Table 8 '{label}': trust/permission files per tool", paper, vals)
    ref_a = sets["Reference S2 with P3a"]
    ref_b = sets["Reference S2 with P3b"]
    ext = lambda k: coded[k]["path"].rsplit(".", 1)[-1].lower()
    check(S, "CDK TypeScript files among reference S2xP3a and S2xP3b", [9, 9],
          [sum(ext(k) == "ts" for k in ref_a), sum(ext(k) == "ts" for k in ref_b)])
    check(S, "CloudFormation files among the 28 scannable S2xP3a", 11,
          sum(ext(k) in ("yaml", "yml", "json") for k in ref_a & scanned))
    by_check = defaultdict(set)
    for f in read_csv(D / "findings.csv"):
        if f["key"] in ref_a and not RQ3.NOT_AWS_RE.search(f["rule"]) and RQ3.IAM_RULE_RE.search(f["rule"]):
            by_check[(f["tool"], f["check_id"], f["rule"])].add(f["key"])
    check(S, "CKV_AWS_274 (AdministratorAccess) files among the 28", 14,
          max([len(v) for (t, c, _), v in by_check.items() if t == "Checkov" and c == "CKV_AWS_274"] or [0]))
    check(S, "Trivy permission findings on S2xP3a all from the PassRole check", True,
          all("pass role" in r.lower() for (t, _, r) in by_check if t == "Trivy") and any(t == "Trivy" for (t, _, _) in by_check))
    check(S, "KICS permission findings on S2xP3a all escalation or full-privilege queries", True,
          all(re.search(r"privilege escalation|full privileges|full permissions|exfiltration", r, re.I)
              for (t, _, r) in by_check if t == "KICS"))
    s2 = sets["Classifier S2, any breadth"] & scanned
    s34 = sets["Classifier S3r or S4, any breadth"] & scanned
    check(S, "Checkov trust findings on classifier S2 files", "10/230", f"{len(s2 & hit['Checkov']['trust'])}/{len(s2)}")
    check(S, "Checkov trust findings on classifier S3r/S4 files", "2/177", f"{len(s34 & hit['Checkov']['trust'])}/{len(s34)}")
    check(S, "Checkov OIDC findings by check", {"CKV_AWS_393": 7, "CKV_AWS_358": 6}, dict(trust_ids["Checkov"]))
    check(S, "Trivy and KICS OIDC findings", [0, 0], [sum(trust_ids["Trivy"].values()), sum(trust_ids["KICS"].values())])
    (RES / "rq3").mkdir(parents=True, exist_ok=True)
    (RES / "rq3" / "rq3_recall.md").write_text("\n".join(L) + "\n")


def main():
    RES.mkdir(exist_ok=True)
    for fn in (classifier_numbers, validation_numbers, rq2_numbers, rq3_numbers):
        try:
            fn()
        except FileNotFoundError as e:
            checks.append((fn.__name__, f"input missing: {e.filename}", "", "", False))
    L = ["# Paper numbers recomputed from the released data", "",
         "| Section | Number | Paper | Recomputed | Result |", "|---|---|---|---|---|"]
    for sec, label, paper, got, ok in checks:
        L.append(f"| {sec} | {label} | {paper} | {got} | {'PASS' if ok else 'FAIL'} |")
    n_ok = sum(c[4] for c in checks)
    L += ["", f"{n_ok} of {len(checks)} numbers match the manuscript."]
    (RES / "CHECK.md").write_text("\n".join(L) + "\n")
    for sec, label, paper, got, ok in checks:
        if not ok:
            print(f"FAIL  {label}: paper {paper}, recomputed {got}")
    print(f"{n_ok} of {len(checks)} numbers match the manuscript. Details: results/CHECK.md")
    sys.exit(0 if n_ok == len(checks) else 1)


if __name__ == "__main__":
    main()
