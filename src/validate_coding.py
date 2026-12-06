"""
Score the two-coder validation (codebook v3). Python 3.9+, standard library only.

STAGE 1 - after both coders finish, before anyone sees the classifier's codes:
    python3 src/validate_coding.py stage1 \
        --keys data/coder2/private/keys.csv \
        --a data/coder2/labels/labels_A.csv \
        --b data/coder2/labels/labels_B.csv \
        --out data/coder2/results
  Writes results/stage1_report.md (agreement between the coders) and
  results/adjudication.csv.
  It does NOT compare anyone with the classifier.

ADJUDICATE - both coders meet, open coding_sheet.html, and fill gold_trust /
  gold_breadth for every row marked "disagree" in adjudication.csv. Rows where
  the coders agreed are already filled and are not changed.

STAGE 2 - after adjudication.csv is complete (the gold standard):
    python3 src/validate_coding.py stage2 \
        --keys data/coder2/private/keys.csv \
        --gold data/coder2/results/adjudication.csv \
        --coded data/coded_v3.csv \
        --out data/coder2/results
  Writes results/stage2_report.md and results/estimates.csv: the classifier
  against the gold standard, the precision of the headline cell, and the
  corrected prevalence with a stratified bootstrap interval.

The reports carry item IDs and codes only, no repository names, so they can
be shared.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

TRUST = ["S0", "S1", "S2", "S3p", "S3r", "S4", "U1", "U3"]
BREADTH = ["P0", "P1", "P2", "PCDK", "P3b", "P3a", "PU2", "N/A"]
GRADED_T = {"S0", "S1", "S2", "S3p", "S3r", "S4"}
GRADED_B = {"P0", "P1", "P2", "PCDK", "P3b", "P3a"}
REPS = 2000
SEED = 20261130


def c2_trust(c):
    return "S3" if c in ("S3p", "S3r") else c


def c2_breadth(c):
    return "P3" if c in ("P3a", "P3b", "PCDK") else c


TRUST2 = ["S0", "S1", "S2", "S3", "S4", "U1", "U3"]
BREADTH2 = ["P0", "P1", "P2", "P3", "PU2", "N/A"]


# ------------------------------------------------------------------ helpers
def read_csv(p):
    with open(p, newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def kappa(pairs):
    n = len(pairs)
    if n == 0:
        return float("nan"), float("nan")
    po = sum(a == b for a, b in pairs) / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    k = (po - pe) / (1 - pe) if pe < 1 else 1.0
    return k, po


def kappa_ci(pairs, seed=SEED):
    rng = random.Random(seed)
    ks = []
    for _ in range(REPS):
        s = [pairs[rng.randrange(len(pairs))] for _ in pairs]
        k, _ = kappa(s)
        if k == k:
            ks.append(k)
    ks.sort()
    return ks[int(0.025 * len(ks))], ks[int(0.975 * len(ks)) - 1]


def fmt_k(pairs, label):
    k, po = kappa(pairs)
    lo, hi = kappa_ci(pairs)
    return f"| {label} | {len(pairs)} | {po:.2f} | {k:.2f} | {lo:.2f} to {hi:.2f} |"


def confusion(pairs, cats, row_name, col_name):
    cats = [c for c in cats if any(c in p for p in pairs)]
    cm = Counter(pairs)
    out = [f"| {row_name} \\ {col_name} | " + " | ".join(cats) + " |",
           "|---|" + "---|" * len(cats)]
    for r in cats:
        out.append(f"| **{r}** | " + " | ".join(str(cm[(r, c)] or "") for c in cats) + " |")
    return "\n".join(out)


def load_labels(p, who):
    rows = read_csv(p)
    lab = {}
    for r in rows:
        t, b = (r.get("trust") or "").strip(), (r.get("breadth") or "").strip()
        lab[r["item_id"]] = {"trust": t, "breadth": b, "conf": r.get("confidence", ""),
                             "note": r.get("note", ""), "tline": r.get("trust_line", ""),
                             "bline": r.get("breadth_line", "")}
    return lab


def check_labels(lab, ids, who):
    problems = []
    for i in ids:
        x = lab.get(i)
        if not x or not x["trust"] or not x["breadth"]:
            problems.append(f"{i}: not coded")
            continue
        if x["trust"] not in TRUST:
            problems.append(f"{i}: unknown trust code {x['trust']!r}")
        if x["breadth"] not in BREADTH:
            problems.append(f"{i}: unknown breadth code {x['breadth']!r}")
        if (x["trust"] == "U3") != (x["breadth"] == "N/A"):
            problems.append(f"{i}: U3 must go with N/A, and N/A only with U3")
    if problems:
        print(f"\nCoder {who}: {len(problems)} problems. Fix them in the coding sheet, export again, rerun.")
        for p in problems[:40]:
            print("   " + p)
        sys.exit(1)


def is_head(t, b):
    return t == "S2" and b == "P3a"


# ------------------------------------------------------------------ stage 1
def stage1(a):
    keys = read_csv(a.keys)
    ids = [k["item_id"] for k in keys]
    A, B = load_labels(a.a, "A"), load_labels(a.b, "B")
    check_labels(A, ids, "A")
    check_labels(B, ids, "B")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    tp = [(A[i]["trust"], B[i]["trust"]) for i in ids]
    bp = [(A[i]["breadth"], B[i]["breadth"]) for i in ids]
    both_graded = [i for i in ids if A[i]["trust"] != "U3" and B[i]["trust"] != "U3"]
    bpg = [(A[i]["breadth"], B[i]["breadth"]) for i in both_graded]
    hp = [(is_head(A[i]["trust"], A[i]["breadth"]), is_head(B[i]["trust"], B[i]["breadth"])) for i in ids]

    L = ["# Stage 1: agreement between the two coders", "",
         f"Items: {len(ids)}. Bootstrap: {REPS} resamples of items, seed {SEED}.", "",
         "Kappa here is computed on the stratified sample as drawn, unweighted.", "",
         "## Inter-coder agreement (coder A vs coder B)", "",
         "| Measure | n | Agreement | Cohen's kappa | 95% CI |", "|---|---|---|---|---|",
         fmt_k(tp, "Trust, v3 codes"),
         fmt_k([(c2_trust(x), c2_trust(y)) for x, y in tp], "Trust, v2 codes (S3p+S3r = S3)"),
         fmt_k(bp, "Breadth, v3 codes, all items"),
         fmt_k(bpg, "Breadth, v3 codes, items neither coder marked U3"),
         fmt_k([(c2_breadth(x), c2_breadth(y)) for x, y in bpg], "Breadth, v2 codes (P3a+P3b+PCDK = P3), same items"),
         fmt_k(hp, "Headline cell S2 x P3a (yes/no)"),
         ""]

    unsure = Counter()
    for who, lab in (("A", A), ("B", B)):
        unsure[who] = sum(lab[i]["conf"] == "unsure" for i in ids)
    L += [f"Items marked unsure: coder A {unsure['A']}, coder B {unsure['B']}.", ""]

    L += ["## Confusion matrices (rows coder A, columns coder B)", "",
          confusion(tp, TRUST, "A", "B"), "", confusion(bp, BREADTH, "A", "B"), ""]

    dis = [i for i in ids if A[i]["trust"] != B[i]["trust"] or A[i]["breadth"] != B[i]["breadth"]]
    L += [f"## Adjudication", "", f"{len(dis)} of {len(ids)} items need adjudication "
          f"(trust {sum(x != y for x, y in tp)}, breadth {sum(x != y for x, y in bp)}).",
          "Fill gold_trust and gold_breadth for rows marked disagree in adjudication.csv.", ""]

    (out / "stage1_report.md").write_text("\n".join(L))
    path = {k["item_id"]: k.get("path", "") for k in keys}
    cols = ["item_id", "path", "status", "A_trust", "B_trust", "A_breadth", "B_breadth",
            "A_note", "B_note", "gold_trust", "gold_breadth", "adjudication_note"]
    with (out / "adjudication.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for i in sorted(ids, key=lambda x: (x not in dis, x)):
            agree = i not in dis
            w.writerow({"item_id": i, "path": path[i], "status": "agree" if agree else "disagree",
                        "A_trust": A[i]["trust"], "B_trust": B[i]["trust"],
                        "A_breadth": A[i]["breadth"], "B_breadth": B[i]["breadth"],
                        "A_note": A[i]["note"], "B_note": B[i]["note"],
                        "gold_trust": A[i]["trust"] if agree else "",
                        "gold_breadth": A[i]["breadth"] if agree else "",
                        "adjudication_note": ""})
    print((out / "stage1_report.md").read_text())
    print(f"\nwrote {out / 'stage1_report.md'} and {out / 'adjudication.csv'}")


# ------------------------------------------------------------------ stage 2
def estimate(strata, targets, rng=None):
    """Joint cell-level estimator. strata: {name: (N, [ (t,b), ... ] )}.
    Returns {target: estimated count} plus 'graded'."""
    est = defaultdict(float)
    for name, (N, items) in strata.items():
        if rng is not None and len(items) < N:
            items = [items[rng.randrange(len(items))] for _ in items]
        n = len(items)
        if n == 0:
            continue
        for tname, f in targets.items():
            est[tname] += N * sum(f(t, b) for t, b in items) / n
    return est


TARGETS = {
    "graded": lambda t, b: t in GRADED_T and b in GRADED_B,
    "S2xP3a": lambda t, b: t == "S2" and b == "P3a",
    "S2xP3b": lambda t, b: t == "S2" and b == "P3b",
    "S2xPCDK": lambda t, b: t == "S2" and b == "PCDK",
    "S2xP3any": lambda t, b: t == "S2" and b in ("P3a", "P3b", "PCDK"),
    "S0S1 (share of ALL kept files)": lambda t, b: t in ("S0", "S1"),
    "S3pxP3a": lambda t, b: t == "S3p" and b == "P3a",
}


def stage2(a):
    keys = read_csv(a.keys)
    gold_rows = read_csv(a.gold)
    gold = {r["item_id"]: {"trust": r["gold_trust"].strip(), "breadth": r["gold_breadth"].strip()}
            for r in gold_rows}
    ids = [k["item_id"] for k in keys]
    check_labels(gold, ids, "gold")
    digest = hashlib.sha256(Path(a.gold).read_bytes()).hexdigest()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    kk = {k["item_id"]: k for k in keys}
    tp = [(kk[i]["clf_trust_v3"], gold[i]["trust"]) for i in ids]
    bp = [(kk[i]["clf_breadth_v3"] or "N/A", gold[i]["breadth"]) for i in ids]
    g_ids = [i for i in ids if gold[i]["trust"] != "U3"]
    bpg = [(kk[i]["clf_breadth_v3"], gold[i]["breadth"]) for i in g_ids]
    hp = [(is_head(kk[i]["clf_trust_v3"], kk[i]["clf_breadth_v3"]),
           is_head(gold[i]["trust"], gold[i]["breadth"])) for i in ids]

    L = ["# Stage 2: classifier against the adjudicated gold standard", "",
         f"Gold file SHA-256: `{digest}` (record this; it fixes the gold standard).", "",
         "| Measure | n | Agreement | Cohen's kappa | 95% CI |", "|---|---|---|---|---|",
         fmt_k(tp, "Trust, v3 codes"),
         fmt_k([(c2_trust(x), c2_trust(y)) for x, y in tp], "Trust, v2 codes"),
         fmt_k(bpg, "Breadth, v3 codes, gold trust not U3"),
         fmt_k([(c2_breadth(x), c2_breadth(y)) for x, y in bpg], "Breadth, v2 codes, same items"),
         fmt_k(hp, "Headline cell S2 x P3a (yes/no)"), ""]
    if a.b:
        B = load_labels(a.b, "B")
        check_labels(B, ids, "B")
        L += ["## Independent check: classifier against coder B alone", "",
              "Coder B never saw the classifier's output, so this row does not depend on coder A or on adjudication.", "",
              "| Measure | n | Agreement | Cohen's kappa | 95% CI |", "|---|---|---|---|---|",
              fmt_k([(kk[i]["clf_trust_v3"], B[i]["trust"]) for i in ids], "Trust, v3 codes"),
              fmt_k([(kk[i]["clf_breadth_v3"], B[i]["breadth"]) for i in ids if B[i]["trust"] != "U3"],
                    "Breadth, v3 codes, coder B trust not U3"),
              fmt_k([(is_head(kk[i]["clf_trust_v3"], kk[i]["clf_breadth_v3"]),
                      is_head(B[i]["trust"], B[i]["breadth"])) for i in ids], "Headline cell S2 x P3a (yes/no)"),
              ""]
    L += ["## Confusion matrices (rows classifier, columns gold)", "",
         confusion(tp, TRUST, "classifier", "gold"), "",
         confusion(bp, BREADTH, "classifier", "gold"), ""]

    # Precision of each census stratum: a direct count, no sampling error.
    L += ["## Census strata: how many of the classifier's files are truly in the cell", "",
          "| Classifier cell | Files (all checked) | Gold agrees | Precision |", "|---|---|---|---|"]
    by_stratum = defaultdict(list)
    for i in ids:
        by_stratum[kk[i]["stratum"]].append(i)
    for s, cell in (("S2xP3a", ("S2", "P3a")), ("S2xP3b", ("S2", "P3b")), ("S2xPCDK", ("S2", "PCDK"))):
        its = by_stratum.get(s, [])
        ok = sum((gold[i]["trust"], gold[i]["breadth"]) == cell for i in its)
        if its:
            L.append(f"| S2 x {cell[1]} | {len(its)} | {ok} | {ok/len(its):.2f} |")
    L.append("")

    # Where do the gold S2 x P3a files come from?
    src = Counter(kk[i]["stratum"] for i in ids if is_head(gold[i]["trust"], gold[i]["breadth"]))
    L += ["Gold S2 x P3a files found in each sampling stratum (sample counts): " +
          ", ".join(f"{s} {n}" for s, n in src.most_common()), ""]

    # Joint cell-level correction.
    coded = [r for r in read_csv(a.coded) if r["kept"] == "True"]
    total = len(coded)
    strata = {}
    design = Counter(k["stratum"] for k in keys)
    for s in design:
        N = int(next(k["stratum_N"] for k in keys if k["stratum"] == s))
        strata[s] = (N, [(gold[i]["trust"], gold[i]["breadth"]) for i in by_stratum[s]])
    if sum(N for N, _ in strata.values()) != total:
        print(f"STOP: strata sum to {sum(N for N, _ in strata.values())}, kept files = {total}")
        sys.exit(1)

    raw = Counter()
    for r in coded:
        t, b = r["trust_v3"], r["breadth_v3"]
        for name, f in TARGETS.items():
            raw[name] += f(t, b)
    point = estimate(strata, TARGETS)
    rng = random.Random(SEED)
    boots = defaultdict(list)
    for _ in range(REPS):
        e = estimate(strata, TARGETS, rng)
        for name in TARGETS:
            if name != "graded":
                d = total if name.startswith("S0S1") else e["graded"]
                boots[name].append(e[name] / d if d else float("nan"))
        boots["graded_count"].append(e["graded"])

    def ci(v):
        v = sorted(x for x in v if x == x)
        return v[int(0.025 * len(v))], v[int(0.975 * len(v)) - 1]

    L += ["## Prevalence among files with both axes graded", "",
          "Corrected estimate = sum over sampling strata of N_h x (gold share in stratum h). "
          f"Census strata are fixed; other strata are resampled within themselves ({REPS} times). "
          f"Kept files: {total}.", "",
          "| Cell | Classifier raw | Raw share | Corrected count | Corrected share | 95% CI |",
          "|---|---|---|---|---|---|"]
    rows_out = []
    g_lo, g_hi = ci(boots["graded_count"])
    L.append(f"| Both axes graded (denominator) | {raw['graded']} | | {point['graded']:.1f} | | "
             f"{g_lo:.0f} to {g_hi:.0f} files |")
    for name in TARGETS:
        if name == "graded":
            continue
        all_kept = name.startswith("S0S1")
        rs = raw[name] / (total if all_kept else raw["graded"])
        cs = point[name] / (total if all_kept else point["graded"])
        lo, hi = ci(boots[name])
        L.append(f"| {name} | {raw[name]} | {rs:.1%} | {point[name]:.1f} | {cs:.1%} | {lo:.1%} to {hi:.1%} |")
        rows_out.append({"cell": name, "raw_count": raw[name], "raw_denominator": total if all_kept else raw["graded"],
                         "raw_share": round(rs, 4), "corrected_count": round(point[name], 2),
                         "corrected_denominator": total if all_kept else round(point["graded"], 2),
                         "corrected_share": round(cs, 4), "ci_low": round(lo, 4), "ci_high": round(hi, 4)})
    L.append("")

    (out / "stage2_report.md").write_text("\n".join(L))
    with (out / "estimates.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows_out[0].keys()))
        w.writeheader(); w.writerows(rows_out)
    print((out / "stage2_report.md").read_text())
    print(f"\nwrote {out / 'stage2_report.md'} and {out / 'estimates.csv'}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="stage", required=True)
    s1 = sub.add_parser("stage1")
    s1.add_argument("--keys", required=True); s1.add_argument("--a", required=True)
    s1.add_argument("--b", required=True); s1.add_argument("--out", required=True)
    s2 = sub.add_parser("stage2")
    s2.add_argument("--keys", required=True); s2.add_argument("--gold", required=True)
    s2.add_argument("--coded", required=True); s2.add_argument("--out", required=True)
    s2.add_argument("--b", help="coder B's labels file, for the independent check")
    a = ap.parse_args()
    stage1(a) if a.stage == "stage1" else stage2(a)
