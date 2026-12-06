"""
Codebook v3 grades for every kept file, written next to the v2 grades.

v3 changes two things and nothing else:
  trust   S3 splits into S3p (pull_request subject) and S3r (literal branch/tag).
  breadth P3 splits into P3a (administrator-level), P3b (escalation path) and
          PCDK (only reaches admin by assuming the CDK bootstrap roles).

The v3 breadth grade reuses permissions.py unchanged except for the grade
labels: the module is patched so that every place that returned "P3" returns
one of the three sub-codes. Because nothing else changes, collapsing v3 back
to v2 (S3p/S3r -> S3; P3a/P3b/PCDK -> P3) must reproduce coded_resolved.csv
exactly. The script checks that and stops if any row differs.

Run from the project folder:
    python3 src/classify_v3.py --data data
Writes data/coded_v3.csv. Needs no network and no token.
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import permissions as P  # noqa: E402
import resolve_permissions as R  # noqa: E402

# ---------------------------------------------------------------- v3 breadth
V3_ORDER = ["P0", "P1", "P2", "PCDK", "P3b", "P3a"]
P._ORDER = V3_ORDER
P._MANAGED = {
    "administratoraccess": "P3a",
    "poweruseraccess": "P3a",       # every service except IAM and Organizations
    "iamfullaccess": "P3b",
    "readonlyaccess": "P2",
    "databaseadministrator": "P3b",  # job-function policy; includes iam:PassRole
    "systemadministrator": "P3b",    # job-function policy; includes iam:PassRole
}

_v2_grade_actions = P.grade_actions


def grade_actions_v3(actions, resources, not_action: bool = False):
    acts = [a for a in actions if isinstance(a, str) and a]
    acts = [a for a in acts if a.split(":", 1)[-1].lower() not in P._TRUST_ACTIONS]
    res = [r for r in resources if isinstance(r, str)]
    wild = any(P._broad_resource(r) for r in res)

    chain = None
    if any(a.lower() == "sts:assumerole" for a in acts):
        if wild or any(r.endswith(":role/*") for r in res):
            chain = "P3b"
        elif any(P._CDK_BOOTSTRAP_ROLE.search(r) for r in res):
            chain = "PCDK"

    if not_action:
        return P._broadest([chain, "P3a" if wild else "P2"])
    if not acts:
        return chain

    rest = None
    if "*" in acts or any(a.lower() == "*:*" for a in acts):
        rest = "P3a"
    elif any(a.lower() in ("iam:*", "sts:*") for a in acts):
        rest = "P3b"
    elif any(a.lower().startswith("iam:") and P._is_write(a) for a in acts):
        rest = "P3b"
    else:
        # Role chaining is graded above; grade the remaining actions with v2.
        others = [a for a in acts if chain is None or a.lower() != "sts:assumerole"]
        rest = _v2_grade_actions(others, resources, not_action) if others else None
        if rest == "P3":  # cannot happen after the checks above; keep it visible
            rest = "P3b"
    return P._broadest([chain, rest])


def _grant_grade_v3(kind: str) -> str:
    return "P3b" if "passrole" in kind.lower() else _v2_grant(kind)


_v2_grant = P._grant_grade
P.grade_actions = grade_actions_v3
P._grant_grade = _grant_grade_v3
R._broadest = P._broadest  # resolve_permissions imported the function object

# ------------------------------------------------------------------ v3 trust
TRUST_ORDER_LOOSE_FIRST = ["S0", "S1", "S2", "S3p", "S3r", "S4"]


def trust_v3(row) -> str:
    rung = row["rung"]
    if rung != "S3":
        return rung
    pats = [p.strip() for p in row["sub_patterns"].split("|")]
    return "S3p" if any(p.endswith(":pull_request") for p in pats) else "S3r"


def collapse_trust(c: str) -> str:
    return "S3" if c in ("S3p", "S3r") else c


def collapse_breadth(c: str) -> str:
    return "P3" if c in ("P3a", "P3b", "PCDK") else c


def _blob(data: Path, key: str):
    for p in (data / "blobs").glob(f"{key}.*"):
        return p
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    a = ap.parse_args()
    data = Path(a.data)
    rows = list(csv.DictReader((data / "coded_resolved.csv").open()))
    cache = data / "repo_cache"

    out, bad = [], []
    for r in rows:
        r = dict(r)
        r["trust_v3"] = trust_v3(r)
        b3, ev3 = r["perm_breadth_final"], r["perm_evidence_final"]
        if r["kept"] == "True" and r["rung"] not in ("PARSE_ERROR", "TIMEOUT"):
            blob = _blob(data, r["key"])
            if blob is not None:
                text = blob.read_text(encoding="utf-8-sig", errors="replace")
                suffix = Path(r["path"]).suffix or blob.suffix
                b3, ev3 = P.classify_permissions(text, suffix)
                if r["perm_source"] == "cross-file":
                    cached = cache / (r["repo"].replace("/", "__") + ".txt")
                    repo_text = cached.read_text(errors="replace") if cached.exists() else ""
                    best, evs = None, []
                    for rn, na in R.roles_for_trust_file(text, r["path"], repo_text):
                        g, e = P.resolve_role_breadth(repo_text or text, rn, na)
                        if g and (best is None or P._broadest([best, g]) == g):
                            best, evs = g, e
                    if best:
                        b3, ev3 = best, "; ".join(evs[:6])
            if collapse_breadth(b3) != r["perm_breadth_final"]:
                bad.append((r["key"], r["perm_breadth_final"], b3))
        r["breadth_v3"] = b3
        r["breadth_v3_evidence"] = ev3
        out.append(r)

    if bad:
        print(f"STOP: {len(bad)} kept rows do not collapse back to their v2 grade:")
        for k, v2, v3 in bad[:20]:
            print(f"   {k}  v2={v2}  v3={v3}")
        sys.exit(1)

    target = data / "coded_v3.csv"
    with target.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out[0].keys()))
        w.writeheader()
        w.writerows(out)

    kept = [r for r in out if r["kept"] == "True"]
    print(f"{len(kept)} kept files; every v3 grade collapses to its v2 grade.")
    print("trust v3:  ", dict(Counter(r["trust_v3"] for r in kept)))
    print("breadth v3:", dict(Counter(r["breadth_v3"] for r in kept)))
    s2 = Counter(r["breadth_v3"] for r in kept if r["trust_v3"] == "S2")
    print("S2 breadth:", dict(s2))
    print(f"wrote {target}")


if __name__ == "__main__":
    main()
