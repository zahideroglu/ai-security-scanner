#!/usr/bin/env python3
"""Score an AppSec Hunter SARIF export against a ground-truth list.

Usage:
    python3 benchmark/score.py findings.sarif benchmark/juice-shop/ground-truth.json [--json]

Export the findings from the Findings tab as SARIF. Each finding counts for at most one ground-truth
entry: the first entry whose path pattern matches the finding URL and one of whose keywords appears
in the finding text. The script prints the scorecard rows used in docs/benchmark.md.
Standard library only.
"""
import json
import re
import sys
from urllib.parse import urlparse

HIGH = {"critical", "high"}


def load_findings(sarif_path):
    with open(sarif_path, encoding="utf-8") as fh:
        sarif = json.load(fh)
    out = []
    for run in sarif.get("runs", []):
        for res in run.get("results", []):
            url = ""
            for loc in res.get("locations", []):
                url = loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "") or url
            props = res.get("properties", {})
            out.append({
                "rule": res.get("ruleId", ""),
                "text": (res.get("message", {}).get("text", "") or "") + " " + res.get("ruleId", ""),
                "path": urlparse(url).path or url,
                "url": url,
                "severity": str(props.get("severity", "")).strip().lower(),
            })
    return out


def match(finding, entry):
    if not re.search(entry["path"], finding["path"]):
        return False
    text = finding["text"].lower()
    return any(k.lower() in text for k in entry.get("keywords", []))


def score(findings, truth):
    entries = truth["entries"]
    found = {}          # entry id -> first matching finding
    unmatched = []
    for f in findings:
        hit = None
        for e in entries:
            if match(f, e):
                hit = e
                break
        if hit is None:
            unmatched.append(f)
        else:
            found.setdefault(hit["id"], f)
    tp = len(findings) - len(unmatched)
    sev_ok = sum(1 for eid, f in found.items()
                 if f["severity"] in [s.lower() for s in next(e for e in entries if e["id"] == eid)["severity"]])
    fabricated = [f for f in unmatched if f["severity"] in HIGH]
    return {
        "findings": len(findings),
        "recall": len(found) / len(entries) if entries else 0.0,
        "found": sorted(found),
        "missed": sorted(e["id"] for e in entries if e["id"] not in found),
        "precision": tp / len(findings) if findings else 0.0,
        "severity_accuracy": sev_ok / len(found) if found else 0.0,
        "fabricated_critical": len(fabricated),
        "unmatched": [{"url": f["url"], "severity": f["severity"], "rule": f["rule"]} for f in unmatched],
    }


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    result = score(load_findings(argv[1]), json.load(open(argv[2], encoding="utf-8")))
    if "--json" in argv:
        print(json.dumps(result, indent=2))
        return 0
    print("Findings:            %d" % result["findings"])
    print("Recall:              %.0f%%  (%d found)" % (100 * result["recall"], len(result["found"])))
    print("Precision:           %.0f%%  (unmatched findings count as false positives; review them)"
          % (100 * result["precision"]))
    print("Severity accuracy:   %.0f%%" % (100 * result["severity_accuracy"]))
    print("Fabricated critical: %d  (unmatched Critical/High; the gate is 0)" % result["fabricated_critical"])
    print("Missed:              %s" % (", ".join(result["missed"]) or "none"))
    for u in result["unmatched"]:
        print("  unmatched: [%s] %s %s" % (u["severity"], u["rule"], u["url"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
