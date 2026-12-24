#!/usr/bin/env python
"""Structural validation of verdict-relation fixtures.

This does NOT implement the relation rules. It checks that a fixture file carries
what a checker would need, and it refuses to certify anything beyond that.

The outcome vocabulary is read from the fixture file itself (`outcome_vocabulary`),
not hard-coded here: a validator with its own private vocabulary would disagree
with the data it is supposed to check, which is how a green check starts lying.
"""
import json
import sys

REQUIRED_CASE = {"id", "rule", "records", "asserted", "evaluation_time", "expect"}
REQUIRED_RECORD = {"digest", "kind", "assertion_time"}
ABSENT_OK = {"EMPTY"}  # a case may state that there is no relation to assert


def check(path):
    d = json.load(open(path, encoding="utf-8"))
    vocab = set(d.get("outcome_vocabulary") or [])
    cases = d.get("cases") or []
    problems = []
    seen = set()
    if not vocab:
        problems.append("file declares no outcome_vocabulary")
    for i, c in enumerate(cases):
        tag = c.get("id") or f"#{i}"
        miss = REQUIRED_CASE - set(c)
        if miss:
            problems.append(f"{tag}: missing {sorted(miss)}")
        if vocab and c.get("expect") not in vocab:
            problems.append(f"{tag}: expect {c.get('expect')!r} not in declared vocabulary")
        if tag in seen:
            problems.append(f"{tag}: duplicate id")
        seen.add(tag)
        for r in c.get("records") or []:
            miss = REQUIRED_RECORD - set(r)
            if miss:
                problems.append(f"{tag}: record missing {sorted(miss)}")
            dg = r.get("digest", "")
            if not (dg.startswith("sha256:") and len(dg) == 71):
                problems.append(f"{tag}: malformed digest {dg[:24]!r}")
        a = c.get("asserted") or {}
        if tag not in ABSENT_OK and (not a.get("type") or not a.get("target")):
            problems.append(f"{tag}: asserted relation lacks type or target")
    if d.get("case_count") != len(cases):
        problems.append(f"case_count {d.get('case_count')} != {len(cases)}")
    return cases, problems


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "vectors.json"
    cases, problems = check(path)
    for p in problems:
        print("FAIL", p)
    print(f"{len(cases)} cases, {len(problems)} problems")
    print("STRUCTURE=PASS" if not problems else "STRUCTURE=FAIL")
    print("does_not_show: 规则实现是否正确 / 任何实现是否与这些期望一致")
    sys.exit(0 if not problems else 1)
