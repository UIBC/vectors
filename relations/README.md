# relations/ — fixtures for the verdict-relation layer

These seventeen cases are the relation-layer fixtures referenced by
`draft-zhao-verdict-relations` (individual IETF draft; revision -05 passed the
Datatracker submission checks on 2026-12-24). They are **fixtures, not a
conformance claim**: they say what a checker is expected to answer, and they say
nothing about whether such a checker exists here.

## What is here

| file | what it is | what it is not |
|---|---|---|
| `vectors.json` | 17 cases tagged `R1`–`R8`, `NOBASIS`, `EMPTY`; each carries the records it references, the asserted relation, the evaluation time and the expected outcome | not a normative source; the rules live in the draft's §5 |
| `validate_fixtures.py` | structural validator: id, rule, records, asserted relation (absent only for `EMPTY`), evaluation time, an outcome from the vocabulary **declared in the file**, well-formed digests | not a relation engine; it does not decide R1–R8 |

Outcome vocabulary, as declared by `vectors.json` itself:

`ACCEPT`, `ACCEPT_WITH_FINDING`, `REJECT_WITH_REASON`, `NOT_EVALUABLE`.

The validator reads that list from the file rather than hard-coding one, because a
validator with a private vocabulary silently disagrees with the data it is meant
to check — which is how a green check starts lying. The mapping from the six-value
LGD verdict vocabulary to these outcomes is deliberately **not** asserted here.

## What is deliberately missing

- No reference runner for R1–R8 ships in this directory. Writing one is the next
  step, and it should ship with a negative control that fails.
- These files are not registered in `FIXTURES.sha256`, `COVERAGE.md` or CI. A
  maintainer decision on where relation fixtures belong is requested in the pull
  request; until that lands, treat this directory as a proposal that happens to be
  runnable by hand.
- Nothing here has been run by anyone outside the author's machine. No
  independent-run record exists for these cases, and no result from them should be
  cited as if one did.

## Running the structural check

```
python relations/validate_fixtures.py relations/vectors.json
```

Exit code 0 means every case is structurally complete. It does not mean the cases
are right, and it does not mean any implementation agrees with them.
