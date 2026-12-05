# ProofPath output record (for the UI)

The record for one finding is `Verdict` in `code/src/proofpath/models.py`. It is served as `verdict` in
`GET /api/findings/{id}` (the detail view). It is also what `scripts/batch_run.py` writes, as a list of these records.
These field names are stable. A new field is only ever added, never renamed or removed. Every field below
is present on every record; a list can be empty.

## Decision

| Field | Type | Meaning |
|---|---|---|
| `finding_id` | string | The finding's id (`CASE-001`, `BENCH-042`, ...) |
| `label` | `LIKELY_FALSE_POSITIVE` \| `NEEDS_MANUAL_REVIEW` \| `LIKELY_VALID` | The recommendation. Colours are green, amber and red. Organisers' spellings: `NEEDS_MORE_EVIDENCE`, `LIKELY_VALID_DEFECT` |
| `why` | string | One plain sentence explaining the label |
| `what_would_change` | string | One sentence naming the single fact that would flip it, with the score change |
| `proof` | string | "All N paths pass G", the unguarded trace, or the named gap |
| `guard_triggered` | bool | True when a high FP score with weak evidence forced manual review |
| `devils_advocate` | string | The best case for the other answer |

## Scores

`fp_confidence` and `reference` (shown as "evidence quality") are ScoreBreakdowns. Each has these fields:
- `name`
- `base`
- `total` (0 to 100)
- `factors[]` and `penalties[]`, each with `key`, `label`, `weight`, `value` (0 to 1), `contribution` and `explanation`

`thresholds` is a map from threshold name to number. These are the cut-offs that were used.

## Evidence

- `paths[]`: one entry per route from an entry point to the flagged code. Each has these fields:
  - `entry_point` (for example `GET /api/x`)
  - `entry_kind`
  - `steps[]`, each a `symbol` plus a `location` of `file_path`, `start_line`, `end_line` and `symbol`
  - `guards[]`, each with `name`, `kind`, `status`, `location` and `reason`
  - `gaps[]` (strings)
  - `status`: `GUARDED`, `UNGUARDED`, `UNRESOLVED` and so on
- `rule_results[]`: one per catalogue rule that was run. Each has these fields:
  - `rule_id`, `family`, `matched`, `title`, `summary` and `strength`
  - `requirements_met[]` and `disqualifiers_found[]`
  - `evidence[]` and `contradictions[]`, each an Evidence with `role`, `stance`, `location`, `explanation` and `rule_ref`
  - `assumptions[]` and `missing_information[]`
- `missing_information[]`: strings, the open unknowns. A no-rule weakness puts its note first.
- `assumptions[]`: strings.
- `seal`: the SHA-256 reproducibility hash over the inputs and configuration.

## `change_conditions[]`: what would change this verdict (added in step 4)

There is one item for each piece of contradicting evidence and each missing item. When none of those would flip the
verdict, there is also one `hypothetical` item, which states the same fact as `what_would_change`. The record is
never empty. Each item has these fields:

| Field | Type | Meaning |
|---|---|---|
| `kind` | string | `contradicting_evidence`, `missing_evidence`, `hypothetical`, `missing_rule` (no catalogue rule for the CWE) or `analysis_error` |
| `evidence` | string | The missing item, or why this evidence argues against a false positive |
| `file_path`, `line` | string, int or null | Where the contradicting evidence is. Set for contradictions only |
| `rule_ids` | string[] | The rules that reported it |
| `if_resolved` | string | One sentence saying what settling it would do, with the score change |
| `label_after` | label or null | The verdict with this one item settled. Null when the engine cannot tell |
| `fp_confidence_after`, `reference_after` | number or null | The scores with this one item settled |
| `changes_verdict` | bool or null | True when `label_after` differs from `label` |

Each item is settled on its own. When there are several unknowns, every item can say "would not change the verdict",
even though settling all of them would. The UI should say this.

## `look_alikes[]`: resembling past cases (added in step 5)

These are past cases of the same weakness whose deciding detail the engine could check for this finding. Cases
whose `relation` is `differs` come first: they resemble this finding but were decided differently. This is the
look-alike trap in the historical data. The list is empty when there are no past cases, for example without
the official package. Each item has these fields:

| Field | Type | Meaning |
|---|---|---|
| `case_id` | string | For example `HIST-006` |
| `past_disposition` | label | How the past case was decided |
| `relation` | `differs` \| `same_deciding_detail` | Whether the deciding detail is the same here |
| `resembles` | string | Why it looks alike: the same CWE, plus the past case's summary |
| `past_pattern` | string | The past case's pattern, as given in the package |
| `deciding_detail` | string | What decided the past case (the team's reading, from `history_map.yaml`) |
| `differing_detail` | string or null | When `relation` is `differs`: the one detail that is not the same here |
| `here` | string | What this finding shows for that detail, with the code fact where there is one |
| `rule_id` | string | The catalogue rule that checks the detail |

The detail view also keeps its older `history[]` list. It has every past case with `relation` set to
`SUPPORTS`, `CONTRASTS` or `NOT_APPLICABLE`, and the scoring uses it. `look_alikes` is the display form for the
same-weakness cases.

## Ingest and re-scan fields

The upload and code routes, and the `stale` and `code_changed_since_review` fields on finding rows, are
listed in [ingest-api.md](ingest-api.md).
