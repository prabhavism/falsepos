# Ingest API: any number of scan files and code folders

This page is for wiring the UI. The engine side is done and no UI files were changed. All routes are under `/api`
and take and return JSON. Nothing here re-analyses or changes a verdict on its own. A re-scan happens only when
the UI calls `POST /api/analyse` with the ids the user chose.

## Add a scan file: `POST /api/upload` (changed: new response fields)

Call this once per file. Any number of files accumulate.

Request body: `{"filename": "scan-a.json", "content": "<the file's text>"}`. The file can be `.json` or `.csv` and at most 5 MB.

Response:

| Field | Type | Meaning |
|---|---|---|
| `source` | string | The file name |
| `loaded` | int | New findings added by this file |
| `new_finding_ids` | string[] | **New.** Their ids |
| `errors` | string[] | Rows that were skipped, with the reason (`row 3 (X-3): line_number must be a whole number…`). A repeated id that was already loaded is reported as `X: already loaded; kept the first copy` |
| `duplicates` | string[] | New findings with the same CWE, file and lines as an earlier finding. They are kept and flagged |
| `total_findings` | int | Findings loaded in total now |
| `unmatched` | object[] | **New.** New findings whose code folder or application is not loaded. See *Unmatched entry* below |
| `warnings` | string[] | **New.** The same, as sentences: `W-1: no code folder named 'event-tiketing' is loaded (did you mean 'event-ticketing'?)` |
| `needs_rescan` | bool | **New.** True when there are new findings to analyse |
| `rescan_finding_ids` | string[] | **New.** The ids to pass to `POST /api/analyse` when the user agrees. They are the new findings only |
| `prompt` | string or null | **New.** Ready-made text: `3 new finding(s) loaded. Analyse them?` |

Unchanged behaviour: a finding with no matching code still loads, but its analysis can only end in manual review.
That is why `unmatched` is returned.

## Add or replace source code: `POST /api/code` (new)

Request body: `{"name": "billing", "content_base64": "<zip bytes, base64>", "replace": false}`.

- `name` is the repository name. Findings whose `repository_name` (or, in the organisers' format, the last part
  of `source_code_folder`) equals it are matched to this code. It must be 1 to 64 characters: letters, digits,
  `.`, `_` or `-`, starting with a letter or digit.
- A single shared top folder in the zip is removed (`billing-main/src/...` becomes `src/...`), unless that folder
  is a source root such as `src`.
- Any number of code folders can coexist. Uploaded code is unpacked into `code/.uploads/repos/<name>/`, or the folder
  set in `PROOFPATH_UPLOAD_DIR`, and is loaded again after a restart. The shipped samples are never written.

Errors:
- 400: an unsafe or invalid zip, or a bad name. Nothing is written.
- 409: the name already exists. Send `replace: true` to replace an earlier upload. The shipped samples and the
  official case folders can never be replaced.
- 413: the zip is over 50 MB.

The zip is treated as untrusted. It is refused if it contains:
- `..` paths, absolute paths, drive paths or URLs
- links or other special files
- encrypted entries
- duplicate paths
- more than 20,000 files
- a file over 20 MB, or more than 200 MB unpacked in total
- a file that expands more than 200 times (a zip bomb)

Sizes are counted while unpacking.

Response:

| Field | Type | Meaning |
|---|---|---|
| `snapshot_id` | string | The name |
| `files`, `java_files`, `python_files`, `bytes` | int | What was unpacked |
| `stripped_folder` | string or null | The top folder that was removed, if any |
| `replaced` | bool | True when an earlier upload with this name was replaced |
| `findings_matched` | string[] | Loaded findings that point at this code |
| `rescan_finding_ids` | string[] | The same ids: the findings a re-scan should cover. Also returned as `findings_to_reanalyse` |
| `stale_verdicts` | string[] | Those of them that already have a recommendation. It is **kept**, marked stale, until re-scanned |
| `needs_rescan` | bool | True when any finding is affected |
| `prompt` | string or null | `Code for billing updated: 2 finding(s) affected. Re-scan?`, or `added` for new code |
| `unmatched`, `warnings` | as above | Every loaded finding that is still unmatched after this upload |

## Re-scan: `POST /api/analyse` (unchanged)

Body: `{"finding_ids": [...rescan_finding_ids]}`. Progress is at `GET /api/analyse/{job_id}`. Re-analysing a finding
clears its stale mark. Review decisions and notes are never removed.

## What still needs a re-scan: `GET /api/pending` (new)

Response: `{"not_analysed": ["S-1", ...], "stale": {"R-1": "code for billing was replaced after this analysis"}}`.

## Unmatched findings: `GET /api/unmatched` (new)

The response is a list of *Unmatched entry* objects, one for each problem across all loaded findings.

### Unmatched entry

| Field | Type | Meaning |
|---|---|---|
| `finding_id` | string | |
| `field` | `repository_name` \| `application_id` | Which link is missing |
| `value` | string or null | The value in the finding |
| `problem` | string | For example `no code folder named 'biling' is loaded`, or `application 'APP-X' is not in the inventory` |
| `closest` | string or null | The closest loaded folder or application name, if one is close |

## New fields on existing records

On a finding row (`GET /api/findings`, and `row` in `GET /api/findings/{id}`):
- `stale`: a string or null. It is set when the code behind the finding was added or replaced after its
  recommendation was made. The recommendation is still shown, unchanged, until re-scanned.

On the review state (`review` in a row and in the detail):
- `code_changed_since_review`: a bool. It is true when that finding's code was uploaded after the last review.
  The decision and notes are kept as they are.

## Command line (no UI)

`scripts/batch_run.py` accepts repeated `--findings FILE`, `--code PATH` or `--code NAME=PATH`, `--code-root DIR`
(every subfolder) and `--inventory FILE` (merged). Run it with `--help` for details. It lists unmatched findings, with the
closest name, before the run.
