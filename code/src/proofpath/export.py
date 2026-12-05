"""Plan task 7.4: evidence package export (F15): JSON, Markdown and a print-ready HTML view."""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone

from proofpath import __version__
from proofpath.models import VerdictLabel

DISCLAIMER = "Scores are decision support, not approval. Only a human reviewer sets the final outcome."


def next_action(label: VerdictLabel, review: dict, verdict: dict) -> str:
    if review["status"] == "reviewed":
        final = VerdictLabel(review["final_label"])
        if final is VerdictLabel.LIKELY_VALID:
            return "Fix the defect (see remediation) and re-scan; track it in the defect tracker."
        if final is VerdictLabel.LIKELY_FALSE_POSITIVE:
            return "Record the false-positive decision with this package in the scanner's suppression process."
        return "Collect the missing evidence named below, then review again."
    if label is VerdictLabel.NEEDS_MANUAL_REVIEW:
        gap = (verdict.get("missing_information") or ["the missing fact named in the proof"])[0]
        return f"A reviewer must decide. Start with: {gap}"
    return "A reviewer must accept or override this recommendation; nothing has been closed."


def _cited(svc, fid: str, verdict: dict) -> list[dict]:
    """Every file:line the verdict relies on, with the code at that line."""
    locs = []
    for p in verdict["paths"]:
        locs += [s["location"] for s in p["steps"] if s.get("location")]
        locs += [g["location"] for g in p["guards"] if g.get("location")]
    for r in verdict["rule_results"]:
        locs += [e["location"] for e in [*r["evidence"], *r["contradictions"]]]
    files: dict[str, set[int]] = {}
    for loc in locs:
        start = loc.get("start_line") or 1
        files.setdefault(loc["file_path"], set()).update(range(start, (loc.get("end_line") or start) + 1))
    out = []
    snap = svc.ws.registry.get(svc.findings[fid].snapshot_id)
    for path in sorted(files):
        text = snap.read(path) if snap else None
        if text is None:
            out.append({"file": path, "lines": [], "note": "not in the snapshot"})
            continue
        all_lines = text.splitlines()
        nums = sorted(n for n in files[path] if 1 <= n <= len(all_lines))[:40]
        out.append({"file": path, "lines": [{"n": n, "text": all_lines[n - 1]} for n in nums]})
    return out


def package(svc, fid: str) -> dict:
    d = svc.detail(fid)
    v = d["verdict"]
    label = VerdictLabel(v["label"])
    return {
        "title": f"Evidence package: {fid}",
        "generated_by": f"ProofPath {__version__} (deterministic; no AI model)",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "disclaimer": DISCLAIMER,
        "finding": d["finding"],
        "context": d["context"], "context_missing": d["context_missing"], "verification": d["verification"],
        "recommendation": {"label": label.value, "plain": label.plain_label, "official_value": label.official_value,
                           "why": v["why"], "what_would_change": v["what_would_change"], "proof": v["proof"],
                           "devils_advocate": v["devils_advocate"], "guard_triggered": v["guard_triggered"],
                           "thresholds": v["thresholds"]},
        "scores": {"fp_confidence": v["fp_confidence"], "reference": v["reference"]},
        "routes": v["paths"],
        "rule_results": v["rule_results"],
        "history": d["history"],
        "assumptions": v["assumptions"],
        "missing_information": v["missing_information"],
        "inspected_files": _cited(svc, fid, v),
        "review": d["review"],
        "review_history": [r.model_dump(mode="json") for r in svc.reviews.get(fid, [])],
        "next_action": next_action(label, d["review"], v),
        "seal": v["seal"],
        "audit": {"chain": svc.audit.verify(), "events": [e.model_dump(mode="json") for e in svc.audit.events(fid)]},
    }


def to_json(pkg: dict) -> str:
    return json.dumps(pkg, indent=2, sort_keys=False, default=str)


def _md_text(value) -> str:
    text = str(value).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    return re.sub(r"([\\`*_{}\[\]()#+\-.!|<>])", r"\\\1", text)


def _md_location(location: dict | None) -> str:
    if not location:
        return "location unavailable"
    path = _md_text(location.get("file_path") or "file unavailable")
    start = location.get("start_line")
    if start is None:
        return f"`{path}`"
    end = location.get("end_line")
    lines = str(start) if end is None or end == start else f"{start}-{end}"
    return f"`{path}:{lines}`"


def _code_fence(lines: list[str]) -> str:
    longest = max((len(run) for line in lines for run in re.findall(r"`+", line)), default=0)
    return "`" * max(3, longest + 1)


def _lookalike_evidence(pkg: dict) -> list[tuple[dict, dict]]:
    out = []
    for rule in pkg.get("rule_results", []):
        if rule.get("rule_id") != "FP-SAN-007":
            continue
        for evidence in [*rule.get("evidence", []), *rule.get("contradictions", [])]:
            if evidence.get("rule_ref") == "prefix_or_substring_check" or \
                    "look-alike" in evidence.get("explanation", "").lower():
                out.append((rule, evidence))
    return out


def _receipt_md(b: dict) -> list[str]:
    out = ["| Factor | Weight | Applied | Points |", "|---|---:|---:|---:|"]
    for f in [*b["factors"], *b["penalties"]]:
        out.append(f"| {_md_text(f['label'])} | {f['weight']:g} | {round(f['value'] * 100)}% | "
                   f"{f['contribution']:+g} |")
    out.append(f"| **Total** | | | **{b['total']:g}** |")
    return out


def to_markdown(pkg: dict) -> str:
    f, r = pkg["finding"], pkg["recommendation"]
    md = [f"# {_md_text(pkg['title'])}", "", f"> {_md_text(pkg['disclaimer'])}", "",
          f"**Recommendation:** {_md_text(r['plain'])} (`{_md_text(r['label'])}`, organisers' value "
          f"`{_md_text(r['official_value'])}`)",
          f"**Why:** {_md_text(r['why'])}", f"**What would change it:** {_md_text(r['what_would_change'])}",
          f"**Proof:** {_md_text(r['proof'])}", f"**Devil's advocate:** {_md_text(r['devils_advocate'])}",
          f"**Next action:** {_md_text(pkg['next_action'])}", "",
          "## Finding", "", f"- **Finding ID:** {_md_text(f.get('finding_id') or 'Unavailable')}",
          f"- **CWE:** {_md_text('CWE-' + str(f['cwe']) if f.get('cwe') else 'Unavailable')}",
          f"- **Severity:** {_md_text(f.get('severity') or 'Unavailable')}"]
    md += [f"- **{_md_text(k)}:** {_md_text(v)}" for k, v in f.items()
           if k not in {"finding_id", "cwe", "severity", "title"} and v not in (None, [], "")]
    md += ["", "## Application context", ""]
    md += [f"- **{_md_text(k)}:** {_md_text(v)}" for k, v in (pkg["context"] or {}).items()
           if v not in (None, [], "")] or ["- none"]
    md += [f"- **Missing from inventory:** {_md_text(', '.join(pkg['context_missing']) or 'nothing')}", "",
           "## Scan details checked", ""]
    md += [f"- {_md_text(k.replace('_', ' '))}: "
           f"{'confirmed' if v is True else 'does not match' if v is False else 'unknown'}"
           for k, v in pkg["verification"].items() if k != "notes"]
    md += ["", "## Routes to the flagged code", ""]
    for i, p in enumerate(pkg["routes"], 1):
        steps = []
        for step in p["steps"]:
            text = _md_text(step["symbol"])
            if step.get("location"):
                text += f" ({_md_location(step['location'])})"
            steps.append(text)
        md.append(f"{i}. **{_md_text(p['entry_point'])}** ({_md_text(p['status'])}): " + " → ".join(steps))
        md += [f"   - guard {_md_text(g['status'])}: {_md_text(g['reason'])}"
               + (f" ({_md_location(g['location'])})" if g.get("location") else "") for g in p["guards"]]
        md += [f"   - gap: {_md_text(g)}" for g in p["gaps"]]
    if not pkg["routes"]:
        md.append("No route reaches the flagged code (or routes do not decide this weakness).")
    md += ["", "## Scores", "", "### False-positive confidence", "", *_receipt_md(pkg["scores"]["fp_confidence"]),
           "", "### Evidence quality", "", *_receipt_md(pkg["scores"]["reference"]), "",
           "Thresholds: " + ", ".join(f"{_md_text(k)} = {v:g}" for k, v in r["thresholds"].items()),
           "", "## Rule results", ""]
    for rr in pkg["rule_results"]:
        state = "matched" if rr["matched"] else f"{round(rr['strength'] * 100)}% of evidence"
        md.append(f"- **{_md_text(rr['rule_id'])}** {_md_text(rr['title'])}: {state}. {_md_text(rr['summary'])}")
        md += [f"  - supports: {_md_text(e['explanation'])} ({_md_location(e.get('location'))})"
               for e in rr["evidence"]]
        md += [f"  - contradicts: {_md_text(e['explanation'])} ({_md_location(e.get('location'))})"
               for e in rr["contradictions"]]
    md += ["", "## Assumptions", "", *([f"- {_md_text(a)}" for a in pkg["assumptions"]] or ["- none"]), "",
           "## Missing information", "", *([f"- {_md_text(m)}" for m in pkg["missing_information"]] or ["- none"]),
           "", "## Similar past cases", "",
           *([f"- {_md_text(h['case_id'])} ({_md_text(h['relation'].lower())}): {_md_text(h['explanation'])}"
              for h in pkg["history"]] or ["- none"]),
           "", "## Duplicate and look-alike information", ""]
    duplicate = f.get("duplicate_of")
    md.append(f"- Exact duplicate of: {_md_text(duplicate) if duplicate else 'none recorded'}")
    lookalike = _lookalike_evidence(pkg)
    md += ([f"- Potential URL look-alike evidence: {_md_text(e['explanation'])} ({_md_location(e.get('location'))})"
            for _, e in lookalike] or ["- No look-alike warning evidence recorded."])
    md += ["", "## Inspected files", ""]
    for fl in pkg["inspected_files"]:
        lines = [f"{x['n']:>4}  {x['text']}" for x in fl["lines"]]
        fence = _code_fence(lines)
        md += [f"### {_md_text(fl['file'])}", ""]
        if fl.get("note"):
            md.append(f"- Note: {_md_text(fl['note'])}")
        if lines:
            language = "java" if fl["file"].endswith(".java") else ""
            md += [fence + language, *lines, fence, ""]
        else:
            md += ["No source lines available.", ""]
    rv = pkg["review"]
    md += ["## Reviewer decision", "", f"- Status: {_md_text(rv['status'])}"]
    if rv.get("reviewer"):
        md += [f"- {_md_text(rv.get('action') or rv.get('button') or 'Decision')} by {_md_text(rv['reviewer'])}: "
               f"{_md_text(rv.get('final_label') or 'no final outcome')}",
               f"- Notes: {_md_text(rv.get('notes') or 'No note supplied.')}"]
    else:
        md.append("- No reviewer decision recorded.")
    md += ["", "## Review history", ""]
    for review in pkg.get("review_history", []):
        md.append(f"- **{_md_text(review['action'])}** by {_md_text(review['reviewer'])} at "
                  f"`{_md_text(review['timestamp'])}`; final outcome: "
                  f"{_md_text(review.get('final_label') or 'none')}")
        md.append(f"  - Notes: {_md_text(review.get('notes') or 'No note supplied.')}")
    if not pkg.get("review_history"):
        md.append("- No reviewer actions recorded.")
    chain = pkg["audit"]["chain"]
    md += ["", "## Audit history", ""]
    for event in pkg["audit"]["events"]:
        payload = event.get("payload") or {}
        action = payload.get("action") if event["action"] == "REVIEW" else event["action"]
        md.append(f"- **{_md_text(action or event['action'])}** by {_md_text(event['actor'])} at "
                  f"`{_md_text(event['timestamp'])}` (event #{event['seq']})")
        details = [(k, v) for k, v in payload.items() if k not in {"action", "notes"}]
        if details:
            md.append("  - " + "; ".join(f"{_md_text(k)}: {_md_text(v)}" for k, v in details))
        if event["action"] == "REVIEW":
            md.append(f"  - Notes: {_md_text(payload.get('notes') or 'No note supplied.')}")
        md.append(f"  - Hash: `{_md_text(event['hash'])}`; previous: `{_md_text(event['prev_hash'])}`")
    if not pkg["audit"]["events"]:
        md.append("- No audit events recorded for this finding.")
    md += ["", "## Integrity", "", f"- Reproducibility seal: `{_md_text(pkg['seal'] or 'Unavailable')}`",
           f"- Audit chain: {'verified' if chain['ok'] else 'BROKEN'} ({chain['count']} events). "
           f"{_md_text(chain['reason'])}",
           f"- Generated by {_md_text(pkg['generated_by'])} at `{_md_text(pkg['generated_at'])}`", ""]
    return "\n".join(md)


def to_html(pkg: dict) -> str:
    """Self-contained, print-ready page (no scripts, no external resources)."""
    e = lambda s: html.escape(str(s))  # noqa: E731
    r = pkg["recommendation"]
    finding = pkg["finding"]
    review = pkg["review"]
    chain = pkg["audit"]["chain"]
    colour = {"LIKELY_FALSE_POSITIVE": "#1f7a3a", "NEEDS_MANUAL_REVIEW": "#9a6a00", "LIKELY_VALID": "#b42318"}[r["label"]]

    def location_text(location):
        if not location:
            return "Location unavailable"
        path = location.get("file_path") or "File unavailable"
        start = location.get("start_line")
        if start is None:
            return str(path)
        end = location.get("end_line")
        lines = str(start) if end is None or end == start else f"{start}-{end}"
        return f"{path}:{lines}"

    def location_html(location):
        return f"<code>{e(location_text(location))}</code>" if location else "<span>Location unavailable</span>"

    def display_value(value):
        if isinstance(value, (dict, list)):
            return json.dumps(value, ensure_ascii=False, sort_keys=True)
        return str(value)

    def receipt(b):
        rows = "".join(f"<tr><td>{e(f['label'])}</td><td>{f['weight']:g}</td><td>{round(f['value'] * 100)}%</td>"
                       f"<td>{f['contribution']:+g}</td></tr>" for f in [*b["factors"], *b["penalties"]])
        return (f"<table><tr><th>Factor</th><th>Weight</th><th>Applied</th><th>Points</th></tr>{rows}"
                f"<tr class=total><td>Total</td><td></td><td></td><td>{b['total']:g}</td></tr></table>")

    def trace_step(step):
        text = step["symbol"]
        if step.get("location"):
            text += f" ({location_text(step['location'])})"
        return text

    routes = "".join(
        f"<li><b>{e(p['entry_point'])}</b> <span class=tag>{e(p['status'])}</span><br>"
        f"{e(' → '.join(trace_step(s) for s in p['steps']))}<ul>"
        + "".join(f"<li>{e(g['status'])}: {e(g['reason'])} {location_html(g.get('location'))}</li>"
                  for g in p["guards"])
        + "".join(f"<li>gap: {e(g)}</li>" for g in p["gaps"]) + "</ul></li>" for p in pkg["routes"]) \
        or "<li>No route reaches the flagged code, or routes do not decide this weakness.</li>"
    rules = "".join(
        f"<li><b>{e(x['rule_id'])}</b> {e(x['title'])}: {'matched' if x['matched'] else str(round(x['strength'] * 100)) + '% of evidence'}"
        f". {e(x['summary'])}<ul>"
        + "".join(f"<li class=sup>supports: {e(v['explanation'])} {location_html(v.get('location'))}</li>"
                  for v in x["evidence"])
        + "".join(f"<li class=con>contradicts: {e(v['explanation'])} {location_html(v.get('location'))}</li>"
                  for v in x["contradictions"])
        + "</ul></li>" for x in pkg["rule_results"])

    def inspected_html(fl):
        source = "\n".join(f"{line['n']:>4}  {e(line['text'])}" for line in fl["lines"])
        note = f"<p class=small>{e(fl['note'])}</p>" if fl.get("note") else ""
        body = f"<pre>{source}</pre>" if source else "<p>No source lines available.</p>"
        return f"<h3>{e(fl['file'])}</h3>{note}{body}"

    files = "".join(inspected_html(fl) for fl in pkg["inspected_files"])
    ctx = "".join(f"<tr><th>{e(k.replace('_', ' '))}</th><td>{e(display_value(v))}</td></tr>"
                  for k, v in (pkg["context"] or {}).items() if v not in (None, [], ""))
    fnd = "".join(f"<tr><th>{e(k.replace('_', ' '))}</th><td>{e(display_value(v))}</td></tr>"
                  for k, v in finding.items() if v not in (None, [], ""))
    checks = "".join(f"<tr><th>{e(k.replace('_', ' '))}</th><td>"
                     f"{'confirmed' if value is True else 'does not match' if value is False else 'unknown'}</td></tr>"
                     for k, value in pkg["verification"].items() if k != "notes")
    review_history = "".join(
        f"<li><b>{e(item['action'])}</b> · Reviewer: {e(item['reviewer'])} · {e(item['timestamp'])}"
        f"<br>Final outcome: {e(item.get('final_label') or 'none')}"
        f"<br>Notes: {e(item.get('notes') or 'No note supplied.')}</li>"
        for item in pkg.get("review_history", [])) or "<li>No reviewer actions recorded.</li>"
    current_review = (f"<p>Status: <b>{e(review['status'])}</b> · "
                      f"{e(review.get('action') or review.get('button') or 'Decision')} by "
                      f"{e(review['reviewer'])}: {e(review.get('final_label') or 'no final outcome')} · "
                      f"Notes: {e(review.get('notes') or 'No note supplied.')}</p>"
                      if review.get("reviewer") else
                      f"<p>Status: <b>{e(review['status'])}</b>. No reviewer decision recorded.</p>")
    audit_rows = []
    for event in pkg["audit"]["events"]:
        payload = event.get("payload") or {}
        action = payload.get("action") if event["action"] == "REVIEW" else event["action"]
        details = "; ".join(f"{e(k)}: {e(value)}" for k, value in payload.items()
                            if k not in {"action", "notes"})
        detail_html = f"<div class=small>{details}</div>" if details else ""
        notes_html = (f"<div><b>Notes:</b> {e(payload.get('notes') or 'No note supplied.')}</div>"
                      if event["action"] == "REVIEW" else "")
        audit_rows.append(
            f"<li><b>{e(action or event['action'])}</b> · {e(event['actor'])} · {e(event['timestamp'])}"
            f"{detail_html}{notes_html}<div class=small>#{event['seq']} · hash {e(event['hash'])} · "
            f"previous {e(event['prev_hash'])}</div></li>")
    audit_history = "".join(audit_rows) or "<li>No audit events recorded for this finding.</li>"
    duplicate = finding.get("duplicate_of")
    lookalike = "".join(
        f"<li>{e(item['explanation'])} {location_html(item.get('location'))}</li>"
        for _, item in _lookalike_evidence(pkg))
    lst = lambda xs: "".join(f"<li>{e(x)}</li>" for x in xs) or "<li>none</li>"  # noqa: E731
    return f"""<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>{e(pkg['title'])}</title>
<style>
body{{font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;color:#1a1a1a;max-width:980px;margin:24px auto;padding:0 16px}}
h1{{font-size:22px;margin:0 0 4px}} h2{{font-size:17px;border-bottom:1px solid #ddd;padding-bottom:4px;margin-top:28px}}
h3{{font-size:14px;margin:14px 0 4px}} .disc{{background:#f4f4f4;border-left:4px solid #555;padding:8px 12px}}
.verdict{{border:2px solid {colour};border-radius:8px;padding:12px 16px;margin:16px 0}}
.verdict .label{{color:{colour};font-weight:700;font-size:18px}} table{{border-collapse:collapse;width:100%;margin:6px 0}}
td,th{{border:1px solid #ddd;padding:4px 8px;text-align:left;vertical-align:top}} th{{background:#fafafa;width:28%}}
tr.total td{{font-weight:700}} pre{{background:#f7f7f7;padding:8px;overflow-x:auto;font-size:12px;white-space:pre-wrap}}
.tag{{font-size:11px;border:1px solid #999;border-radius:4px;padding:0 4px}} .sup{{color:#1f7a3a}} .con{{color:#b42318}}
code{{font-size:12px}}
@media print{{body{{margin:0;max-width:none;font-size:11pt}} h2{{break-after:avoid}} pre,table,li{{break-inside:avoid}}
 a{{color:inherit;text-decoration:none}} .verdict{{border-width:1px}} .audit-list{{padding-left:18px}}}}
</style></head><body>
<h1>{e(pkg['title'])}</h1><div>{e(finding.get('title') or 'Title unavailable')} ·
{e('CWE-' + str(finding['cwe']) if finding.get('cwe') else 'CWE unavailable')} ·
{e(finding.get('severity') or 'Severity unavailable')} · generated {e(pkg['generated_at'])}</div>
<p class=disc>{e(pkg['disclaimer'])}</p>
<div class=verdict><div class=label>{e(r['plain'])}</div>
<p><b>Why:</b> {e(r['why'])}</p><p><b>What would change it:</b> {e(r['what_would_change'])}</p>
<p><b>Proof:</b> {e(r['proof'])}</p><p><b>Devil's advocate:</b> {e(r['devils_advocate'])}</p>
<p><b>Next action:</b> {e(pkg['next_action'])}</p></div>
<h2>Reviewer decision</h2>{current_review}
<h2>Finding</h2><table>{fnd}</table>
<h2>Application context</h2><table>{ctx or '<tr><td>No inventory record.</td></tr>'}</table>
<p>Missing from inventory: {e(', '.join(pkg['context_missing']) or 'nothing')}</p>
<h2>Scan details checked</h2><table>{checks}</table>
<h2>Routes to the flagged code</h2><ol>{routes}</ol>
<h2>Scores</h2><h3>False-positive confidence</h3>{receipt(pkg['scores']['fp_confidence'])}
<h3>Evidence quality</h3>{receipt(pkg['scores']['reference'])}
<p>Thresholds: {e(', '.join(f'{k} = {v:g}' for k, v in r['thresholds'].items()))}</p>
<h2>Rule results</h2><ul>{rules}</ul>
<h2>Assumptions</h2><ul>{lst(pkg['assumptions'])}</ul>
<h2>Missing information</h2><ul>{lst(pkg['missing_information'])}</ul>
<h2>Similar past cases</h2><ul>{lst(h['case_id'] + ' (' + h['relation'].lower() + '): ' + h['explanation'] for h in pkg['history'])}</ul>
<h2>Duplicate and look-alike information</h2><ul>
<li>Exact duplicate of: {e(duplicate or 'none recorded')}</li>
{lookalike or '<li>No look-alike warning evidence recorded.</li>'}</ul>
<h2>Inspected files</h2>{files}
<h2>Review history</h2><ol>{review_history}</ol>
<h2>Audit history</h2><ol class=audit-list>{audit_history}</ol>
<h2>Integrity</h2><p>Reproducibility seal: <code>{e(pkg['seal'] or 'Unavailable')}</code><br>
Audit chain: <b>{'verified' if chain['ok'] else 'BROKEN'}</b> ({chain['count']} events). {e(chain['reason'])}<br>
{e(pkg['generated_by'])}</p></body></html>"""
