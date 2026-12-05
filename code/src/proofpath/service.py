"""Plan task 7.1: application state and operations behind the API (no web framework here).

One `Service` holds the loaded findings, the analysis results, reviews and the audit trail.
Everything is in memory and deterministic; the samples are only ever read.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from typing import Optional

from proofpath.audit import AuditLog
from proofpath.context import Workspace, load_all_findings
from proofpath.enrich import app_lookup
from proofpath.ingest import LoadResult, flag_duplicates, load_text
from proofpath.matching import describe, unmatched
from datetime import datetime, timezone

from proofpath.models import Finding, Review, ReviewAction, Severity, VerdictLabel
from proofpath.schemas import load_labels
from proofpath.verdict import Analysis, analyse

# Time-saved estimate (F6). Clearly labelled as an estimate everywhere it is shown.
ESTIMATE = {
    "manual_minutes_per_finding": 45,
    "minutes_when_decided": 10,  # reviewer checks a likely-FP / likely-valid evidence package
    "minutes_when_needs_review": 30,  # reviewer still investigates, but starts from the named gap
    "assumptions": [
        "A manual investigation of one scanner finding takes about 45 minutes (team estimate, not measured).",
        "Checking a decided recommendation with its evidence package takes about 10 minutes.",
        "A 'needs review' item still takes about 30 minutes, starting from the named gap.",
        "Duplicates are counted once.",
    ],
}


@dataclass
class Job:
    job_id: str
    total: int
    done: int = 0
    current: Optional[str] = None
    status: str = "running"  # running | done | failed
    error: Optional[str] = None

    def view(self) -> dict:
        return {"job_id": self.job_id, "total": self.total, "done": self.done, "current": self.current,
                "status": self.status, "error": self.error,
                "percent": round(100 * self.done / self.total) if self.total else 100}


def _workspace() -> Workspace:
    from proofpath.datapaths import upload_dir
    from proofpath.repos import RepoRegistry
    return Workspace(registry=RepoRegistry(upload_root=upload_dir()))


@dataclass
class Service:
    ws: Workspace = field(default_factory=_workspace)
    findings: dict[str, Finding] = field(default_factory=dict)
    load_errors: list[str] = field(default_factory=list)
    analyses: dict[str, Analysis] = field(default_factory=dict)
    jobs: dict[str, Job] = field(default_factory=dict)
    reviews: dict[str, list[Review]] = field(default_factory=dict)
    stale: dict[str, str] = field(default_factory=dict)  # finding id -> why its verdict predates the code
    code_changed_at: dict[str, datetime] = field(default_factory=dict)  # snapshot id -> last code upload
    audit: AuditLog = field(default_factory=AuditLog)
    ENGINE = "proofpath-engine"  # actor name for the system's own actions (never a reviewer)
    lock: threading.Lock = field(default_factory=threading.Lock)

    # ------------------------------------------------------------------ loading (F1)

    def reset(self) -> None:
        with self.lock:
            self.findings.clear()
            self.analyses.clear()
            self.load_errors.clear()
            self.reviews.clear()
            self.stale.clear()

    def _add(self, result: LoadResult, label: str) -> dict:
        added, skipped = [], []
        with self.lock:
            for f in result.findings:
                if f.finding_id in self.findings:
                    skipped.append(f"{f.finding_id}: already loaded; kept the first copy")
                    continue
                self.findings[f.finding_id] = f
                added.append(f.finding_id)
            flag_duplicates(sorted(self.findings.values(), key=lambda f: f.finding_id))
            errors = [str(e) for e in result.errors] + skipped
            self.load_errors.extend(f"{label}: {e}" for e in errors)
        dups = [f.finding_id for f in self.findings.values() if f.duplicate_of and f.finding_id in added]
        unmatched = self.unmatched(added)
        return {"source": label, "loaded": len(added), "new_finding_ids": added, "errors": errors, "duplicates": dups,
                "total_findings": len(self.findings), "unmatched": unmatched,
                "warnings": [describe(u) for u in unmatched],
                "needs_rescan": bool(added), "rescan_finding_ids": added,
                "prompt": f"{len(added)} new finding(s) loaded. Analyse them?" if added else None}

    def unmatched(self, ids: Optional[list[str]] = None) -> list[dict]:
        """Loaded findings whose code folder or application is not loaded (see matching.py)."""
        chosen = [self.findings[i] for i in (ids if ids is not None else sorted(self.findings))]
        return unmatched(chosen, self.ws.registry, self.ws.inventory)

    def upload(self, text: str, filename: str, actor: str = "analyst") -> dict:
        out = self._add(load_text(text, filename), filename)  # ValueError for unreadable files
        self.audit.append(actor, "UPLOAD", payload={k: out[k] for k in ("source", "loaded", "total_findings")}
                          | {"errors": len(out["errors"])})
        return out

    def upload_code(self, name: str, data: bytes, replace: bool = False, actor: str = "analyst") -> dict:
        """Add one source-code snapshot from an untrusted zip (see code_upload.py). Any number can be added;
        findings whose repository_name equals `name` are matched to it. Shipped samples and official case
        folders cannot be replaced."""
        from proofpath.code_upload import check_name, unpack_zip

        reg = self.ws.registry
        name = check_name(name)
        if reg.get(name) is not None and name not in reg.uploaded:
            raise FileExistsError(f"{name!r} is a supplied sample or official case folder and cannot be replaced")
        if reg.upload_root is None:
            raise ValueError("code upload is not enabled (no upload folder)")
        with self.lock:
            existed = reg.get(name) is not None
            up = unpack_zip(data, reg.upload_root, name, replace=replace)
            reg.register_directory(str(up.path))
            self.ws.forget(name)
            affected = sorted(fid for fid, f in self.findings.items() if f.snapshot_id == name)
            self.code_changed_at[name] = datetime.now(timezone.utc)
            for fid in affected:  # verdicts and reviews are kept as they are, only marked until re-scanned
                if fid in self.analyses:
                    self.stale[fid] = f"code for {name} was {'replaced' if existed else 'added'} after this analysis"
        snap = reg.get(name)
        files = snap.files()
        out = {"snapshot_id": name, "files": len(files), "bytes": up.bytes, "replaced": existed,
               "stripped_folder": up.stripped_prefix,
               "java_files": sum(f.endswith(".java") for f in files),
               "python_files": sum(f.endswith(".py") for f in files),
               "findings_matched": affected, "findings_to_reanalyse": affected,
               "stale_verdicts": [fid for fid in affected if fid in self.stale],
               "needs_rescan": bool(affected), "rescan_finding_ids": affected,
               "prompt": (f"Code for {name} {'updated' if existed else 'added'}: {len(affected)} finding(s) "
                          f"affected. Re-scan?") if affected else None,
               "unmatched": self.unmatched(), "warnings": [describe(u) for u in self.unmatched()]}
        self.audit.append(actor, "UPLOAD_CODE", payload={k: out[k] for k in ("snapshot_id", "files", "bytes",
                                                                              "replaced")})
        return out

    def load_demo(self, actor: str = "analyst") -> dict:
        self.reset()
        from proofpath.datapaths import has_official_data
        out = self._add(load_all_findings(), "demo data (official 20 + team-created synthetic)" if has_official_data()
                        else "demo data (team-created synthetic only; official data zip not found)")
        self.audit.append(actor, "LOAD_DEMO", payload={"loaded": out["loaded"], "errors": len(out["errors"])})
        return out

    # ------------------------------------------------------------------ analysis (F4)

    def start_analysis(self, ids: Optional[list[str]] = None, background: bool = True) -> Job:
        todo = sorted(ids or self.findings)
        unknown = [i for i in todo if i not in self.findings]
        if unknown:
            raise KeyError(f"unknown finding(s): {', '.join(unknown)}")
        job = Job(uuid.uuid4().hex[:12], len(todo))
        self.jobs[job.job_id] = job

        def work():
            try:
                for fid in todo:
                    job.current = fid
                    a = analyse(self.ws, self.findings[fid])
                    with self.lock:
                        self.analyses[fid] = a
                        self.stale.pop(fid, None)
                    job.done += 1
                    self.on_analysed(a)
                job.status, job.current = "done", None
            except Exception as e:  # surfaced to the UI, never swallowed
                job.status, job.error = "failed", f"{type(e).__name__}: {e}"

        if background:
            threading.Thread(target=work, daemon=True).start()
        else:
            work()
        return job

    def on_analysed(self, a: Analysis) -> None:
        v = a.verdict
        self.audit.append(self.ENGINE, "ANALYSE", v.finding_id, {
            "recommendation": v.label.value, "fp_confidence": v.fp_confidence.total, "reference": v.reference.total,
            "guard_triggered": v.guard_triggered, "seal": v.seal})

    def analysis(self, fid: str) -> Analysis:
        if fid not in self.findings:
            raise KeyError(f"unknown finding {fid}")
        if fid not in self.analyses:
            self.start_analysis([fid], background=False)
        return self.analyses[fid]

    # ------------------------------------------------------------------ views (F2, F3, F5, F6, F25)

    def repos(self) -> list[dict]:
        out = []
        for sid in self.ws.registry.ids():
            snap = self.ws.registry.get(sid)
            files = snap.files()
            out.append({"snapshot_id": sid, "kind": "official" if sid.startswith("CASE-") else "team-created synthetic",
                        "files": len(files), "java_files": sum(f.endswith(".java") for f in files),
                        "commit": getattr(snap, "commit", None), "branch": getattr(snap, "branch", None),
                        "findings": sum(1 for f in self.findings.values() if f.snapshot_id == sid)})
        return out

    def apps(self) -> list[dict]:
        return [{"app_id": a.app_id, "application_type": a.application_type, "missing": a.missing_fields(),
                 "findings": sum(1 for f in self.findings.values() if f.application_id == a.app_id
                                 or (f.application_id is None and f.repository_name in
                                     {m.repository_name for m in a.repository_mapping}))}
                for a in self.ws.inventory.applications]

    def context(self, app_id: str) -> dict:
        view = app_lookup(app_id, list(self.findings.values()), self.ws.inventory)
        return {"app_id": view.app_id, "found": view.context is not None,
                "context": view.context.model_dump(mode="json") if view.context else None,
                "missing": view.missing_context, "findings": [self.row(f) for f in view.findings]}

    def row(self, f: Finding) -> dict:
        a = self.analyses.get(f.finding_id)
        v = a.verdict if a else None
        return {"finding_id": f.finding_id, "title": f.title, "cwe": f.cwe, "severity": f.severity.value,
                "scan_type": f.scan_type, "application_id": f.application_id, "repository": f.repository_name,
                "snapshot_id": f.snapshot_id, "location": f"{f.file_path}:{f.line_number}" if f.line_number
                else f.file_path, "source": f.source.value, "duplicate_of": f.duplicate_of,
                "verdict": v.label.value if v else None, "verdict_label": v.label.plain_label if v else "Not analysed",
                "colour": v.label.colour if v else "grey", "fp_confidence": v.fp_confidence.total if v else None,
                "reference": v.reference.total if v else None, "guard_triggered": v.guard_triggered if v else False,
                "why": v.why if v else None, "review": self.review_state(f.finding_id), "risk": self.risk(f),
                "stale": self.stale.get(f.finding_id)}

    def risk(self, f: Finding) -> float:
        """Risk-aware queue (F25): severity x uncertainty. Unanalysed items count as fully uncertain."""
        a = self.analyses.get(f.finding_id)
        if a is None or a.verdict.label is VerdictLabel.NEEDS_MANUAL_REVIEW:
            unc = 1.0
        else:
            unc = max(0.2, 1 - abs(a.verdict.fp_confidence.total - 50) / 50)
        return round(f.severity.rank * unc, 3)

    # ------------------------------------------------------------------ review (F13, F16)

    BUTTONS = {"accept recommendation": ReviewAction.ACCEPT, "override recommendation": ReviewAction.EDIT,
               "needs further review": ReviewAction.NEEDS_REVIEW}

    def review(self, fid: str, action: str, reviewer: str, final_label: Optional[str] = None,
               notes: str = "") -> Review:
        """Record a human decision. The only way a finding gets a final outcome (nothing auto-closes)."""
        a = self.analysis(fid)
        act = self.BUTTONS.get(action.strip().lower()) or ReviewAction(action.strip().upper())
        r = Review(finding_id=fid, action=act, reviewer=reviewer, recommended_label=a.verdict.label,
                   final_label=VerdictLabel.from_any(final_label) if final_label else None, notes=notes,
                   timestamp=datetime.now(timezone.utc))
        with self.lock:
            self.reviews.setdefault(fid, []).append(r)
        self.on_reviewed(r)
        return r

    def on_reviewed(self, r: Review) -> None:
        self.audit.append(r.reviewer, "REVIEW", r.finding_id, {
            "action": r.action.value, "button": r.action.official_button, "recommended": r.recommended_label.value,
            "final": r.final_label.value if r.final_label else None, "notes": r.notes})

    def review_state(self, fid: str) -> dict:
        hist = self.reviews.get(fid, [])
        if not hist:
            return {"status": "awaiting review", "final_label": None, "reviewer": None, "count": 0}
        last = hist[-1]
        return {"status": "reviewed" if last.is_final else "needs further review",
                "final_label": last.final_label.value if last.final_label else None, "reviewer": last.reviewer,
                "action": last.action.value, "button": last.action.official_button, "notes": last.notes,
                "agrees_with_recommendation": last.final_label == last.recommended_label if last.is_final else None,
                "count": len(hist), "code_changed_since_review": self._code_changed_since(fid, last.timestamp)}

    def _code_changed_since(self, fid: str, when: datetime) -> bool:
        f = self.findings.get(fid)
        changed = self.code_changed_at.get(f.snapshot_id or "") if f else None
        return bool(changed and changed > when)

    def pending(self) -> dict:
        """What a re-scan would cover: findings never analysed, and verdicts older than their code."""
        return {"not_analysed": sorted(fid for fid in self.findings if fid not in self.analyses),
                "stale": dict(sorted(self.stale.items()))}

    def list(self, verdict: Optional[str] = None, severity: Optional[str] = None, cwe: Optional[str] = None,
             app: Optional[str] = None, scan_type: Optional[str] = None, q: Optional[str] = None,
             review: Optional[str] = None, sort: str = "risk") -> list[dict]:
        rows = [self.row(f) for f in self.findings.values()]
        if verdict:
            rows = [r for r in rows if (r["verdict"] or "NONE") == VerdictLabel.from_any(verdict).value]
        if severity:
            rows = [r for r in rows if r["severity"] == severity.upper()]
        if cwe:
            rows = [r for r in rows if r["cwe"] == cwe.removeprefix("CWE-")]
        if app:
            rows = [r for r in rows if r["application_id"] == app]
        if scan_type:
            rows = [r for r in rows if (r["scan_type"] or "").lower() == scan_type.lower()]
        if review:
            rows = [r for r in rows if r["review"]["status"] == review]
        if q:
            ql = q.lower()
            rows = [r for r in rows if any(ql in str(r[k] or "").lower()
                                           for k in ("finding_id", "title", "location", "repository"))]
        keys = {"risk": lambda r: (-r["risk"], -Severity(r["severity"]).rank, r["finding_id"]),
                "severity": lambda r: (-Severity(r["severity"]).rank, r["finding_id"]),
                "fp": lambda r: (-(r["fp_confidence"] or 0), r["finding_id"]), "id": lambda r: r["finding_id"]}
        return sorted(rows, key=keys.get(sort, keys["risk"]))

    def dashboard(self) -> dict:
        rows = self.list()
        by = lambda key: {k: sum(1 for r in rows if (r[key] or "unknown") == k)  # noqa: E731
                          for k in sorted({r[key] or "unknown" for r in rows})}
        analysed = [r for r in rows if r["verdict"]]
        unique = [r for r in analysed if not r["duplicate_of"]]
        decided = sum(1 for r in unique if r["verdict"] != VerdictLabel.NEEDS_MANUAL_REVIEW.value)
        nmr = len(unique) - decided
        manual = len(unique) * ESTIMATE["manual_minutes_per_finding"]
        assisted = decided * ESTIMATE["minutes_when_decided"] + nmr * ESTIMATE["minutes_when_needs_review"]
        return {
            "total": len(rows), "analysed": len(analysed),
            "by_verdict": {lbl.value: sum(1 for r in rows if r["verdict"] == lbl.value) for lbl in VerdictLabel},
            "by_severity": by("severity"), "by_scan_type": by("scan_type"),
            "guard_triggered": sum(1 for r in rows if r["guard_triggered"]),
            "duplicates": sum(1 for r in rows if r["duplicate_of"]),
            "awaiting_review": sum(1 for r in rows if r["review"]["status"] == "awaiting review"),
            "queue": [r for r in rows if r["review"]["status"] != "reviewed"][:10],
            "time_saved_estimate": {"is_estimate": True, "minutes_manual": manual, "minutes_with_proofpath": assisted,
                                    "hours_saved": round((manual - assisted) / 60, 1), **ESTIMATE},
            "load_errors": list(self.load_errors),
        }

    def calibration(self) -> dict:
        """Pair the checked-in train/test ground-truth labels with available predictions."""
        label_values = [label.value for label in VerdictLabel]
        splits = {}
        labelled_ids: set[str] = set()
        for split in ("train", "test"):
            label_file = load_labels(split)
            records, missing_predictions = [], []
            for label in label_file.labels:
                labelled_ids.add(label.finding_id)
                finding = self.findings.get(label.finding_id)
                analysis = self.analyses.get(label.finding_id)
                if finding is None:
                    missing_predictions.append({"finding_id": label.finding_id, "reason": "finding_not_loaded"})
                    continue
                if analysis is None:
                    missing_predictions.append({"finding_id": label.finding_id, "reason": "not_analysed"})
                    continue
                records.append({
                    "finding_id": label.finding_id,
                    "fp_confidence": {"total": analysis.verdict.fp_confidence.total},
                    "verdict": {"label": analysis.verdict.label.value},
                    "label": label.label.value,
                })

            buckets = []
            for index, name in enumerate(("0-<20", "20-<40", "40-<60", "60-<80", "80-100")):
                in_bucket = [r for r in records
                             if min(int(r["fp_confidence"]["total"] // 20), 4) == index]
                label_counts = {label: sum(1 for r in in_bucket if r["label"] == label)
                                for label in label_values}
                agreement_count = sum(1 for r in in_bucket if r["verdict"]["label"] == r["label"])
                count = len(in_bucket)
                buckets.append({
                    "range": name,
                    "count": count,
                    "label_counts": label_counts,
                    "agreement_count": agreement_count,
                    "agreement_percent": round(100 * agreement_count / count, 1) if count else None,
                })

            splits[split] = {
                "source": f"labels_{split}.json",
                "note": label_file.note,
                "label_count": len(label_file.labels),
                "records": records,
                "missing_predictions": missing_predictions,
                "buckets": buckets,
            }

        unlabelled = []
        for finding_id, finding in sorted(self.findings.items()):
            if finding_id in labelled_ids:
                continue
            analysis = self.analyses.get(finding_id)
            unlabelled.append({
                "finding_id": finding_id,
                "fp_confidence": {"total": analysis.verdict.fp_confidence.total} if analysis else None,
                "verdict": {"label": analysis.verdict.label.value} if analysis else None,
                "label": None,
                "prediction_status": "available" if analysis else "not_analysed",
            })
        if "CASE-002" not in labelled_ids and "CASE-002" not in self.findings:
            unlabelled.append({
                "finding_id": "CASE-002",
                "fp_confidence": None,
                "verdict": None,
                "label": None,
                "prediction_status": "finding_not_loaded",
            })

        return {
            "fields": {
                "join": "finding_id",
                "confidence": "verdict.fp_confidence.total",
                "predicted_label": "verdict.label",
                "ground_truth_label": "labels_{split}.json: labels[].label",
            },
            "splits": splits,
            "unlabelled": unlabelled,
        }

    def detail(self, fid: str) -> dict:
        a = self.analysis(fid)
        inv = a.investigation
        if inv is None:  # the analysis failed for this finding: show the finding and the reason only
            f = self.findings[fid]
            return {"finding": f.model_dump(mode="json"), "row": self.row(f), "context": None,
                    "context_missing": [], "verification": None,
                    "location": {"message": a.verdict.why, "in_range": None, "lines": []},
                    "target_note": a.verdict.why, "dead_ends": [], "verdict": a.verdict.model_dump(mode="json"),
                    "decision_basis": a.decision.basis, "history": [], "pathless": False,
                    "review": self.review_state(fid)}
        return {
            "finding": inv.finding.model_dump(mode="json"),
            "row": self.row(inv.finding),
            "context": inv.enriched.context.model_dump(mode="json") if inv.enriched.context else None,
            "context_missing": inv.enriched.context.missing_fields() if inv.enriched.context else ["inventory record"],
            "verification": inv.enriched.verification.model_dump(mode="json"),
            "location": {"message": inv.location.message, "in_range": inv.location.in_range,
                         "lines": [{"n": n, "text": t, "flagged": fl} for n, t, fl in inv.location.lines]},
            "target_note": inv.paths.target_note if inv.paths else inv.location.message,
            "dead_ends": inv.paths.dead_ends if inv.paths else [],
            "verdict": a.verdict.model_dump(mode="json"),
            "decision_basis": a.decision.basis,
            "history": [h.__dict__ | {"disposition": h.disposition.value} for h in a.history
                        if h.relation != "NOT_APPLICABLE"],
            "pathless": a.signals.pathless,
            "review": self.review_state(fid),
        }

    def whatif(self, fid: str, path: str, content: str, actor: str = "demo") -> dict:
        """Live flip demo: re-analyse with one file edited in memory. Logged; never changes stored results."""
        from proofpath.whatif import what_if
        out = what_if(self.ws, self.findings[fid], self.analysis(fid), path, content)
        self.audit.append(actor, "WHAT_IF", fid, {"path": path, "before": out["before"]["label"],
                                                   "after": out["after"]["label"], "saved": False})
        return out

    def whatif_suggest(self, fid: str) -> Optional[dict]:
        from proofpath.whatif import suggest
        return suggest(self.ws, self.analysis(fid))

    def code(self, fid: str, path: str, start: int, end: int, context: int = 3) -> dict:
        """A snippet from the finding's snapshot, for evidence citations in the UI."""
        f = self.findings[fid]
        snap = self.ws.registry.get(f.snapshot_id)
        text = snap.read(path) if snap else None
        if text is None:
            raise KeyError(f"{path} is not in snapshot {f.snapshot_id}")
        lines = text.splitlines()
        lo, hi = max(1, start - context), min(len(lines), max(start, end) + context)
        return {"path": path, "lines": [{"n": n, "text": lines[n - 1], "flagged": start <= n <= max(start, end)}
                                        for n in range(lo, hi + 1)]}
