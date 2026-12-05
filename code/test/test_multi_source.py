"""Any number of scan files and code folders: accumulation, name-mismatch warnings, safe code upload."""

import base64
import io
import json
import stat
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from proofpath import api
from proofpath.code_upload import CodeUploadError, unpack_zip
from proofpath.context import Workspace
from proofpath.main import app
from proofpath.repos import RepoRegistry
from proofpath.service import Service

TIX = "src/main/java/com/t35/synthetic/tickets/transfer/TicketTransferRepository.java"
SVC_JAVA = """package acme.billing;
public class InvoiceService {
  private final InvoiceRepo repo = new InvoiceRepo();
  public Object show(String id) { return repo.byId(id); }
}
"""
REPO_JAVA = """package acme.billing;
public class InvoiceRepo {
  public Object byId(String id) {
    return jdbc.query("select * from invoice where id = '" + id + "'");
  }
}
"""


def zip_bytes(files: dict, links: dict | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            z.writestr(name, text)
        for name, target in (links or {}).items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(info, target)
    return buf.getvalue()


def finding(fid, repo, app="APP-T35-TIX", path=TIX, line=20, cwe="639"):
    return {"finding_id": fid, "application_id": app, "cwe": cwe, "title": "t", "severity": "HIGH",
            "scan_type": "SAST", "file_path": path, "line_number": line, "repository_name": repo}


@pytest.fixture()
def svc(tmp_path):
    return Service(ws=Workspace(registry=RepoRegistry(upload_root=tmp_path / "uploads")))


# ------------------------------------------------------------------ several scan files


def test_scan_files_accumulate_and_report_duplicates_across_files(svc):
    a = svc.upload(json.dumps([finding("S-1", "event-ticketing"), finding("S-2", "event-ticketing", line=21)]),
                   "scan-a.json")
    b = svc.upload(json.dumps({"findings": [finding("S-2", "event-ticketing", line=99),  # same id: first kept
                                            finding("S-3", "event-ticketing")]}), "scan-b.json")  # same spot as S-1
    csv_text = ("finding_id,application_id,cwe,file_path,line_number,repository_name\n"
                "S-4,APP-T35-LAB,862,x.java,3,lab-scheduler\n")
    c = svc.upload(csv_text, "scan-c.csv")
    assert (a["loaded"], b["loaded"], c["loaded"]) == (2, 1, 1)
    assert b["needs_rescan"] and b["rescan_finding_ids"] == ["S-3"] and b["prompt"] == "1 new finding(s) loaded. Analyse them?"
    assert svc.pending()["not_analysed"] == ["S-1", "S-2", "S-3", "S-4"]
    assert sorted(svc.findings) == ["S-1", "S-2", "S-3", "S-4"]
    assert svc.findings["S-2"].line_number == 21 and any("S-2: already loaded" in e for e in b["errors"])
    assert b["duplicates"] == ["S-3"] and svc.findings["S-3"].duplicate_of == "S-1"
    assert {f.snapshot_id for f in svc.findings.values()} == {"event-ticketing", "lab-scheduler"}
    assert a["warnings"] == [] and b["warnings"] == []


def test_upload_warns_about_unknown_code_folder_and_application_with_closest_name(svc):
    r = svc.upload(json.dumps([finding("W-1", "event-tiketing"), finding("W-2", "Event-Ticketing"),
                               finding("W-3", "event-ticketing", app="APP-T35-TIK"),
                               finding("W-4", "nothing-like-it")]), "scan.json")
    assert r["loaded"] == 4
    by = {(u["finding_id"], u["field"]): u for u in r["unmatched"]}
    assert by[("W-1", "repository_name")]["closest"] == "event-ticketing"
    assert by[("W-2", "repository_name")]["closest"] == "event-ticketing"
    assert by[("W-3", "application_id")]["closest"] == "APP-T35-TIX"
    assert by[("W-4", "repository_name")]["closest"] is None
    assert any("did you mean 'event-ticketing'" in w for w in r["warnings"])


# ------------------------------------------------------------------ several code folders


def test_uploaded_code_folders_coexist_and_match_findings_loaded_earlier(svc):
    svc.upload(json.dumps([finding("C-1", "billing", app=None, path="src/acme/billing/InvoiceRepo.java",
                                   line=4, cwe="89")]), "scan.json")
    assert [u["field"] for u in svc.unmatched()][:1] == ["repository_name"]
    one = svc.upload_code("billing", zip_bytes({"billing-main/src/acme/billing/InvoiceRepo.java": REPO_JAVA,
                                                "billing-main/src/acme/billing/InvoiceService.java": SVC_JAVA}))
    two = svc.upload_code("payments", zip_bytes({"src/Pay.java": "package p; public class Pay {}"}))
    assert one["stripped_folder"] == "billing-main" and one["java_files"] == 2
    assert one["rescan_finding_ids"] == ["C-1"] and one["stale_verdicts"] == []  # never analysed: nothing stale
    assert two["rescan_finding_ids"] == [] and two["needs_rescan"] is False and two["prompt"] is None
    reg = svc.ws.registry
    assert {"billing", "payments", "event-ticketing", "lab-scheduler"} <= set(reg.ids())
    assert reg.get("billing").read("src/acme/billing/InvoiceRepo.java") == REPO_JAVA
    assert not [u for u in svc.unmatched() if u["field"] == "repository_name"]
    svc.start_analysis(background=False)
    assert svc.analyses["C-1"].investigation.location.in_range


def test_replacing_uploaded_code_needs_replace_and_drops_old_analysis(svc):
    svc.upload(json.dumps([finding("R-1", "billing", app=None, path="src/acme/billing/InvoiceRepo.java",
                                   line=4, cwe="89")]), "scan.json")
    svc.upload_code("billing", zip_bytes({"src/acme/billing/InvoiceRepo.java": REPO_JAVA}))
    svc.start_analysis(background=False)
    assert "R-1" in svc.analyses
    with pytest.raises(FileExistsError):
        svc.upload_code("billing", zip_bytes({"src/acme/billing/InvoiceRepo.java": "// v2"}))
    old_verdict = svc.analyses["R-1"].verdict
    svc.review("R-1", "accept recommendation", "Priya", final_label=old_verdict.label.value, notes="checked")
    r = svc.upload_code("billing", zip_bytes({"src/acme/billing/InvoiceRepo.java": "// v2"}), replace=True)
    assert r["replaced"] and svc.ws.registry.get("billing").read("src/acme/billing/InvoiceRepo.java") == "// v2"
    # nothing changes until someone re-scans: verdict and review are kept, only marked
    assert r["needs_rescan"] and r["rescan_finding_ids"] == ["R-1"] and r["stale_verdicts"] == ["R-1"]
    assert r["prompt"] == "Code for billing updated: 1 finding(s) affected. Re-scan?"
    assert svc.analyses["R-1"].verdict is old_verdict
    row = svc.row(svc.findings["R-1"])
    assert row["stale"] and row["review"]["code_changed_since_review"] and row["review"]["notes"] == "checked"
    assert svc.pending()["stale"] == {"R-1": row["stale"]}
    svc.start_analysis(["R-1"], background=False)  # the user pressed re-scan
    row = svc.row(svc.findings["R-1"])
    assert row["stale"] is None and row["review"]["code_changed_since_review"] and len(svc.reviews["R-1"]) == 1


def test_supplied_samples_cannot_be_replaced(svc):
    with pytest.raises(FileExistsError):
        svc.upload_code("event-ticketing", zip_bytes({"a.java": "x"}), replace=True)


def test_uploaded_code_is_found_again_after_a_restart(tmp_path):
    root = tmp_path / "uploads"
    Service(ws=Workspace(registry=RepoRegistry(upload_root=root))).upload_code("keep", zip_bytes({"A.java": "x"}))
    assert RepoRegistry(upload_root=root).get("keep") is not None


# ------------------------------------------------------------------ untrusted zips


@pytest.mark.parametrize("files,links,why", [
    ({"../evil.java": "x"}, None, "'..'"),
    ({"/etc/evil.java": "x"}, None, "absolute"),
    ({"ok/../../evil.java": "x"}, None, "'..'"),
    ({"C:/evil.java": "x"}, None, "absolute"),
    ({"a.java": "x"}, {"link.java": "/etc/passwd"}, "link"),
    ({}, None, "no files"),
])
def test_unsafe_zips_are_refused_and_nothing_is_written(tmp_path, files, links, why):
    root = tmp_path / "up"
    with pytest.raises(CodeUploadError, match=why):
        unpack_zip(zip_bytes(files, links), root, "x")
    assert not root.exists() or list(root.iterdir()) == []  # no folder, no leftover temp folder
    assert not (tmp_path / "evil.java").exists()


def test_zip_bombs_and_oversize_are_refused(tmp_path, monkeypatch):
    from proofpath import code_upload
    bomb = zip_bytes({"big.java": "a" * 5_000_000})  # compresses about 1000x
    with pytest.raises(CodeUploadError, match="expands"):
        unpack_zip(bomb, tmp_path, "b")
    monkeypatch.setattr(code_upload, "MAX_TOTAL_BYTES", 10)
    with pytest.raises(CodeUploadError, match="more than"):
        unpack_zip(zip_bytes({"a.java": "x" * 20}), tmp_path, "c")
    monkeypatch.setattr(code_upload, "MAX_FILES", 1)
    with pytest.raises(CodeUploadError, match="more than 1 files"):
        unpack_zip(zip_bytes({"a.java": "x", "b.java": "y"}), tmp_path, "d")
    with pytest.raises(CodeUploadError, match="not a valid zip"):
        unpack_zip(b"not a zip", tmp_path, "e")
    assert sorted(p.name for p in tmp_path.iterdir()) == []


@pytest.mark.parametrize("name", ["", "..", ".hidden", "a/b", "a b", "x" * 65, "../up"])
def test_bad_folder_names_are_refused(tmp_path, name):
    with pytest.raises(CodeUploadError):
        unpack_zip(zip_bytes({"a.java": "x"}), tmp_path, name)


# ------------------------------------------------------------------ API


def test_code_upload_api(tmp_path, monkeypatch):
    s = Service(ws=Workspace(registry=RepoRegistry(upload_root=tmp_path / "uploads")))
    monkeypatch.setattr(api, "SERVICE", s)
    client = TestClient(app)
    body = {"name": "billing", "content_base64": base64.b64encode(zip_bytes({"src/A.java": REPO_JAVA})).decode()}
    r = client.post("/api/code", json=body)
    assert r.status_code == 200 and r.json()["files"] == 1
    assert client.post("/api/code", json=body).status_code == 409
    assert client.post("/api/code", json={**body, "replace": True}).status_code == 200
    bad = {"name": "x", "content_base64": base64.b64encode(zip_bytes({"../e.java": "x"})).decode()}
    assert client.post("/api/code", json=bad).status_code == 400
    assert client.post("/api/code", json={"name": "x", "content_base64": "%%%"}).status_code == 400
    assert any(r["snapshot_id"] == "billing" for r in client.get("/api/repos").json())
    client.post("/api/upload", json={"filename": "s.json", "content": json.dumps([finding("A-1", "biling")])})
    um = client.get("/api/unmatched").json()
    assert any(u["finding_id"] == "A-1" and u["closest"] == "billing" for u in um)
    assert client.get("/api/pending").json()["not_analysed"] == ["A-1"]


def test_inventories_merge_and_conflicts_are_refused():
    from proofpath.schemas import load_inventory, merge_inventories
    inv = load_inventory()
    assert merge_inventories([inv, inv]).by_id().keys() == inv.by_id().keys()
    first = inv.applications[0]
    other = inv.model_copy(update={"applications": [first.model_copy(update={"hosting_zone": "elsewhere"})]})
    with pytest.raises(ValueError, match="described differently"):
        merge_inventories([inv, other])
