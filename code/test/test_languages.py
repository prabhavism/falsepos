"""Language adapters: one interface, Java plus a small Python adapter."""

from fixtures import Mem, investigate
from proofpath.callgraph import build_index, mkey
from proofpath.languages import ADAPTERS, BY_NAME, LanguageAdapter, adapter_for, index_file
from proofpath.models import EntryPointKind
from proofpath.paths import analyse_paths

APP = '''from fastapi import FastAPI
from service import ReportService

app = FastAPI()
svc = ReportService()


@app.get("/reports/{rid}")
def show(rid: str):
    return svc.load(rid)


@app.route("/reports", methods=["POST"])
def create(body: dict):
    return svc.save(body)
'''

SERVICE = '''from repo import ReportRepo


class ReportService:
    def __init__(self):
        self.repo = ReportRepo()

    def load(self, rid):
        return self.repo.find(rid)

    def save(self, body):
        return self.repo.insert(body)
'''

REPO = '''import sqlite3


class ReportRepo:
    def find(self, rid):
        conn = sqlite3.connect("r.db")
        return conn.execute("select * from reports where id = '" + rid + "'").fetchone()

    def insert(self, body):
        return None
'''

FILES = {"app.py": APP, "service.py": SERVICE, "repo.py": REPO}


def test_every_adapter_meets_the_interface_and_files_route_by_extension():
    assert {a.name for a in ADAPTERS} == {"java", "python"}
    for a in ADAPTERS:
        assert isinstance(a, LanguageAdapter)
        assert BY_NAME[a.name] is a
    assert adapter_for("src/A.java").name == "java"
    assert adapter_for("pkg/app.py").name == "python"
    assert adapter_for("README.md") is None


def test_index_file_tags_language():
    assert index_file("A.java", "package p; public class A { void f() {} }").language == "java"
    fi = index_file("repo.py", REPO)
    assert fi.language == "python" and fi.parser == "python-ast"
    (t,) = fi.types
    assert t.name == "ReportRepo" and [m.name for m in t.methods] == ["find", "insert"]


def test_python_routes_are_http_entry_points():
    ix = build_index(Mem(FILES))
    http = {e.label for e in ix.entry_points if e.kind is EntryPointKind.HTTP_ENDPOINT}
    assert http == {"GET /reports/{rid}", "POST /reports"}


def test_python_calls_resolve_through_module_globals_and_self_fields():
    ix = build_index(Mem(FILES))
    (find,) = ix.find_method("ReportRepo.find")
    assert sorted(e.caller.qualified for e in ix.callers[mkey(find)]) == ["ReportService.load"]
    (load,) = ix.find_method("ReportService.load")
    assert sorted(e.caller.qualified for e in ix.callers[mkey(load)]) == ["app.show"]
    # stdlib / framework calls are not reported as missing code
    assert not [g for g in ix.gaps if "sqlite3" in g.symbol or "fastapi" in g.symbol]


def test_python_flagged_line_traces_back_to_the_route():
    ix = build_index(Mem(FILES))
    line = Mem(FILES).line_of("repo.py", "conn.execute")
    pa = analyse_paths(ix, "repo.py", line, line, cwe="89")
    (trace,) = pa.paths
    assert trace.entry_point == "GET /reports/{rid}"
    assert [st.symbol for st in trace.steps] == ["app.show", "ReportService.load", "ReportRepo.find"]
    assert trace.status.value == "UNGUARDED" and trace.gaps == []


def test_full_investigation_runs_on_python_without_error():
    line = Mem(FILES).line_of("repo.py", "conn.execute")
    inv, _ = investigate(FILES, "repo.py", line, cwe="89")
    assert inv is not None
