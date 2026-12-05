"""Step 3: batch run with cache and timing (team synthetic data, works offline)."""

import json

from fixtures import Mem
from proofpath.batch import run_batch
from proofpath.context import Workspace
from proofpath.ingest import load_file
from proofpath.datapaths import DATA_DIR
from proofpath.verdict import analyse

WS = Workspace()
FINDINGS = load_file(DATA_DIR / "findings_dump.json").findings[:8]


def test_second_run_is_served_from_cache_and_identical(tmp_path):
    first = run_batch(WS, FINDINGS, tmp_path)
    second = run_batch(WS, FINDINGS, tmp_path)
    assert first.hits == 0 and second.hits == len(FINDINGS)
    assert [i.record for i in first.items] == [i.record for i in second.items]
    assert all(i.seconds >= 0 for i in second.items) and second.seconds >= 0


def test_cached_record_equals_a_fresh_analysis(tmp_path):
    run_batch(WS, FINDINGS, tmp_path)
    again = run_batch(WS, FINDINGS, tmp_path)
    for f, item in zip(FINDINGS, again.items):
        assert item.cached
        assert item.record == json.loads(analyse(WS, f).verdict.model_dump_json())


def test_changed_finding_is_analysed_again(tmp_path):
    run_batch(WS, FINDINGS[:2], tmp_path)
    moved = FINDINGS[0].model_copy(update={"line_number": FINDINGS[0].line_number + 1})
    res = run_batch(WS, [moved, FINDINGS[1]], tmp_path)
    assert [i.cached for i in res.items] == [False, True]


def test_changed_snapshot_file_is_analysed_again(tmp_path):
    from proofpath.models import Finding

    files = {"A.java": "package p; public class A { void f(String s) { System.out.println(s); } }"}

    class Reg:
        def __init__(self, snap):
            self.snap = snap

        def get(self, sid):
            return self.snap if sid == "mem" else None

        def ids(self):
            return ["mem"]

    f = Finding(finding_id="T-1", application_id="APP-T", cwe="79", severity="LOW", title="t", file_path="A.java",
                line_number=1, end_line=1, snapshot_id="mem")
    ws1 = Workspace(registry=Reg(Mem(files)))
    assert run_batch(ws1, [f], tmp_path).hits == 0
    assert run_batch(ws1, [f], tmp_path).hits == 1
    ws2 = Workspace(registry=Reg(Mem({"A.java": files["A.java"].replace("println(s)", "println(s.trim())")})))
    assert run_batch(ws2, [f], tmp_path).hits == 0


def test_no_cache_dir_still_runs(tmp_path):
    res = run_batch(WS, FINDINGS[:1], None)
    assert res.hits == 0 and len(res.items) == 1


def test_command_line_writes_records(tmp_path, capsys):
    import importlib.util
    from pathlib import Path

    spec = importlib.util.spec_from_file_location("batch_run", Path(__file__).parents[1] / "scripts" / "batch_run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out = tmp_path / "r.json"
    assert mod.main(["--cache", str(tmp_path / "c"), "--out", str(out), "--csv", str(tmp_path / "r.csv"), "--quiet"]) == 0
    assert len(json.loads(out.read_text())) > 0
    assert "from cache" in capsys.readouterr().out


def _batch_main():
    import importlib.util
    from pathlib import Path

    spec = importlib.util.spec_from_file_location("batch_run", Path(__file__).parents[1] / "scripts" / "batch_run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.main


def test_several_scan_files_and_code_folders_give_the_same_records_as_one_dataset(tmp_path, capsys):
    from proofpath.datapaths import REPOS_DIR

    rows = json.loads((DATA_DIR / "findings_dump.json").read_text())["findings"][:10]
    (tmp_path / "a.json").write_text(json.dumps(rows[:6]))
    (tmp_path / "b.json").write_text(json.dumps(rows[4:]))  # overlaps: first copy kept
    main = _batch_main()
    folders = sorted(p for p in REPOS_DIR.iterdir() if p.is_dir())
    args = ["--findings", str(tmp_path / "a.json"), "--findings", str(tmp_path / "b.json"),
            "--code", str(folders[0]), "--code", f"{folders[1].name}={folders[1]}",
            "--inventory", str(DATA_DIR / "inventory.json"), "--no-cache", "--quiet"]
    for extra in folders[2:]:
        args += ["--code", str(extra)]
    assert main(args + ["--out", str(tmp_path / "split.json")]) == 0
    out = capsys.readouterr().out
    assert "already loaded from an earlier file" in out and "Loaded 10 finding(s) from 2 file(s)" in out
    split = {r["finding_id"]: r for r in json.loads((tmp_path / "split.json").read_text())}
    fresh = {f.finding_id: json.loads(analyse(WS, f).verdict.model_dump_json())
             for f in load_file(DATA_DIR / "findings_dump.json").findings[:10]}
    assert split == fresh


def test_missing_code_folder_is_reported_before_the_run(tmp_path, capsys):
    rows = json.loads((DATA_DIR / "findings_dump.json").read_text())["findings"][:1]
    rows[0]["repository_name"] = rows[0]["repository_name"] + "x"
    (tmp_path / "a.json").write_text(json.dumps(rows))
    assert _batch_main()(["--findings", str(tmp_path / "a.json"), "--no-cache", "--quiet",
                          "--out", str(tmp_path / "o.json")]) == 0
    assert "did you mean" in capsys.readouterr().out


def test_two_code_folders_with_one_name_are_refused(tmp_path, capsys):
    (tmp_path / "x" / "repo").mkdir(parents=True)
    (tmp_path / "y" / "repo").mkdir(parents=True)
    assert _batch_main()(["--code", str(tmp_path / "x" / "repo"), "--code", str(tmp_path / "y" / "repo"),
                          "--no-cache", "--quiet", "--out", str(tmp_path / "o.json")]) == 2
    assert "both named 'repo'" in capsys.readouterr().err
