"""Removing the real control must move the verdict off "likely false positive" (the two dangerous errors).

CASE-001: deleting the ownership check assertCanView leaves only "who is logged in" (CurrentUserResolver),
which is not authorisation for a record. CASE-017: printing the card number in clear while the e-mail stays
masked is partial masking, which is not "the logged object masks its sensitive fields". In-memory edits only
(what-if API), nothing on disk changes."""

import pytest
from fastapi.testclient import TestClient
from fixtures import needs_official

from proofpath import api
from proofpath.main import app
from proofpath.service import Service

IDS = ["CASE-001", "CASE-017"]


@pytest.fixture(scope="module")
def client():
    s = Service()
    api.SERVICE = s
    c = TestClient(app)
    c.post("/api/demo")
    s.start_analysis(IDS, background=False)
    return c, s


def _edit(c, s, fid, path, old, new):
    snap = s.ws.registry.get(s.findings[fid].snapshot_id)
    text = snap.read(path)
    assert old in text, (fid, path, old)
    return c.post(f"/api/findings/{fid}/whatif", json={"path": path, "content": text.replace(old, new)}).json()


@needs_official
@pytest.mark.parametrize("fid", IDS)
def test_unchanged_cases_stay_likely_false_positive(client, fid):
    _, s = client
    assert s.analysis(fid).verdict.label.value == "LIKELY_FALSE_POSITIVE"


@needs_official
def test_removing_the_ownership_check_is_not_a_false_positive(client):
    c, s = client
    r = _edit(c, s, "CASE-001", "ReportService.java", "accessPolicy.assertCanView(user, header);", "")
    assert r["after"]["label"] != "LIKELY_FALSE_POSITIVE", r["after"]


@needs_official
def test_card_number_in_clear_is_not_a_false_positive(client):
    c, s = client
    r = _edit(c, s, "CASE-017", "PaymentEvent.java", "SensitiveDataMasker.maskCardNumber(cardNumber)", "cardNumber")
    assert r["after"]["label"] != "LIKELY_FALSE_POSITIVE", r["after"]


@needs_official
def test_email_in_clear_is_not_a_false_positive(client):
    c, s = client
    r = _edit(c, s, "CASE-017", "PaymentEvent.java", "SensitiveDataMasker.maskEmail(cardholderEmail)",
              "cardholderEmail")
    assert r["after"]["label"] != "LIKELY_FALSE_POSITIVE", r["after"]
