import threading
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from fastapi.testclient import TestClient

from devsec.api import create_app
from devsec.ci import REPO
from devsec.database import CIIncident, RerunDecision
from devsec.reruns import decide, synchronize_reruns
from test_pipeline import config, login


@pytest.fixture
def app(config, monkeypatch):
    monkeypatch.setenv("DEVSEC_RERUN_TOKEN", "test-local")
    app = create_app(config)
    with app.state.sessions.begin() as db:
        db.add(CIIncident(run_id=7,attempt=1,repo=REPO,branch="demo-ci",sha="a"*40,job="j",step="s",
                          test="",evidence="",updated="2026-12-01T00:00:00Z"))
    return app


def remote_run():
    return dict(head_sha="a"*40, run_attempt=1, status="completed", conclusion="failure",
                path=".github/workflows/tests.yml",head_repository={"full_name":REPO})


def test_api_refusal_is_authenticated_and_final(app, config):
    api = TestClient(app)
    path = "/ci/incidents/7/1/rerun/"
    assert api.post(path+"approve").status_code == 401
    login(api)
    assert api.post(path+"approve").status_code == 403
    origin = {"Origin":config["api_url"]}
    assert api.post(path+"refuse",headers=origin).json()["state"] == "refused"
    assert api.post(path+"approve",headers=origin).json()["state"] == "refused"
    audit = api.get("/ci/incidents").json()["items"][0]["decision"]
    assert audit["operator"] == config["admin_username"] and audit["decided"]


def test_single_submission_and_result(app):
    started = threading.Event()
    finish = threading.Event()
    submitted = []
    def remote(req):
        if req.method == "POST":
            submitted.append(req.url.path)
            started.set()
            assert finish.wait(10)
            return httpx.Response(201)
        if req.url.path.endswith("/attempts/2"):
            return httpx.Response(200,json={"status":"completed","conclusion":"success"})
        return httpx.Response(200,json=remote_run())
    with httpx.Client(transport=httpx.MockTransport(remote)) as client, ThreadPoolExecutor() as pool:
        args = (app.state.sessions,7,1,"admin",True,client)
        first = pool.submit(decide,*args)
        assert started.wait(10)
        try:
            assert decide(*args)["state"] == "submitting"
        finally:
            finish.set()
        assert first.result()["state"] == "accepted"
        synchronize_reruns(client, app.state.sessions, {})
    with app.state.sessions() as db:
        assert db.get(RerunDecision,(7,1)).conclusion == "success"
    assert len(submitted)==1 and submitted[0].endswith("/rerun-failed-jobs")


@pytest.mark.parametrize("case,result",[("stale","rejected"),("fork","rejected"),("timeout","uncertain")])
def test_stale_or_uncertain_no_resend(app, case, result):
    calls=[]
    def remote(req):
        if req.method == "POST":
            calls.append(True)
            raise httpx.ReadTimeout("test")
        data=remote_run()
        if case=="stale":
            data["run_attempt"]=2
        elif case=="fork":
            data["head_repository"]=None
        return httpx.Response(200,json=data)
    with httpx.Client(transport=httpx.MockTransport(remote)) as client:
        for _ in range(2):
            assert decide(app.state.sessions,7,1,"admin",True,client)["state"]==result
    assert len(calls)==(case=="timeout")
