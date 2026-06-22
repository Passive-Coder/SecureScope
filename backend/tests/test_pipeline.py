from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app import pipeline as pipeline_module
from app.main import app
from app.models import FeedbackAction, ScanRequest
from app.pipeline import build_scan
from app.store import ScanStore

client = TestClient(app)


def write_vulnerable_repo(root: Path) -> Path:
    (root / "requirements.txt").write_text(
        "jinja2==3.1.2\npython-multipart==0.0.6\n",
        encoding="utf-8",
    )
    (root / "app.py").write_text(
        """
import os
from jinja2 import Environment

AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"


def search(request, cursor):
    user_id = request.args["id"]
    cursor.execute("SELECT * FROM accounts WHERE id = " + user_id)
    os.system("ping " + request.args["host"])
    return Environment().from_string(request.args["template"]).render()
""".strip(),
        encoding="utf-8",
    )
    return root


def test_pipeline_is_deterministic_for_same_repository(tmp_path: Path) -> None:
    repo = write_vulnerable_repo(tmp_path)
    request = ScanRequest(
        repository=str(repo),
        branch="main",
        fail_on="high",
    )
    moment = datetime(2026, 6, 7, tzinfo=timezone.utc)
    first = build_scan(request, now=moment)
    second = build_scan(request, now=moment)

    assert first.commit == second.commit
    assert first.score == second.score
    assert [finding.score for finding in first.findings] == [
        finding.score for finding in second.findings
    ]
    assert len(first.stages) == 7


def test_reachable_high_finding_fails_merge_gate(tmp_path: Path) -> None:
    repo = write_vulnerable_repo(tmp_path)
    scan = build_scan(
        ScanRequest(
            repository=str(repo),
            branch="main",
            fail_on="high",
        )
    )
    assert scan.verdict == "fail"
    assert scan.summary.reachable > 0
    assert scan.summary.fix_ready > 0


def test_api_scan_and_feedback_flow(tmp_path: Path) -> None:
    repo = write_vulnerable_repo(tmp_path)
    response = client.post(
        "/v1/scans",
        json={
            "repository": str(repo),
            "branch": "release",
            "fail_on": "critical",
        },
    )
    assert response.status_code == 201
    payload = response.json()
    assert payload["repository"] == str(repo)
    assert len(payload["stages"]) == 7
    assert payload["findings"]

    finding_id = payload["findings"][0]["id"]
    feedback = client.post(
        f"/v1/findings/{finding_id}/action",
        json={"action": "accepted"},
    )
    assert feedback.status_code == 200
    assert feedback.json()["action"] == "accepted"


def test_learning_weights_affect_future_scan_scores(
    tmp_path: Path, monkeypatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    write_vulnerable_repo(repo)
    local_store = ScanStore(tmp_path / "learn.db")
    monkeypatch.setattr(pipeline_module, "store", local_store)

    request = ScanRequest(repository=str(repo), branch="main", fail_on="high")
    first = build_scan(request, now=datetime(2026, 6, 7, tzinfo=timezone.utc))
    target = next(
        finding
        for finding in first.findings
        if finding.rule_id == "SS-SCA-PY-JINJA2-001"
    )

    local_store.add(first)
    assert local_store.record_action(target.id, FeedbackAction.rejected, None)
    learning = local_store.run_learning()
    second = build_scan(request, now=datetime(2026, 6, 8, tzinfo=timezone.utc))
    updated = next(
        finding
        for finding in second.findings
        if finding.rule_id == target.rule_id
    )

    assert learning.weights[target.rule_id] < 1.0
    assert updated.factors.rule_weight == learning.weights[target.rule_id]
    assert updated.score < target.score


def test_repository_validation_rejects_control_characters() -> None:
    response = client.post(
        "/v1/scans",
        json={
            "repository": "owner/repo\nmalicious",
            "branch": "main",
            "fail_on": "high",
        },
    )
    assert response.status_code == 422
