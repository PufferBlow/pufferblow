"""The status page's parts: storage, scheduled jobs, backups, and adding up what several workers saw."""

from __future__ import annotations

import os
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from pufferblow.services.health import details, workers
from pufferblow.services.health.monitor import (
    HealthMonitor,
    LatencyRecorder,
    combine_latency,
)

NOW = 1_800_000_000.0


def _export(*values: float, at: float = NOW, times: int = 1) -> list:
    recorder = LatencyRecorder(lambda: at)
    for value in values * times:
        recorder.record(value)
    return recorder.export()


def test_one_workers_latency_reads_the_same_as_before():
    recorder = LatencyRecorder(lambda: NOW)
    for value in (10, 20, 30, 400):
        recorder.record(value)
    combined = combine_latency([recorder.export()], NOW)
    assert combined.pop("series") == recorder.series()
    assert combined == recorder.summary()


def test_a_busy_worker_counts_for_more_than_a_quiet_one():
    busy, quiet = _export(10, times=5000), _export(900, times=50)
    combined = combine_latency([busy, quiet], NOW)
    assert combined["samples"] == 5050
    assert combined["p50"] == 10 and combined["p95"] == 10  # 900 ms is 1% of requests
    assert [point["count"] for point in combined["series"]] == [5050]


def test_a_day_old_bucket_from_another_worker_is_left_out():
    old = _export(5, at=NOW - 25 * 3600)
    assert combine_latency([old], NOW)["series"] == []
    assert combine_latency([], NOW)["p95"] == 0


def test_workers_read_each_other_and_forget_the_ones_that_are_gone(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(workers.tempfile, "gettempdir", lambda: str(tmp_path))
    workers.publish("7575", {"connections": 1})
    assert workers.others("7575") == []  # not its own

    [mine] = tmp_path.glob("*/*.json")
    mine.rename(mine.with_name("1.json"))
    assert workers.others("7575") == [{"connections": 1}]
    assert workers.others("7576") == []  # another server on this machine

    gone = mine.with_name("1.json")
    os.utime(gone, (0, 0))
    assert workers.others("7575") == [] and not gone.exists()


def _manager(**stats) -> SimpleNamespace:
    return SimpleNamespace(
        tasks={
            "storage_cleanup": {"enabled": True, "interval_hours": 24, "next_run": None}
        },
        task_stats={"storage_cleanup": stats},
        running_tasks={},
    )


def test_a_job_is_failing_only_while_its_last_try_failed():
    now = datetime.now()
    earlier = now - timedelta(hours=1)
    failing = details.jobs(_manager(last_run=earlier, last_failed_at=now))
    recovered = details.jobs(_manager(last_run=now, last_failed_at=earlier))
    assert failing[0]["failing"] and not recovered[0]["failing"]
    assert failing[0]["every_minutes"] == 1440 and "error" not in failing[0]

    [merged] = workers.merge_jobs([failing, recovered])
    assert merged["last_run"] == recovered[0]["last_run"]


def test_the_last_backup_is_known_after_a_restart(tmp_path):
    (tmp_path / "pufferblow_backup_20261230_000000.dump").write_bytes(b"x")
    config = SimpleNamespace(BACKUP_ENABLED=True, BACKUP_PATH=str(tmp_path))
    assert details.backup(config, [])["last_at"]
    assert details.backup(SimpleNamespace(BACKUP_PATH=str(tmp_path / "no")), []) == {
        "enabled": False,
        "mode": "file",
        "last_at": None,
        "every_hours": 24,
    }


def test_the_same_trouble_seen_by_two_workers_is_told_once():
    def incident(title, second):
        return {"title": title, "started_at": f"2026-12-30T10:00:{second:02}+00:00"}

    kept = details.distinct_incidents(
        [incident("a", 5), incident("a", 1), incident("b", 1)]
    )
    assert [i["title"] for i in kept] == ["a", "b"]


@pytest.fixture
def broken_storage(client, monkeypatch):
    from pufferblow.core.bootstrap import api_initializer

    backend = SimpleNamespace(check_ready=lambda: "The storage folder is missing")
    monkeypatch.setattr(
        api_initializer, "storage_manager", SimpleNamespace(backend=backend)
    )
    monkeypatch.setattr(details, "_probe", None)


def test_storage_that_cannot_save_makes_the_instance_degraded(client, broken_storage):
    body = client.get("/healthz").json()
    assert body["status"] == "degraded"
    assert body["storage"] == {"error": "The storage folder is missing"}

    database = SimpleNamespace(
        record_health_check=lambda day, ok: None,
        current_health_incident=lambda: None,
        open_health_incident=lambda title, text: opened.append(title),
    )
    opened: list[str] = []
    HealthMonitor(lambda: NOW).sample(database, body)
    assert "storage" in opened[0]
