"""
Tests for AppSec Metrics Dashboard API
"""
import pytest
from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


def test_health():
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_summary_fields():
    r = client.get("/api/metrics/summary")
    assert r.status_code == 200
    data = r.json()
    for field in ("total_open", "critical_open", "high_open", "sla_breach_count", "mean_time_to_remediate_days"):
        assert field in data


def test_summary_totals_consistent():
    r = client.get("/api/metrics/summary")
    data = r.json()
    assert data["total_open"] == data["critical_open"] + data["high_open"] + data["medium_open"] + data["low_open"]


def test_trend_default_length():
    r = client.get("/api/metrics/trend")
    assert r.status_code == 200
    points = r.json()
    assert len(points) == 31  # 30 days + today


def test_trend_custom_length():
    r = client.get("/api/metrics/trend?days=7")
    assert len(r.json()) == 8


def test_leaderboard_sorted_by_open():
    r = client.get("/api/metrics/leaderboard")
    data = r.json()
    opens = [d["open_vulns"] for d in data]
    assert opens == sorted(opens)


def test_vuln_filter_severity():
    r = client.get("/api/vulnerabilities?severity=CRITICAL")
    data = r.json()
    assert all(v["severity"] == "CRITICAL" for v in data)


def test_vuln_filter_status():
    r = client.get("/api/vulnerabilities?status=RESOLVED")
    data = r.json()
    assert all(v["status"] == "RESOLVED" for v in data)


def test_by_tool_keys():
    r = client.get("/api/metrics/by-tool")
    data = r.json()
    assert "SAST" in data
    assert "open" in data["SAST"]
