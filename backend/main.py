"""
AppSec Metrics Dashboard — Backend API
FastAPI service that aggregates vulnerability data from multiple sources
and exposes metrics for the security dashboard.
"""

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional, Dict
from datetime import datetime, timedelta
import random
import math

app = FastAPI(title="AppSec Metrics API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── Data Models ─────────────────────────────────────────────────────────────

class Vulnerability(BaseModel):
    id: str
    title: str
    severity: str           # CRITICAL / HIGH / MEDIUM / LOW
    status: str             # OPEN / IN_PROGRESS / RESOLVED / WONT_FIX
    team: str
    repo: str
    discovered_date: str
    resolved_date: Optional[str] = None
    days_open: int
    cve_id: Optional[str] = None
    tool: str               # scanner that found it: SAST / DAST / SCA / PENTEST


class MetricsSummary(BaseModel):
    total_open: int
    critical_open: int
    high_open: int
    medium_open: int
    low_open: int
    resolved_last_30d: int
    mean_time_to_remediate_days: float
    sla_breach_count: int


class TrendPoint(BaseModel):
    date: str
    critical: int
    high: int
    medium: int
    low: int


class TeamLeaderboard(BaseModel):
    team: str
    open_vulns: int
    resolved_last_30d: int
    mttr_days: float
    sla_compliance_pct: float


# ─── SLA Policy ──────────────────────────────────────────────────────────────

SLA_DAYS = {"CRITICAL": 3, "HIGH": 14, "MEDIUM": 30, "LOW": 90}

TEAMS = ["Platform", "Data Engineering", "Frontend", "API Gateway", "Identity", "Infrastructure"]
REPOS = ["core-api", "auth-service", "data-pipeline", "web-app", "k8s-configs", "ml-platform"]
TOOLS = ["SAST", "DAST", "SCA", "PENTEST", "BUG_BOUNTY"]
CVES = [None, None, None, "CVE-2024-1234", "CVE-2024-5678", "CVE-2023-9012"]


def _random_date(days_back_max=180) -> datetime:
    return datetime.utcnow() - timedelta(days=random.randint(0, days_back_max))


def _generate_mock_vulns(n=120) -> List[dict]:
    """Generate reproducible mock vulnerability data."""
    random.seed(42)
    vulns = []
    severities = ["CRITICAL"] * 8 + ["HIGH"] * 25 + ["MEDIUM"] * 50 + ["LOW"] * 37
    statuses_weights = ["OPEN"] * 50 + ["IN_PROGRESS"] * 20 + ["RESOLVED"] * 25 + ["WONT_FIX"] * 5

    for i in range(n):
        severity = severities[i % len(severities)]
        status = random.choice(statuses_weights)
        discovered = _random_date(180)
        resolved = None
        if status == "RESOLVED":
            resolved = discovered + timedelta(days=random.randint(1, SLA_DAYS[severity] * 2))
        days_open = (datetime.utcnow() - discovered).days if status != "RESOLVED" else (resolved - discovered).days

        vulns.append({
            "id": f"VULN-{1000 + i}",
            "title": random.choice([
                "SQL Injection in user search endpoint",
                "Hardcoded AWS credential in config",
                "Insecure deserialization in job queue",
                "Missing auth on admin route",
                "Outdated dependency with known CVE",
                "SSRF in webhook handler",
                "Broken object-level authorization",
                "Sensitive data in error response",
                "Weak JWT signing algorithm",
                "Path traversal in file download",
            ]),
            "severity": severity,
            "status": status,
            "team": random.choice(TEAMS),
            "repo": random.choice(REPOS),
            "discovered_date": discovered.strftime("%Y-%m-%d"),
            "resolved_date": resolved.strftime("%Y-%m-%d") if resolved else None,
            "days_open": days_open,
            "cve_id": random.choice(CVES),
            "tool": random.choice(TOOLS),
        })
    return vulns


VULNS = _generate_mock_vulns()


# ─── Routes ──────────────────────────────────────────────────────────────────

@app.get("/api/health")
def health():
    return {"status": "ok", "timestamp": datetime.utcnow().isoformat()}


@app.get("/api/vulnerabilities", response_model=List[Vulnerability])
def get_vulnerabilities(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    team: Optional[str] = None,
    tool: Optional[str] = None,
):
    data = VULNS
    if severity:
        data = [v for v in data if v["severity"] == severity.upper()]
    if status:
        data = [v for v in data if v["status"] == status.upper()]
    if team:
        data = [v for v in data if v["team"] == team]
    if tool:
        data = [v for v in data if v["tool"] == tool.upper()]
    return data


@app.get("/api/metrics/summary", response_model=MetricsSummary)
def get_summary():
    open_vulns = [v for v in VULNS if v["status"] in ("OPEN", "IN_PROGRESS")]
    resolved_recent = [
        v for v in VULNS
        if v["status"] == "RESOLVED" and v["resolved_date"]
        and (datetime.utcnow() - datetime.strptime(v["resolved_date"], "%Y-%m-%d")).days <= 30
    ]
    mttr_values = [v["days_open"] for v in VULNS if v["status"] == "RESOLVED"]
    mttr = sum(mttr_values) / len(mttr_values) if mttr_values else 0

    breaches = sum(
        1 for v in open_vulns
        if v["days_open"] > SLA_DAYS.get(v["severity"], 9999)
    )

    return MetricsSummary(
        total_open=len(open_vulns),
        critical_open=sum(1 for v in open_vulns if v["severity"] == "CRITICAL"),
        high_open=sum(1 for v in open_vulns if v["severity"] == "HIGH"),
        medium_open=sum(1 for v in open_vulns if v["severity"] == "MEDIUM"),
        low_open=sum(1 for v in open_vulns if v["severity"] == "LOW"),
        resolved_last_30d=len(resolved_recent),
        mean_time_to_remediate_days=round(mttr, 1),
        sla_breach_count=breaches,
    )


@app.get("/api/metrics/trend", response_model=List[TrendPoint])
def get_trend(days: int = Query(30, ge=7, le=90)):
    """Return daily open vulnerability counts for the last N days."""
    points = []
    for i in range(days, -1, -1):
        date = datetime.utcnow() - timedelta(days=i)
        date_str = date.strftime("%Y-%m-%d")
        open_on_date = [
            v for v in VULNS
            if v["discovered_date"] <= date_str
            and (v["resolved_date"] is None or v["resolved_date"] > date_str)
        ]
        points.append(TrendPoint(
            date=date_str,
            critical=sum(1 for v in open_on_date if v["severity"] == "CRITICAL"),
            high=sum(1 for v in open_on_date if v["severity"] == "HIGH"),
            medium=sum(1 for v in open_on_date if v["severity"] == "MEDIUM"),
            low=sum(1 for v in open_on_date if v["severity"] == "LOW"),
        ))
    return points


@app.get("/api/metrics/leaderboard", response_model=List[TeamLeaderboard])
def get_leaderboard():
    results = []
    for team in TEAMS:
        team_vulns = [v for v in VULNS if v["team"] == team]
        open_v = [v for v in team_vulns if v["status"] in ("OPEN", "IN_PROGRESS")]
        resolved_v = [v for v in team_vulns if v["status"] == "RESOLVED"]
        resolved_recent = [
            v for v in resolved_v
            if v["resolved_date"]
            and (datetime.utcnow() - datetime.strptime(v["resolved_date"], "%Y-%m-%d")).days <= 30
        ]
        mttr_vals = [v["days_open"] for v in resolved_v]
        mttr = round(sum(mttr_vals) / len(mttr_vals), 1) if mttr_vals else 0

        on_time = sum(
            1 for v in resolved_v
            if v["days_open"] <= SLA_DAYS.get(v["severity"], 9999)
        )
        sla_pct = round((on_time / len(resolved_v) * 100) if resolved_v else 100, 1)

        results.append(TeamLeaderboard(
            team=team,
            open_vulns=len(open_v),
            resolved_last_30d=len(resolved_recent),
            mttr_days=mttr,
            sla_compliance_pct=sla_pct,
        ))
    return sorted(results, key=lambda x: x.open_vulns)


@app.get("/api/metrics/by-tool")
def get_by_tool():
    result = {}
    for tool in TOOLS:
        tool_vulns = [v for v in VULNS if v["tool"] == tool]
        result[tool] = {
            "total": len(tool_vulns),
            "open": sum(1 for v in tool_vulns if v["status"] in ("OPEN", "IN_PROGRESS")),
            "critical": sum(1 for v in tool_vulns if v["severity"] == "CRITICAL"),
        }
    return result
