# 📊 AppSec Metrics Dashboard

A full-stack web application that aggregates vulnerability data from multiple security tools
and presents real-time **Application Security metrics** to engineering teams and leadership.

---

## 🎯 What It Does

- **Tracks** open vulnerabilities by severity, team, repository, and tool
- **Visualizes** remediation trends over 7 / 14 / 30 days
- **Ranks** engineering teams by SLA compliance and Mean Time to Remediate (MTTR)
- **Alerts** on SLA breaches (e.g. Critical vulns open > 3 days)
- **Exposes** a REST API consumed by the React frontend and future integrations

## 🧱 Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend API | Python, FastAPI, Pydantic |
| Frontend | React, Recharts, Tailwind-style CSS |
| Containerization | Docker, Docker Compose |
| Testing | pytest, FastAPI TestClient |

## 🚀 Quick Start

### With Docker (recommended)
```bash
cd docker
docker-compose up --build
# Frontend: http://localhost:3000
# API docs: http://localhost:8000/docs
```

### Local development
```bash
# Backend
cd backend
pip install -r requirements.txt
uvicorn main:app --reload

# Frontend (in separate terminal)
cd frontend
npm install && npm start
```

## 📡 API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/metrics/summary` | KPI cards: totals, MTTR, SLA breaches |
| GET | `/api/metrics/trend?days=30` | Daily open counts for trend chart |
| GET | `/api/metrics/leaderboard` | Team rankings by remediation performance |
| GET | `/api/metrics/by-tool` | Findings breakdown per security tool |
| GET | `/api/vulnerabilities` | Full vuln list with filters |

### Filtering vulnerabilities
```
GET /api/vulnerabilities?severity=CRITICAL&status=OPEN&team=Platform
```

## 📊 Dashboard Panels

1. **KPI Cards** — Critical, High, Medium, Low open counts + MTTR + resolved count
2. **Trend Chart** — Line chart showing how vuln counts evolved over time
3. **Severity Pie** — Distribution of open vulnerabilities by severity
4. **Tool Breakdown** — Which scanner (SAST/DAST/SCA/Pentest/Bug Bounty) finds the most
5. **Team Leaderboard** — Teams ranked by SLA compliance, with MTTR per team

## 🧪 Running Tests
```bash
cd backend
pytest test_api.py -v
```

## 🏗️ Architecture

```
appsec-dashboard/
├── backend/
│   ├── main.py             # FastAPI app: routes, data models, metrics logic
│   ├── test_api.py         # API test suite
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   └── src/
│       └── Dashboard.jsx   # React dashboard with Recharts visualizations
└── docker/
    └── docker-compose.yml  # Orchestrates backend + frontend
```

## 💡 Skills Demonstrated

- Full-stack development (Python + React)
- RESTful API design with FastAPI + Pydantic
- Security metrics: MTTR, SLA compliance, severity tracking
- Data visualization (Recharts: line, bar, pie charts)
- Containerization with Docker + Docker Compose
- API testing with pytest + TestClient
- AppSec domain knowledge: SAST, DAST, SCA, vulnerability lifecycle
