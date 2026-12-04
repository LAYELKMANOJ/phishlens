# PhishLens – AI-Powered Phishing Detection Platform

PhishLens is a full-stack cybersecurity application that analyzes suspicious URLs and email content using **Scikit-learn Machine Learning** and **rule-based security heuristics**. It computes a calibrated `0–100` risk score, explains why an input appears suspicious, visualizes threat telemetry, persists scan history, and generates downloadable **PDF security reports**.
  ### PLEASE NOTE
> **Note:** PhishLens is a **phishing-risk predictor**, not a guaranteed detector. A high score or flagged pattern indicates elevated risk and warrants caution, not proof of malicious intent.

--- 


## Tech Stack

- **Frontend:** React.js (Vite), Tailwind CSS, Lucide Icons
- **Backend:** Python 3.12, FastAPI, Pydantic, SQLAlchemy, ReportLab (PDF export)
- **Machine Learning:** Scikit-learn (`RandomForestClassifier` vs `LogisticRegression`), Pandas, NumPy, Joblib
- **Database:** PostgreSQL (via Docker / `DATABASE_URL`) with automatic SQLite fallback for local development
- **DevOps & CI/CD:** Docker, Docker Compose, GitHub Actions

---

## Architecture

```mermaid
flowchart LR
    U["User Input (URL / Email)"] --> FE["React + Tailwind Dashboard"]
    FE -->|REST API| API["FastAPI Backend"]
    API --> RULES["Rule-Based Heuristic Engine"]
    API --> ML["Scikit-learn Phishing Predictor"]
    RULES --> RISK["Risk Analysis Engine (0-100 Score)"]
    ML --> RISK
    RISK --> DB[("PostgreSQL / SQLite")]
    RISK --> PDF["ReportLab PDF Generator"]
    RISK --> FE
```

---

## Repository Structure

```text
PhishLens/
├── frontend/
│   ├── src/
│   │   ├── api/           # REST API client
│   │   ├── components/    # RiskGauge, ThreatBadge, ScanResultPanel, AuthModal
│   │   └── pages/         # Dashboard, URL Scanner, Email Analyzer, History, Awareness Lab
│   ├── Dockerfile
│   └── nginx.conf
├── backend/
│   ├── app/
│   │   ├── main.py        # FastAPI entrypoint + demo telemetry seeding
│   │   ├── routes/        # auth, scans, dashboard endpoints
│   │   ├── services/      # ml_service, rule_engine, risk_engine, pdf_service, auth_service
│   │   └── database/      # SQLAlchemy connection & ORM models
│   └── tests/             # Pytest suite
├── ml/
│   ├── dataset/           # Curated phishing & legitimate URL dataset generator + CSV
│   ├── artifacts/         # Trained model (.joblib) & benchmark metrics (.json)
│   ├── feature_extraction.py
│   ├── train_model.py     # Trains & compares Random Forest vs Logistic Regression
│   └── evaluate_model.py
├── .github/workflows/ci.yml
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

---

## Quick Start (Local Development)

### 1. Train ML Model & Start Backend

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/Mac: source .venv/bin/activate
pip install -r requirements.txt

# Generate dataset, train Random Forest & Logistic Regression, and save best model
python ml/train_model.py

# Start FastAPI server (auto-creates local SQLite DB unless DATABASE_URL is set)
uvicorn backend.app.main:app --reload --port 8000
```

API docs are available at `http://127.0.0.1:8000/docs`.

### 2. Start Frontend

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` in your browser.

---

## Run with Docker & PostgreSQL

```bash
docker compose up --build
```

- **Frontend:** `http://localhost:3000`
- **Backend API:** `http://localhost:8000/docs`
- **PostgreSQL:** `localhost:5432`

---

## Cloud Deployment (Render Blueprint)

This repository includes `render.yaml`, `Dockerfile`, and `.env.example` for cloud deployment:

1. Push the repository to GitHub.
2. On [Render](https://render.com), select **New → Blueprint** and connect your GitHub repository.
3. Render automatically provisions PostgreSQL (`phishlens-db`), the Dockerized FastAPI backend (`phishlens-backend`), and the static React frontend (`phishlens-frontend`).

---

## Running Tests

```bash
pytest backend/tests -v
python ml/evaluate_model.py
```
