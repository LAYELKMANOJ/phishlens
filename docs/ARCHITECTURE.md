# PhishLens System Architecture

## 1. End-to-End Request Flow

```mermaid
flowchart TD
    A[User Submits URL or Email] --> B[React + Tailwind Frontend]
    B -->|POST /api/scan/url or /api/scan/email| C[FastAPI Validation Layer]
    C --> D[Feature Extractor: 24 URL Features]
    D --> E[Scikit-learn Classifier: Phishing Probability]
    D --> F[Rule Engine: URL & Email Heuristics]
    E --> G[Risk Analysis Engine: 0-100 Score + Threat Level]
    F --> G
    G --> H[(PostgreSQL / SQLite)]
    G --> I[ReportLab PDF Generator]
    G --> B
```

## 2. REST API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Service health check |
| `POST` | `/api/scan/url` | Analyze a URL using ML + rule heuristics |
| `POST` | `/api/scan/email` | Analyze email content, sender, and embedded URLs |
| `GET` | `/api/scans` | Filterable and searchable scan history |
| `GET` | `/api/scans/{scan_id}` | Fetch detailed scan breakdown |
| `DELETE` | `/api/scans/{scan_id}` | Delete a scan record |
| `GET` | `/api/scans/{scan_id}/report` | Download formatted PDF security report |
| `GET` | `/api/dashboard/stats` | Aggregated telemetry & ML model metrics |
| `POST` | `/api/auth/register` | Register analyst account |
| `POST` | `/api/auth/login` | Authenticate and obtain bearer token |
| `GET` | `/api/auth/me` | Fetch current authenticated analyst |
