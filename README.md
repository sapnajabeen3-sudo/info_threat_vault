#  ThreatVault
### Malicious Link Detection & Categorized Threat Intelligence Storage

ThreatVault is a web-based application designed to scan suspicious URLs, identify potential security indicators, assess their risk level, and organize scanned links in a categorized threat intelligence vault.

##  Features

- **Suspicious URL Scanning:** Submit URLs for security analysis.
- **Risk Assessment:** Display risk scores and security verdicts.
- **Threat Indicators:** Show detected indicators and potential red flags.
- **URL Defanging:** Display defanged URLs for safer sharing.
- **Categorized Storage:** Save scanned URLs into the threat vault.
- **Category Filtering:** Retrieve saved links by category.
- **Interactive Dashboard:** Dark-themed interface with responsive design.

## 🛠️ Technology Stack

| Component | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Styling | Tailwind CSS |
| Backend | Python, FastAPI |
| Database | SQLite |
| API Communication | HTTP / JSON |

##  Project Structure

```text
ThreatVault/
│
├── backend/
│   ├── main.py
│   ├── database.py
│   ├── scanner.py
│   ├── requirements.txt
│   └── threat_vault.db
│
└── frontend/
    └── index.html
```

##  API Endpoints

The frontend currently communicates with these backend routes:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/categories` | Retrieve categories |
| POST | `/api/scan` | Scan a submitted URL |
| GET | `/api/links` | Retrieve saved links |
| POST | `/api/links` | Save a scanned link |
| GET | `/api/links?category_id={id}` | Filter saved links |

## Local Setup

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd ThreatVault
```

### 2. Install backend dependencies

```bash
cd backend
python -m venv venv
```

Activate the environment on Windows:

```powershell
.\venv\Scripts\Activate.ps1
```

Install requirements:

```bash
pip install -r requirements.txt
```

### 3. Start the FastAPI server

```bash
uvicorn main:app --reload
```

The command assumes the FastAPI application instance is named `app`.

### 4. Open the frontend

Open `frontend/index.html` in your browser after starting the backend.

##  Deployment

The project will use separate hosting for the frontend and backend.

- Frontend: GitHub Pages or another static hosting provider.
- Backend: FastAPI-compatible cloud hosting.
- Database: Persistent SQLite storage or a suitable hosted database.

Deployment configuration will be added after testing the production environment.

##  Security Considerations

- Never commit API keys, passwords or private credentials.
- Avoid uploading databases containing private user information.
- Configure CORS for trusted frontend origins.
- Use HTTPS for production communication.
- Validate and safely render user-submitted data.

##  Developer

**Developed by Sapna Jabeen**

Project: ThreatVault

A cybersecurity-focused project exploring malicious URL analysis and categorized threat intelligence storage.

---

*ThreatVault — Identify. Analyze. Organize.*
