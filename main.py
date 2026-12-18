import json
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from database import get_db_connection, init_db
from scanner import analyze_url

app = FastAPI(title="ThreatVault API")

# Allow frontend to communicate with backend locally
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize database on startup
init_db()

# Data Models for incoming requests
class ScanRequest(BaseModel):
    url: str

class SaveLinkRequest(BaseModel):
    original_url: str
    defanged_url: str
    risk_score: int
    verdict: str
    flags: list[str]
    category_id: int

@app.post("/api/scan")
def scan_link(request: ScanRequest):
    if not request.url.strip():
        raise HTTPException(status_code=400, detail="URL cannot be empty")
    result = analyze_url(request.url.strip())
    return result

@app.get("/api/categories")
def get_categories():
    conn = get_db_connection()
    categories = conn.execute("SELECT * FROM categories").fetchall()
    conn.close()
    return [dict(row) for row in categories]

@app.post("/api/links")
def save_link(request: SaveLinkRequest):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO links (original_url, defanged_url, risk_score, verdict, flags, category_id)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        request.original_url,
        request.defanged_url,
        request.risk_score,
        request.verdict,
        json.dumps(request.flags),
        request.category_id
    ))
    conn.commit()
    conn.close()
    return {"message": "Link saved securely to vault!"}

@app.get("/api/links")
def get_saved_links(category_id: int = None):
    conn = get_db_connection()
    if category_id:
        query = """
            SELECT links.*, categories.name as category_name 
            FROM links 
            JOIN categories ON links.category_id = categories.id
            WHERE category_id = ?
            ORDER BY links.created_at DESC
        """
        links = conn.execute(query, (category_id,)).fetchall()
    else:
        query = """
            SELECT links.*, categories.name as category_name 
            FROM links 
            JOIN categories ON links.category_id = categories.id
            ORDER BY links.created_at DESC
        """
        links = conn.execute(query).fetchall()
    conn.close()
    
    results = []
    for row in links:
        item = dict(row)
        item["flags"] = json.loads(item["flags"])
        results.append(item)
    return results