import sqlite3

DB_NAME = "threat_vault.db"

def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row  # Allows accessing columns by name
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()

    # 1. Create Categories Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS categories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            description TEXT
        )
    """)

    # 2. Create Saved Links Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS links (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_url TEXT NOT NULL,
            defanged_url TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            flags TEXT,
            category_id INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (category_id) REFERENCES categories (id)
        )
    """)

    # Insert default InfoSec categories if they don't exist
    default_categories = [
        ("Phishing", "Credential harvesting and fake login pages"),
        ("Malware", "Sites hosting trojans, ransomware, or malicious payloads"),
        ("Scam / Fraud", "Financial scams, fake giveaways, and crypto drainers"),
        ("Suspicious", "Unverified links requiring deeper manual analysis"),
        ("Safe / Verified", "Legitimate, verified URLs")
    ]
    
    cursor.executemany(
        "INSERT OR IGNORE INTO categories (name, description) VALUES (?, ?)",
        default_categories
    )

    conn.commit()
    conn.close()

# Run this once to verify setup
if __name__ == "__main__":
    init_db()
    print("Database initialized successfully!")