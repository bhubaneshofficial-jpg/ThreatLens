import asyncio, sqlite3
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Query
from fastapi.staticfiles import StaticFiles

DB = "threats.db"
FEEDS = {  # name: (url, category)
    "OpenPhish": ("https://openphish.com/feed.txt", "Phishing"),
    "URLhaus": ("https://urlhaus.abuse.ch/downloads/text_recent/", "Malware"),
}

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def parse(value):
    """Return (normalised URL, hostname)."""
    value = value.strip()
    try:
        p = urlsplit(value if "://" in value else "http://" + value)
        host = (p.hostname or "").rstrip(".")
    except ValueError:
        return "", ""
    query = "?" + p.query if p.query else ""
    return host + p.path.rstrip("/") + query, host

def save(lines, source, category):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    rows = []
    for line in lines:
        if line.startswith("#"):
            continue
        url, host = parse(line)
        if host:
            rows.append((url, host, category, source, now))
    with db() as con:
        con.executemany("INSERT OR REPLACE INTO indicators VALUES (?,?,?,?,?)", rows)

async def ingest():
    async with httpx.AsyncClient(timeout=30, follow_redirects=True) as client:
        while True:
            for name, (url, category) in FEEDS.items():
                try:
                    r = await client.get(url)
                    r.raise_for_status()
                    save(r.text.splitlines(), name, category)
                except Exception as e:
                    print(f"{name} feed failed: {e}")
            await asyncio.sleep(3600)

@asynccontextmanager
async def lifespan(app):
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS indicators(
            url TEXT PRIMARY KEY, host TEXT, category TEXT, source TEXT, last_seen TEXT)""")
        con.execute("CREATE INDEX IF NOT EXISTS idx_host ON indicators(host)")
    save(["http://malware.example/payload.exe"], "Demo", "Malware")
    task = asyncio.create_task(ingest())
    yield
    task.cancel()

app = FastAPI(title="ThreatLens", lifespan=lifespan)

@app.get("/api/lookup")
def lookup(q: str = Query(min_length=3, max_length=2000)):
    url, host = parse(q)
    with db() as con:
        exact = con.execute("SELECT * FROM indicators WHERE url=?", (url,)).fetchone()
        same = con.execute("SELECT * FROM indicators WHERE host=? LIMIT 1", (host,)).fetchone()
    if exact:
        return {"verdict": "malicious", **dict(exact)}
    if same:
        return {"verdict": "suspicious", "category": same["category"], "source": same["source"]}
    return {"verdict": "not listed"}

@app.get("/api/stats")
def stats():
    with db() as con:
        cats = con.execute("SELECT category, COUNT(*) n FROM indicators GROUP BY category").fetchall()
        recent = con.execute("SELECT url, category, source FROM indicators ORDER BY last_seen DESC LIMIT 10").fetchall()
    return {"categories": [dict(r) for r in cats], "recent": [dict(r) for r in recent]}

app.mount("/", StaticFiles(directory="static", html=True))
