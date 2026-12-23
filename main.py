
import asyncio
import os
import sqlite3

from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Query
from fastapi.staticfiles import StaticFiles


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

load_dotenv()

DB = "threats.db"

URLHAUS_AUTH_KEY = os.getenv("URLHAUS_AUTH_KEY", "").strip()

FEEDS = {
    "OpenPhish": (
        "https://openphish.com/feed.txt",
        "Phishing"
    )
}

# URLhaus requires an authenticated export URL.
# The Auth-Key is loaded from the environment.
if URLHAUS_AUTH_KEY:
    FEEDS["URLhaus"] = (
        f"https://urlhaus-api.abuse.ch/v2/files/exports/"
        f"{URLHAUS_AUTH_KEY}/urls_recent.txt",
        "Malware"
    )


# --------------------------------------------------
# DATABASE
# --------------------------------------------------

@contextmanager
def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row

    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def initialize_database():
    with db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS indicators (
                url TEXT PRIMARY KEY,
                host TEXT,
                category TEXT,
                source TEXT,
                last_seen TEXT
            )
        """)

        con.execute("""
            CREATE INDEX IF NOT EXISTS idx_host
            ON indicators(host)
        """)


# --------------------------------------------------
# URL PARSING
# --------------------------------------------------

def parse(value):
    """Return normalized URL and hostname."""

    value = value.strip()

    try:
        parsed = urlsplit(
            value if "://" in value else "http://" + value
        )

        host = (parsed.hostname or "").rstrip(".")

        if not host:
            return "", ""

        query = "?" + parsed.query if parsed.query else ""

        normalized_url = (
            host + parsed.path.rstrip("/") + query
        )

        return normalized_url, host

    except ValueError:
        return "", ""


# --------------------------------------------------
# THREAT INDICATOR STORAGE
# --------------------------------------------------

def save(lines, source, category):

    now = datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    )

    rows = []

    for line in lines:

        line = line.strip()

        if not line or line.startswith("#"):
            continue

        url, host = parse(line)

        if host:
            rows.append((
                url,
                host,
                category,
                source,
                now
            ))

    if rows:
        with db() as con:
            con.executemany("""
                INSERT OR REPLACE INTO indicators
                (url, host, category, source, last_seen)
                VALUES (?, ?, ?, ?, ?)
            """, rows)

    print(
        f"{source}: imported {len(rows)} indicators"
    )


# --------------------------------------------------
# THREAT INTELLIGENCE FEED INGESTION
# --------------------------------------------------

async def ingest():

    async with httpx.AsyncClient(
        timeout=60,
        follow_redirects=True
    ) as client:

        while True:

            for name, (url, category) in FEEDS.items():

                try:

                    response = await client.get(url)
                    response.raise_for_status()

                    save(
                        response.text.splitlines(),
                        name,
                        category
                    )

                except httpx.HTTPStatusError as error:

                    # Avoid printing the URLhaus Auth-Key.
                    print(
                        f"{name} feed failed: "
                        f"HTTP {error.response.status_code}"
                    )

                except httpx.RequestError as error:

                    print(
                        f"{name} connection failed: "
                        f"{type(error).__name__}"
                    )

                except Exception as error:

                    print(
                        f"{name} processing failed: "
                        f"{type(error).__name__}: {error}"
                    )

            print("Feed ingestion completed. Next run in 1 hour.")

            await asyncio.sleep(3600)


# --------------------------------------------------
# FASTAPI LIFESPAN
# --------------------------------------------------

@asynccontextmanager
async def lifespan(app):

    initialize_database()

    # Demo indicator for testing.
    # This is not a real threat intelligence finding.
    save(
        ["http://malware.example/payload.exe"],
        "Demo",
        "Malware"
    )

    if not URLHAUS_AUTH_KEY:
        print(
            "URLhaus skipped: Auth-Key not configured."
        )

    task = asyncio.create_task(ingest())

    print("ThreatLens started successfully.")

    try:
        yield

    finally:

        task.cancel()

        try:
            await task
        except asyncio.CancelledError:
            pass

        print("ThreatLens shutting down.")


# --------------------------------------------------
# FASTAPI APPLICATION
# --------------------------------------------------

app = FastAPI(
    title="ThreatLens",
    description=(
        "A lightweight threat intelligence platform "
        "for URL and domain reputation lookup."
    ),
    version="1.0.0",
    lifespan=lifespan
)


# --------------------------------------------------
# URL / DOMAIN REPUTATION LOOKUP
# --------------------------------------------------

@app.get("/api/lookup")
def lookup(
    q: str = Query(
        min_length=3,
        max_length=2000,
        description="URL or domain to investigate"
    )
):

    url, host = parse(q)

    if not host:
        return {
            "verdict": "invalid",
            "message": "Invalid URL or domain"
        }

    with db() as con:

        exact = con.execute("""
            SELECT *
            FROM indicators
            WHERE url = ?
        """, (url,)).fetchone()

        same = con.execute("""
            SELECT *
            FROM indicators
            WHERE host = ?
            LIMIT 1
        """, (host,)).fetchone()

    if exact:

        return {
            "verdict": "malicious",
            **dict(exact)
        }

    if same:

        return {
            "verdict": "suspicious",
            "category": same["category"],
            "source": same["source"]
        }

    return {
        "verdict": "not listed",
        "message": (
            "No matching indicator found in the "
            "currently collected threat feeds."
        )
    }


# --------------------------------------------------
# DASHBOARD STATISTICS
# --------------------------------------------------

@app.get("/api/stats")
def stats():

    with db() as con:

        categories = con.execute("""
            SELECT category, COUNT(*) AS n
            FROM indicators
            GROUP BY category
        """).fetchall()

        recent = con.execute("""
            SELECT url, category, source
            FROM indicators
            ORDER BY last_seen DESC
            LIMIT 10
        """).fetchall()

        total = con.execute("""
            SELECT COUNT(*) AS n
            FROM indicators
        """).fetchone()

    return {
        "total_indicators": total["n"],
        "categories": [
            dict(row) for row in categories
        ],
        "recent": [
            dict(row) for row in recent
        ]
    }


# --------------------------------------------------
# FRONTEND
# --------------------------------------------------

app.mount(
    "/",
    StaticFiles(
        directory="static",
        html=True
    ),
    name="static"
)
