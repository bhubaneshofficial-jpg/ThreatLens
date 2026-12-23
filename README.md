# ThreatLens
A threat intelligence lookup service inspired by services like FortiGuard.
Stack: Python, FastAPI, SQLite, HTML/CSS/JavaScript, Docker.

## Run
    pip install -r requirements.txt
    uvicorn main:app --reload
Open http://localhost:8000 (API docs at /docs).

## Deploy (Render)
1. Push this folder to a GitHub repository.
2. In Render, create a new Web Service from the repository.
3. Choose Docker as the runtime and deploy.

Feeds refresh hourly while the app is running. SQLite data may be lost on restart, then is fetched again.
Check each feed's terms of use before public or commercial use.
