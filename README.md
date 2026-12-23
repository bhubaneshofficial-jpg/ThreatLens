# ThreatLens 🔍

**ThreatLens** is a lightweight threat intelligence lookup platform that helps users identify potentially malicious URLs and check whether a URL is associated with known security threats.

It aggregates threat intelligence from external feeds and provides a simple web interface for URL analysis.

## Features

- **URL Lookup:** Check URLs against known threat indicators.
- **Threat Intelligence Feeds:** Integrates OpenPhish and URLhaus.
- **Automated Feed Updates:** Periodically refreshes threat intelligence data.
- **Statistics Dashboard:** Displays threat intelligence statistics.
- **REST API:** Provides endpoints for programmatic URL lookups.
- **Interactive Web Interface:** Simple frontend built with HTML, CSS, and JavaScript.
- **Docker Support:** Containerized deployment support.

## Tech Stack

- **Backend:** Python, FastAPI
- **Frontend:** HTML, CSS, JavaScript
- **Database:** SQLite
- **HTTP Client:** HTTPX
- **Deployment:** Docker, Render
- **Threat Intelligence Sources:** OpenPhish, URLhaus

## Project Structure

```text
ThreatLens/
├── main.py
├── requirements.txt
├── Dockerfile
├── README.md
├── LICENSE
└── static/
    ├── index.html
    ├── style.css
    └── script.js
```

## Installation and Local Setup

### 1. Clone the repository

```bash
git clone https://github.com/bhubaneshofficial-jpg/ThreatLens.git
cd ThreatLens
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

Activate it on Windows:

```bash
venv\Scripts\activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

Create a `.env` file in the project root if your local setup uses environment variables.

Configure the URLhaus API key using:

```env
URLHAUS_AUTH_KEY=your_urlhaus_auth_key
```

Never commit your API key or other secrets to GitHub.

### 5. Run the application

```bash
uvicorn main:app --reload
```

Open the application:

- **Web Interface:** http://127.0.0.1:8000
- **API Documentation:** http://127.0.0.1:8000/docs

## API Endpoints

| Endpoint | Description |
|---|---|
| `/` | Web application |
| `/api/lookup` | URL threat lookup |
| `/api/stats` | Threat intelligence statistics |
| `/docs` | Interactive API documentation |

## Deployment

ThreatLens can be deployed using Docker on platforms such as Render.

1. Push the project to GitHub.
2. Create a new Web Service on Render.
3. Connect your GitHub repository.
4. Configure the required environment variables.
5. Deploy the application.

## Threat Intelligence Sources

- [OpenPhish](https://openphish.com/)
- [URLhaus](https://urlhaus.abuse.ch/)

Threat intelligence feeds are provided by their respective organizations. Please review their terms of use before redistribution or commercial use.

## Disclaimer

ThreatLens is an educational and cybersecurity project intended for threat awareness and research purposes.

A URL lookup result is based on available threat intelligence data and does not guarantee that a URL is safe or malicious. Always exercise caution when accessing unknown links.

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.