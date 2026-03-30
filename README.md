# AI-Based Insider Threat Detection System

## Overview

An AI-powered cybersecurity dashboard that detects suspicious employee behavior in real time using machine learning. Unlike traditional rule-based systems, this project uses **anomaly detection** to automatically identify unusual activities such as:

- Login during unusual hours (before 6 AM or after 10 PM)
- Excessive file access
- Large data downloads (> 300 MB)
- USB device usage
- Logins from foreign/remote locations

---

## Features

| Feature | Description |
|---|---|
| 🔍 Anomaly Detection | Isolation Forest ML model detects behavioral outliers |
| 🎯 Risk Scoring | Per-event risk score (0–100) with Critical / Warning / Normal levels |
| 🤖 AI Explanations | Groq LLM generates natural-language threat explanations for critical events |
| 📁 CSV Upload | Upload employee log CSV files directly from the dashboard |
| ⚡ Test Event Injection | Inject simulated threat events with one click for live testing |
| 📂 Auto Watch Folder | Drop CSV files into `watch_folder/` for automatic ingestion |
| 🗺️ Global Attack Map | Leaflet.js interactive map showing attack origin points |
| 📊 Live Charts | Risk distribution, alert volume timeline, scatter plots |
| 🚨 Alert Queue | Real-time table of all threat events |
| 🛡️ Action Center | Notify / Warn / Block / Ticket employees directly from dashboard |
| 🔄 Auto Refresh | Dashboard polls the server every 10 seconds |

---

## Machine Learning Models

| Model | Purpose |
|---|---|
| **Isolation Forest** | Unsupervised anomaly detection on behavioral features |
| Rule-based scoring | Risk scoring using thresholds for login hour, file access, downloads, USB, location |

---

## Tech Stack

- **Backend**: Python, Flask
- **ML**: scikit-learn (Isolation Forest)
- **Database**: SQLite (`threat_logs.db`)
- **AI Explanations**: Groq API (LLaMA 3.3 70B) — optional
- **Frontend**: HTML5, Vanilla CSS, Vanilla JavaScript
- **Charts**: Chart.js
- **Map**: Leaflet.js + OpenStreetMap
- **File Monitoring**: Watchdog

---

## Project Structure

```
AI-Based-Insider-Threat-Detection-System/
│
├── app.py                  ← Main Flask application (entry point)
├── upload_logs.py          ← CLI script for uploading CSV logs
├── requirements.txt        ← Python dependencies
├── threat_logs.db          ← SQLite database (auto-created)
├── .env                    ← Environment variables (GROQ_API_KEY)
│
├── templates/
│   └── index.html          ← Dashboard UI
│
├── static/
│   └── style.css           ← Dashboard styles
│
├── watch_folder/           ← Drop CSV files here for auto-ingestion
├── uploads/                ← Uploaded CSV files are saved here
├── data/                   ← Raw data files
├── models/                 ← Saved ML model files
└── processed/              ← Processed output files
```

---

## CSV Format

Your CSV file must contain these columns (case-insensitive):

```
employeeid, login_hour, files_accessed, usb_usage, download_mb, location, role
```

Example row:
```
2001, 2, 185, 1, 820.5, Remote, Finance
```

| Column | Type | Description |
|---|---|---|
| `employeeid` | string | Unique employee identifier |
| `login_hour` | int (0–23) | Hour of login |
| `files_accessed` | int | Number of files accessed in session |
| `usb_usage` | int (0 or 1) | Whether USB was used |
| `download_mb` | float | Data downloaded in MB |
| `location` | string | Office / Remote / VPN / Foreign |
| `role` | string | Engineer / Finance / Admin / HR / etc. |

An `event_time` column is optional — current timestamp is used if missing.

---

## How to Run

### 1. Install dependencies

```powershell
pip install flask pandas numpy scikit-learn watchdog
```

**Optional** — for AI-powered explanations via Groq:
```powershell
pip install groq
```

### 2. Set Groq API key (optional)

Add your key to the `.env` file:
```
GROQ_API_KEY=your_api_key_here
```

Or set it as an environment variable:
```powershell
$env:GROQ_API_KEY = "your_api_key_here"
```

### 3. Start the server

```powershell
cd AI-Based-Insider-Threat-Detection-System-main
python app.py
```

### 4. Open in browser

```
http://127.0.0.1:5000
```

---

## Using the Dashboard

### Upload a CSV Log File
1. Click **"Choose CSV file…"** in the control bar
2. Select your `.csv` file
3. Click **"⬆ Upload CSV"**
4. A toast notification confirms success and the dashboard refreshes automatically

### Inject a Test Event
- Click **"⚡ Inject Test Event"** to push a randomly generated suspicious event
- The dashboard refreshes and new data appears in the Alert Queue and Action Center

### Auto Watch Folder
- Drop any `.csv` file into the `watch_folder/` directory
- The server detects it automatically and ingests the data within ~2 seconds

### Action Center
- Each threat card has **Notify**, **Warn**, **Block**, and **Ticket** buttons
- Actions are saved to the database and reflected in the Status column

### URL Parameters
You can pass your name and role via URL:
```
http://127.0.0.1:5000/?user=YourName&role=admin
```

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Dashboard UI |
| `GET` | `/api/status` | Server health check |
| `GET` | `/api/dashboard` | Full dashboard data (JSON) |
| `POST` | `/api/upload` | Upload a CSV file |
| `POST` | `/api/ingest` | Ingest a JSON event or array of events |
| `POST/GET` | `/api/test-event` | Inject a random test event |
| `POST` | `/api/action` | Apply an action (notify/warn/block/ticket) to a log |

---

## Risk Level Thresholds

| Score Range | Level | Colour |
|---|---|---|
| 70 – 100 | 🔴 Critical | Red |
| 40 – 69 | 🟡 Warning | Yellow |
| 0 – 39 | 🟢 Normal | Green |
