import os
import time
import sqlite3
import threading
import random
from datetime import datetime

import pandas as pd
from flask import Flask, request, jsonify, render_template
from sklearn.ensemble import IsolationForest
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

try:
    from groq import Groq
except Exception:
    Groq = None


# --------------------------------------------------
# PATHS / APP SETUP
# --------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WATCH_FOLDER = os.path.join(BASE_DIR, "watch_folder")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
DB_PATH = os.path.join(BASE_DIR, "threat_logs.db")

os.makedirs(WATCH_FOLDER, exist_ok=True)
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER


# --------------------------------------------------
# DATABASE
# --------------------------------------------------
def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_column(conn, table, column, definition):
    cols = [row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db():
    conn = get_conn()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            employeeid TEXT,
            login_hour INTEGER,
            files_accessed INTEGER,
            usb_usage INTEGER,
            download_mb REAL,
            location TEXT,
            role TEXT,
            event_time TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS processed_files (
            filename TEXT PRIMARY KEY,
            processed_at TEXT
        )
    """)

    ensure_column(conn, "logs", "event_minute", "TEXT")
    ensure_column(conn, "logs", "anomaly", "INTEGER DEFAULT 0")
    ensure_column(conn, "logs", "anomaly_score", "REAL DEFAULT 0")
    ensure_column(conn, "logs", "risk_score", "INTEGER DEFAULT 0")
    ensure_column(conn, "logs", "risk_level", "TEXT DEFAULT 'Low'")
    ensure_column(conn, "logs", "explanation", "TEXT DEFAULT ''")
    ensure_column(conn, "logs", "source", "TEXT")
    ensure_column(conn, "logs", "status", "TEXT DEFAULT 'Open'")
    ensure_column(conn, "logs", "action_taken", "TEXT DEFAULT ''")

    conn.commit()
    conn.close()


# --------------------------------------------------
# REQUIRED COLUMNS / NORMALIZATION
# --------------------------------------------------
REQUIRED_COLS = [
    "employeeid",
    "login_hour",
    "files_accessed",
    "usb_usage",
    "download_mb",
    "location",
    "role",
]


def normalize_df(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()

    if df.empty:
        return df

    df.columns = df.columns.str.strip().str.lower()

    for col in REQUIRED_COLS:
        if col not in df.columns:
            df[col] = "Unknown" if col in ("location", "role") else 0

    df["employeeid"] = df["employeeid"].astype(str).fillna("Unknown")
    df["login_hour"] = pd.to_numeric(df["login_hour"], errors="coerce").fillna(0).astype(int)
    df["files_accessed"] = pd.to_numeric(df["files_accessed"], errors="coerce").fillna(0).astype(int)
    df["usb_usage"] = pd.to_numeric(df["usb_usage"], errors="coerce").fillna(0).astype(int)
    df["download_mb"] = pd.to_numeric(df["download_mb"], errors="coerce").fillna(0.0).astype(float)
    df["location"] = df["location"].astype(str).fillna("Unknown")
    df["role"] = df["role"].astype(str).fillna("Unknown")

    df["login_hour"] = df["login_hour"].clip(lower=0, upper=23)
    df["files_accessed"] = df["files_accessed"].clip(lower=0)
    df["usb_usage"] = df["usb_usage"].clip(lower=0)
    df["download_mb"] = df["download_mb"].clip(lower=0)

    if "event_time" not in df.columns:
        df["event_time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    else:
        parsed = pd.to_datetime(df["event_time"], errors="coerce")
        df["event_time"] = parsed.fillna(pd.Timestamp.now()).dt.strftime("%Y-%m-%d %H:%M:%S")

    df["event_minute"] = (
        pd.to_datetime(df["event_time"], errors="coerce")
        .fillna(pd.Timestamp.now())
        .dt.strftime("%Y-%m-%d %H:%M")
    )

    return df


# --------------------------------------------------
# ANOMALY / RISK / EXPLANATION
# --------------------------------------------------
def compute_anomaly(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()

    if df.empty:
        df["anomaly"] = 0
        df["anomaly_score"] = 0.0
        return df

    feature_cols = ["login_hour", "files_accessed", "usb_usage", "download_mb"]
    X = df[feature_cols].copy()

    if len(df) < 10:
        df["anomaly"] = 0
        df["anomaly_score"] = 0.0

        abnormal = (
            ((df["login_hour"] < 6) | (df["login_hour"] > 22)) |
            (df["files_accessed"] > 140) |
            (df["download_mb"] > 500) |
            (df["usb_usage"] > 0)
        )

        df.loc[abnormal, "anomaly"] = 1
        df.loc[abnormal, "anomaly_score"] = 75.0
        return df

    try:
        model = IsolationForest(
            n_estimators=150,
            contamination=0.10,
            random_state=42
        )
        preds = model.fit_predict(X)
        scores = model.decision_function(X)

        df["anomaly"] = [1 if p == -1 else 0 for p in preds]
        df["anomaly_score"] = ((-scores) * 100).round(2)
    except Exception:
        df["anomaly"] = 0
        df["anomaly_score"] = 0.0

    return df


def score_row(row) -> int:
    score = 0

    if int(row.get("anomaly", 0)) == 1:
        score += 35

    if int(row["login_hour"]) < 6 or int(row["login_hour"]) > 22:
        score += 15

    files_accessed = int(row["files_accessed"])
    if files_accessed > 150:
        score += 25
    elif files_accessed > 80:
        score += 12

    if int(row["usb_usage"]) > 0:
        score += 10

    download_mb = float(row["download_mb"])
    if download_mb > 700:
        score += 25
    elif download_mb > 300:
        score += 12

    if str(row["location"]).strip().lower() not in ["office", "hq", "headquarters"]:
        score += 8

    return min(score, 100)


def risk_level(score: int) -> str:
    if score >= 70:
        return "Critical"
    if score >= 40:
        return "Warning"
    return "Normal"


def local_explanation(row) -> str:
    reasons = []

    if int(row.get("anomaly", 0)) == 1:
        reasons.append("AI anomaly detected")
    if int(row["login_hour"]) < 6 or int(row["login_hour"]) > 22:
        reasons.append("unusual login hour")
    if int(row["files_accessed"]) > 150:
        reasons.append("very high file access")
    elif int(row["files_accessed"]) > 80:
        reasons.append("high file access")
    if int(row["usb_usage"]) > 0:
        reasons.append("USB usage detected")
    if float(row["download_mb"]) > 700:
        reasons.append("very large download volume")
    elif float(row["download_mb"]) > 300:
        reasons.append("large download volume")
    if str(row["location"]).strip().lower() not in ["office", "hq", "headquarters"]:
        reasons.append("unusual location")

    return ", ".join(reasons) if reasons else "Normal activity"


def groq_explanation(row) -> str:
    api_key = os.environ.get("GROQ_API_KEY")
    if not api_key or Groq is None:
        return local_explanation(row)

    try:
        client = Groq(api_key=api_key)
        prompt = f"""
Explain this insider threat alert in 2 short sentences.

employeeid: {row["employeeid"]}
login_hour: {row["login_hour"]}
files_accessed: {row["files_accessed"]}
usb_usage: {row["usb_usage"]}
download_mb: {row["download_mb"]}
location: {row["location"]}
role: {row["role"]}
anomaly: {row["anomaly"]}
risk_score: {row["risk_score"]}
risk_level: {row["risk_level"]}
"""
        res = client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[
                {"role": "system", "content": "You are a cybersecurity analyst. Be concise and specific."},
                {"role": "user", "content": prompt}
            ]
        )
        text = res.choices[0].message.content.strip()
        return text if text else local_explanation(row)
    except Exception:
        return local_explanation(row)


def analyze_df(df: pd.DataFrame) -> pd.DataFrame:
    df = normalize_df(df)

    if df.empty:
        return df

    df = compute_anomaly(df)
    df["risk_score"] = df.apply(score_row, axis=1)
    df["risk_level"] = df["risk_score"].apply(risk_level)

    explanations = []
    for _, row in df.iterrows():
        if row["risk_level"] == "Critical":
            explanations.append(groq_explanation(row))
        else:
            explanations.append(local_explanation(row))

    df["explanation"] = explanations
    return df


# --------------------------------------------------
# SAVE / IMPORT
# --------------------------------------------------
def save_logs(df: pd.DataFrame, source: str) -> int:
    if df is None or df.empty:
        return 0

    df = analyze_df(df)
    conn = get_conn()
    inserted = 0

    for _, r in df.iterrows():
        conn.execute("""
            INSERT INTO logs (
                employeeid,
                login_hour,
                files_accessed,
                usb_usage,
                download_mb,
                location,
                role,
                event_time,
                event_minute,
                anomaly,
                anomaly_score,
                risk_score,
                risk_level,
                explanation,
                source,
                status,
                action_taken
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            str(r["employeeid"]),
            int(r["login_hour"]),
            int(r["files_accessed"]),
            int(r["usb_usage"]),
            float(r["download_mb"]),
            str(r["location"]),
            str(r["role"]),
            str(r["event_time"]),
            str(r["event_minute"]),
            int(r["anomaly"]),
            float(r["anomaly_score"]),
            int(r["risk_score"]),
            str(r["risk_level"]),
            str(r["explanation"]),
            source,
            "Open",
            ""
        ))
        inserted += 1

    conn.commit()
    conn.close()
    return inserted


def import_csv_file(filepath: str, source: str) -> int:
    df = pd.read_csv(filepath)
    return save_logs(df, source=source)


# --------------------------------------------------
# WATCH FOLDER / AUTO IMPORT
# --------------------------------------------------
def is_processed(filename: str) -> bool:
    conn = get_conn()
    row = conn.execute(
        "SELECT filename FROM processed_files WHERE filename = ?",
        (filename,)
    ).fetchone()
    conn.close()
    return row is not None


def mark_processed(filename: str):
    conn = get_conn()
    conn.execute(
        "INSERT OR REPLACE INTO processed_files(filename, processed_at) VALUES(?, ?)",
        (filename, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    )
    conn.commit()
    conn.close()


class CSVHandler(FileSystemEventHandler):
    def on_created(self, event):
        if event.is_directory:
            return
        if not event.src_path.lower().endswith(".csv"):
            return

        filepath = event.src_path
        filename = os.path.basename(filepath)

        time.sleep(1.5)

        if is_processed(filename):
            return

        try:
            inserted = import_csv_file(filepath, source="auto_fetch")
            if inserted > 0:
                mark_processed(filename)
                print(f"[AUTO-FETCH] Imported {filename} | rows={inserted}")
        except Exception as e:
            print(f"[AUTO-FETCH ERROR] {filename}: {e}")


def start_watcher():
    observer = Observer()
    observer.schedule(CSVHandler(), WATCH_FOLDER, recursive=False)
    observer.start()
    print(f"[WATCHER] Watching folder: {WATCH_FOLDER}")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()

    observer.join()


# --------------------------------------------------
# DASHBOARD HELPERS
# --------------------------------------------------
def sample_attack_map_points():
    cities = [
        ("New York", 40.7128, -74.0060),
        ("London", 51.5074, -0.1278),
        ("Mumbai", 19.0760, 72.8777),
        ("Singapore", 1.3521, 103.8198),
        ("Tokyo", 35.6762, 139.6503),
        ("Berlin", 52.5200, 13.4050),
        ("Sydney", -33.8688, 151.2093),
        ("Dubai", 25.2048, 55.2708),
    ]
    output = []
    for city, lat, lng in cities:
        output.append({
            "city": city,
            "lat": lat,
            "lng": lng,
            "intensity": random.randint(40, 100)
        })
    return output


def sample_scatter_points(df: pd.DataFrame):
    if df.empty:
        return []

    subset = df.head(30).copy()
    points = []

    for _, row in subset.iterrows():
        points.append({
            "x": int(row["login_hour"]) if str(row["login_hour"]) != "" else 0,
            "y": float(row["download_mb"]) if str(row["download_mb"]) != "" else 0,
            "employeeid": str(row["employeeid"]),
            "risk_level": str(row["risk_level"])
        })

    return points


# --------------------------------------------------
# DASHBOARD DATA
# --------------------------------------------------
def build_dashboard():
    conn = get_conn()

    try:
        df = pd.read_sql_query("SELECT * FROM logs ORDER BY id DESC LIMIT 3000", conn)
    except Exception as e:
        conn.close()
        print(f"[DASHBOARD ERROR] {e}")
        return {
            "summary": {
                "total_events": 0,
                "critical_incidents": 0,
                "analysts_online": 0,
                "high_risk": 0
            },
            "risk": [0, 0, 0],
            "anomaly": [0, 0],
            "timeline": {"labels": [], "values": []},
            "top_users": {"labels": [], "values": []},
            "records": [],
            "top_alerts": [],
            "alert_queue": [],
            "top_suspicious_employees": [],
            "action_center": [],
            "scatter_points": [],
            "attack_map_points": []
        }

    conn.close()

    if df.empty:
        return {
            "summary": {
                "total_events": 0,
                "critical_incidents": 0,
                "analysts_online": 0,
                "high_risk": 0
            },
            "risk": [0, 0, 0],
            "anomaly": [0, 0],
            "timeline": {"labels": [], "values": []},
            "top_users": {"labels": [], "values": []},
            "records": [],
            "top_alerts": [],
            "alert_queue": [],
            "top_suspicious_employees": [],
            "action_center": [],
            "scatter_points": [],
            "attack_map_points": sample_attack_map_points()
        }

    df = df.fillna("")

    summary = {
        "total_events": int(len(df)),
        "critical_incidents": int((df["risk_level"] == "Critical").sum()),
        "analysts_online": int(max(1, min(25, len(df["employeeid"].astype(str).unique())))),
        "high_risk": int((df["risk_score"] >= 70).sum())
    }

    risk = [
        int((df["risk_level"] == "Critical").sum()),
        int((df["risk_level"] == "Warning").sum()),
        int((df["risk_level"] == "Normal").sum())
    ]

    anomaly = [
        int((df["anomaly"] == 0).sum()),
        int((df["anomaly"] == 1).sum())
    ]

    timeline_df = (
        df.groupby("event_minute")
        .size()
        .reset_index(name="count")
        .sort_values("event_minute")
        .tail(12)
    )

    top_users_df = (
        df.groupby("employeeid")["risk_score"]
        .max()
        .reset_index()
        .sort_values("risk_score", ascending=False)
        .head(8)
    )

    records = (
        df.sort_values(["risk_score", "id"], ascending=[False, False])
        .head(25)
        .to_dict(orient="records")
    )

    top_alerts = (
        df.sort_values(["risk_score", "id"], ascending=[False, False])
        .head(5)
        .to_dict(orient="records")
    )

    alert_queue = (
        df.sort_values("id", ascending=False)
        .head(10)
        .to_dict(orient="records")
    )

    top_suspicious_employees = (
        df.groupby("employeeid", as_index=False)
        .agg({
            "risk_score": "max",
            "download_mb": "max",
            "login_hour": "max",
            "risk_level": "max"
        })
        .sort_values("risk_score", ascending=False)
        .head(10)
        .to_dict(orient="records")
    )

    action_center = (
        df.sort_values(["risk_score", "id"], ascending=[False, False])
        .head(5)
        .to_dict(orient="records")
    )

    return {
        "summary": summary,
        "risk": risk,
        "anomaly": anomaly,
        "timeline": {
            "labels": timeline_df["event_minute"].astype(str).tolist() if not timeline_df.empty else [],
            "values": timeline_df["count"].astype(int).tolist() if not timeline_df.empty else []
        },
        "top_users": {
            "labels": top_users_df["employeeid"].astype(str).tolist() if not top_users_df.empty else [],
            "values": top_users_df["risk_score"].astype(int).tolist() if not top_users_df.empty else []
        },
        "records": records,
        "top_alerts": top_alerts,
        "alert_queue": alert_queue,
        "top_suspicious_employees": top_suspicious_employees,
        "action_center": action_center,
        "scatter_points": sample_scatter_points(df),
        "attack_map_points": sample_attack_map_points()
    }


# --------------------------------------------------
# ROUTES
# --------------------------------------------------
@app.route("/")
def index():
    admin_name = request.args.get("user", "Admin")
    role = request.args.get("role", "admin").lower()
    return render_template("index.html", admin_name=admin_name, role=role)


@app.route("/api/status")
def api_status():
    return jsonify({
        "monitoring": True,
        "server_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "watch_folder": WATCH_FOLDER,
        "upload_folder": UPLOAD_FOLDER,
        "database": DB_PATH
    })


@app.route("/api/dashboard")
def api_dashboard():
    return jsonify(build_dashboard())


@app.route("/api/ingest", methods=["POST"])
def api_ingest():
    try:
        payload = request.get_json(force=True)

        if not payload:
            return jsonify({
                "success": False,
                "message": "No JSON payload received"
            }), 400

        if isinstance(payload, list):
            inserted = save_logs(pd.DataFrame(payload), source="live_api")
        else:
            inserted = save_logs(pd.DataFrame([payload]), source="live_api")

        return jsonify({
            "success": True,
            "inserted": inserted,
            "message": "Live event ingested successfully"
        })

    except Exception as e:
        return jsonify({
            "success": False,
            "message": f"Ingest failed: {str(e)}"
        }), 500


@app.route("/api/upload", methods=["POST"])
def api_upload():
    try:
        file = request.files.get("file")

        if not file or file.filename == "":
            return jsonify({
                "success": False,
                "message": "No CSV file selected"
            }), 400

        if not file.filename.lower().endswith(".csv"):
            return jsonify({
                "success": False,
                "message": "Only CSV files are allowed"
            }), 400

        save_path = os.path.join(app.config["UPLOAD_FOLDER"], file.filename)
        file.save(save_path)

        inserted = import_csv_file(save_path, source="upload")

        return jsonify({
            "success": True,
            "inserted": inserted,
            "message": f"{file.filename} uploaded and processed successfully"
        })

    except Exception as e:
        return jsonify({
            "success": False,
            "message": f"Upload failed: {str(e)}"
        }), 500


@app.route("/api/test-event", methods=["POST", "GET"])
def api_test_event():
    sample = {
        "employeeid": f"EMP-{int(time.time()) % 1000}",
        "login_hour": random.choice([1, 2, 3, 22, 23]),
        "files_accessed": random.randint(100, 220),
        "usb_usage": random.randint(0, 1),
        "download_mb": random.randint(250, 950),
        "location": random.choice(["Remote", "Office", "Branch", "HQ"]),
        "role": random.choice(["Analyst", "Engineer", "Finance", "Admin"]),
        "event_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    try:
        inserted = save_logs(pd.DataFrame([sample]), source="test_event")
        return jsonify({
            "success": True,
            "inserted": inserted,
            "sample": sample
        })
    except Exception as e:
        return jsonify({
            "success": False,
            "message": str(e)
        }), 500


@app.route("/api/action", methods=["POST"])
def api_action():
    try:
        payload = request.get_json(force=True)
        log_id = payload.get("id")
        action = str(payload.get("action", "")).strip().lower()

        if not log_id or not action:
            return jsonify({"success": False, "message": "Missing id or action"}), 400

        conn = get_conn()
        conn.execute(
            "UPDATE logs SET action_taken = ?, status = ? WHERE id = ?",
            (action, f"{action.title()} Issued", log_id)
        )
        conn.commit()
        conn.close()

        return jsonify({"success": True, "message": f"{action.title()} action applied"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


# --------------------------------------------------
# MAIN
# --------------------------------------------------
if __name__ == "__main__":
    print(f"[START] Base dir: {BASE_DIR}")
    print(f"[START] Database: {DB_PATH}")
    print(f"[START] Watch folder: {WATCH_FOLDER}")
    print(f"[START] Upload folder: {UPLOAD_FOLDER}")

    init_db()

    watcher_thread = threading.Thread(target=start_watcher, daemon=True)
    watcher_thread.start()

    app.run(debug=True, use_reloader=False)