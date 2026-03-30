from flask import Flask, request, jsonify, render_template, session
import pandas as pd
import os
import sys

# Add src folder to Python path
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
SRC_DIR = os.path.abspath(os.path.join(CURRENT_DIR, "..", "src"))
if SRC_DIR not in sys.path:
    sys.path.append(SRC_DIR)

from detect_anomaly import detect

app = Flask(__name__)
app.secret_key = "secret123"


# -----------------------------
# Upload Page
# -----------------------------
@app.route("/upload")
def upload_page():

    role = session.get("role")

    return render_template(
        "upload.html",
        role=role
    )


# -----------------------------
# Upload API
# -----------------------------
@app.route("/api/upload", methods=["POST"])
def upload_logs():

    role = session.get("role")

    if role == "Analyst":
        return jsonify({
            "success": False,
            "message": "Analyst role does not have permission to upload logs."
        })

    file = request.files.get("file")

    if not file:
        return jsonify({
            "success": False,
            "message": "No file uploaded"
        })

    try:

        df = pd.read_csv(file)

        required_columns = [
            "employee_id",
            "login_hour",
            "download_mb",
            "files_accessed"
        ]

        missing = [c for c in required_columns if c not in df.columns]

        if missing:

            return jsonify({
                "success": False,
                "message": "Missing required columns",
                "missing": missing
            })

        result = detect(df)

        return jsonify({
            "success": True,
            "rows": len(df),
            "analysis": result.to_dict(orient="records")
        })

    except Exception as e:

        return jsonify({
            "success": False,
            "message": str(e)
        })