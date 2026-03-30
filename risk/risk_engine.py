def calculate_risk(df):
    df = df.copy()
    risk_scores = []

    for _, row in df.iterrows():
        score = 0

        if row["anomaly"] == 1:
            score += 35

        if row["login_hour"] < 6 or row["login_hour"] > 22:
            score += 15

        if row["files_accessed"] > 100:
            score += 20
        elif row["files_accessed"] > 60:
            score += 10

        if row["usb_usage"] > 0:
            score += 15

        if row["download_mb"] > 500:
            score += 20
        elif row["download_mb"] > 200:
            score += 10

        if "location" in df.columns and str(row["location"]).lower() not in ["office", "headquarters", "hq"]:
            score += 10

        risk_scores.append(min(score, 100))

    df["risk_score"] = risk_scores
    return df