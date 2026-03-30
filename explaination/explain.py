def generate_explanations(df):
    df = df.copy()
    explanations = []

    for _, row in df.iterrows():
        reasons = []

        if row["anomaly"] == 1:
            reasons.append("AI model detected unusual behavior")

        if row["login_hour"] < 6 or row["login_hour"] > 22:
            reasons.append("Login at unusual hour")

        if row["files_accessed"] > 100:
            reasons.append("Accessed unusually high number of files")
        elif row["files_accessed"] > 60:
            reasons.append("Accessed many files")

        if row["usb_usage"] > 0:
            reasons.append("USB usage detected")

        if row["download_mb"] > 500:
            reasons.append("Large volume download detected")
        elif row["download_mb"] > 200:
            reasons.append("Moderate high download activity")

        if "location" in df.columns and str(row["location"]).lower() not in ["office", "headquarters", "hq"]:
            reasons.append("Access from unusual location")

        explanations.append(", ".join(reasons) if reasons else "Normal activity")

    df["Explanation"] = explanations
    return df