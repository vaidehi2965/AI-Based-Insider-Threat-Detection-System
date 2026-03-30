from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder


def detect_anomalies(df):
    df = df.copy()

    feature_cols = ["login_hour", "files_accessed", "usb_usage", "download_mb"]

    if "location" in df.columns:
        le_location = LabelEncoder()
        df["location_encoded"] = le_location.fit_transform(df["location"])
        feature_cols.append("location_encoded")

    if "role" in df.columns:
        le_role = LabelEncoder()
        df["role_encoded"] = le_role.fit_transform(df["role"])
        feature_cols.append("role_encoded")

    X = df[feature_cols]

    model = IsolationForest(
        n_estimators=100,
        contamination=0.1,
        random_state=42
    )
    model.fit(X)

    preds = model.predict(X)
    scores = model.decision_function(X)

    df["anomaly"] = [1 if p == -1 else 0 for p in preds]
    df["anomaly_score"] = (-scores * 100).round(2)

    return df