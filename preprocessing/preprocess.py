import pandas as pd


def preprocess_data(df):
    df = df.copy()

    df.columns = df.columns.str.strip().str.lower()

    numeric_cols = ["login_hour", "files_accessed", "usb_usage", "download_mb"]
    for col in numeric_cols:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

    if "location" in df.columns:
        df["location"] = df["location"].astype(str).str.strip().str.title()

    if "role" in df.columns:
        df["role"] = df["role"].astype(str).str.strip().str.title()

    return df