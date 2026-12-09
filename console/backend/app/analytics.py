import pandas as pd

SEVERITIES = ["critical", "high", "medium", "low", "info"]


def classify(cvss: float) -> str:
    """CVSS v3 qualitative bands. Severity is always computed here, never accepted from clients."""
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    if cvss > 0.0:
        return "low"
    return "info"


def summarize(df: pd.DataFrame) -> dict:
    empty = {"total": 0, "open": 0, "mean_cvss": 0.0, "by_severity": {s: 0 for s in SEVERITIES},
             "by_status": {}, "by_category": {}, "weekly": []}
    if df.empty:
        return empty
    df = df.assign(cvss=df["cvss"].astype(float), created_at=pd.to_datetime(df["created_at"], utc=True))
    sev = df["severity"].value_counts().reindex(SEVERITIES, fill_value=0)
    weekly = df.set_index("created_at").resample("W").size().tail(12)
    return {
        "total": int(len(df)),
        "open": int((df["status"] != "fixed").sum()),
        "mean_cvss": round(float(df["cvss"].mean()), 1),
        "by_severity": {s: int(sev[s]) for s in SEVERITIES},
        "by_status": {k: int(v) for k, v in df["status"].value_counts().items()},
        "by_category": {k: int(v) for k, v in df["category"].value_counts().items()},
        "weekly": [{"week": i.strftime("%Y-%m-%d"), "count": int(n)} for i, n in weekly.items()],
    }
