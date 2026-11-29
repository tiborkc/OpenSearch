import os
from datetime import datetime, timedelta, timezone

from log_analyzer import extract_rest_calls, fetch_logs_from_dashboards


def test_endpoints_for_correlation():
    corr_id = os.getenv("TEST_CORR_ID", "").strip()
    cookie = os.getenv("OS_SECURITY_COOKIE", "").strip()
    assert corr_id, "Add meg a TEST_CORR_ID környezeti változót."
    assert cookie, "Add meg az OS_SECURITY_COOKIE környezeti változót."

    index_pattern = os.getenv("OS_INDEX_PATTERN", "k8s-ict-cm-dev1-default*")
    hours_back = int(os.getenv("TEST_LOOKBACK_HOURS", "24"))

    end_utc = datetime.now(timezone.utc)
    start_utc = end_utc - timedelta(hours=hours_back)

    df = fetch_logs_from_dashboards(
        correlation_id=corr_id,
        start_utc=start_utc,
        end_utc=end_utc,
        session_cookie=cookie,
        index_pattern=index_pattern,
    )
    assert not df.empty, f"Nem érkezett logsor a '{corr_id}' correlation_id-hoz."

    calls = extract_rest_calls(df)
    assert len(calls) > 0, "Nem található REST hívás a logokban."

    # Saját végpont-ellenőrzéseidet ide írhatod (akkor is fut, ha nincs hiba):
    paths = [c["path"] for c in calls if c["path"]]
    assert any("/execute" in p for p in paths), "Hiányzik az /execute végpont hívása."

    server_errors = [c for c in calls if c["status"] is not None and c["status"] >= 500]
    assert not server_errors, f"5xx hibák történtek: {server_errors}"