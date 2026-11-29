from __future__ import annotations

import pandas as pd
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from log_analyzer import fetch_logs_from_dashboards, get_nested, parse_timestamp


def _load_holocron_lead_payload() -> tuple[dict[str, Any], dict[str, str | None]]:
    """
    Kikeresi a logokból a /leadFromRobot végpont POST hívásának payload-ját,
    valamint megpróbálja kinyerni az esetleges ügyfél/vevő azonosítókat a logból.
    """
    corr_id = os.getenv("TEST_CORR_ID", "").strip()
    logs_pkl = os.getenv("TEST_LOGS_PKL", "").strip()

    if logs_pkl and os.path.exists(logs_pkl):
        df = pd.read_pickle(logs_pkl)
    else:
        cookie = os.getenv("OS_SECURITY_COOKIE", "").strip()
        base_url = os.getenv("OS_DASHBOARDS_URL", "https://dashboards-dev1.os.telekom.intra").strip()
        index_pattern = os.getenv("OS_INDEX_PATTERN", "k8s-ict-cm-dev1-default*").strip()
        tenant = os.getenv("TEST_TENANT", "global").strip()

        assert corr_id, "Hiányzik a TEST_CORR_ID környezeti változó."
        assert cookie, "Hiányzik az OS_SECURITY_COOKIE környezeti változó."

        now_utc = datetime.now(timezone.utc)
        start_utc = now_utc - timedelta(days=7)

        df = fetch_logs_from_dashboards(
            correlation_id=corr_id,
            start_utc=start_utc,
            end_utc=now_utc + timedelta(minutes=5),
            session_cookie=cookie,
            base_url=base_url,
            index_pattern=index_pattern,
            size=1000,
            tenant=tenant,
        )

    assert not df.empty, f"Nem található log a correlation_id={corr_id} azonosítóra."

    target_endpoint = r"/lwi/mt_lead_mgmt/reactiveb2bleadmgmt_ak/leadFromRobot"
    
    # Kiszűrjük a megfelelő végpontot hívó sorokat (POST metódussal)
    lead_rows = df[
        (df["path"].astype(str).str.contains(target_endpoint, regex=False, na=False) |
         df["log.msg"].astype(str).str.contains(target_endpoint, regex=False, na=False)) &
        (df["method"].astype(str).str.upper().eq("POST") |
         df["log.msg"].astype(str).str.contains(r"\bPOST\b", regex=True, na=False))
    ]

    # Elfogadjuk az 'idc-bff'-et és a 'common-service'-t is actorként / konténerként
    allowed_actors = {"common-service", "idc-bff"}
    filtered_rows = lead_rows[
        lead_rows["actor"].astype(str).apply(lambda a: a.split("|")[0].strip() in allowed_actors)
    ]

    if "kubernetes.container_name" in filtered_rows.columns and not filtered_rows.empty:
        pod_filtered = filtered_rows[
            filtered_rows["kubernetes.container_name"].astype(str).str.strip().isin(allowed_actors)
        ]
        if not pod_filtered.empty:
            filtered_rows = pod_filtered

    if filtered_rows.empty:
        pytest.fail(f"Nem található megfelelő logsor a POST {target_endpoint} végpontra.")

    payload_dict: dict[str, Any] | None = None
    customer_id: str | None = None
    profile_id: str | None = None

    for _, candidate in reversed(list(filtered_rows.iterrows())):
        src = candidate.get("_source")
        if isinstance(src, str):
            try:
                src = json.loads(src)
            except Exception:
                src = {}
        if not isinstance(src, dict):
            src = {}

        # Elsődlegesen a 'log.communicationPayload.payload.string' mezőt vizsgáljuk
        raw_payload = get_nested(src, "log.communicationPayload.payload.string")
        if not raw_payload or str(raw_payload).strip() in ("None", "nan", "NaN"):
            raw_payload = candidate.get("log.communicationPayload.payload.string")
        if not raw_payload or str(raw_payload).strip() in ("None", "nan", "NaN"):
            raw_payload = candidate.get("payload")
        if not raw_payload or str(raw_payload).strip() in ("None", "nan", "NaN"):
            raw_payload = src.get("payload")

        if not raw_payload or str(raw_payload).strip() in ("None", "nan", "NaN"):
            continue

        if isinstance(raw_payload, dict):
            payload_dict = raw_payload
        else:
            try:
                parsed = json.loads(str(raw_payload).strip())
                if isinstance(parsed, dict):
                    payload_dict = parsed
            except json.JSONDecodeError:
                continue

        if payload_dict:
            # Megpróbáljuk kiszedni a Profile és Customer ID-kat a log kontextusból vagy a payload headerből, ha vannak
            # Pl.: log.params.x-source-system-user -> "/profiles/39814587"
            sys_user = candidate.get("log.params.x-source-system-user") or src.get("log.params.x-source-system-user")
            if sys_user:
                prof_match = re.search(r"profiles/(\d+)", str(sys_user))
                if prof_match:
                    profile_id = prof_match.group(1)
            break

    assert payload_dict is not None, f"A {target_endpoint} logsorokban nem található érvényes JSON payload."

    extracted_meta = {
        "customer_id": customer_id,
        "profile_id": profile_id
    }

    return payload_dict, extracted_meta


def test_holocron_custom_lead_creation():
    """
    A Robot Lead végpontra küldött payload és mezők precíz, maradéktalan ellenőrzése.
    """
    payload, meta = _load_holocron_lead_payload()
    errors: list[str] = []

    def check(cond: bool, msg: str):
        if not cond:
            errors.append(msg)

    # 1. immediateAllocation ellenőrzése (mindig kötelezően explicit false)
    check(
        payload.get("immediateAllocation") is False,
        f"immediateAllocation várt: false | kapott: {payload.get('immediateAllocation')!r}"
    )

    # 2. customerDemand ellenőrzése
    # Elvárt formátum: "Holocron 2.0 egyedi konfigurációs kérés"<br>"Üzenet: {form.message}"
    customer_demand = str(payload.get("customerDemand") or "")
    
    expected_header = "Holocron 2.0 egyedi konfigurációs kérés"
    check(
        expected_header in customer_demand,
        f"customerDemand-ből hiányzik a kötelező fejléc! Várt: '{expected_header}', kapott: {customer_demand!r}"
    )
    
    check(
        "<br>" in customer_demand,
        f"customerDemand-ben a fejlécet és az üzenetet egy '<br>' tag-nek kell elválasztania! Kapott: {customer_demand!r}"
    )
    
    check(
        "Üzenet:" in customer_demand,
        f"customerDemand-ből hiányzik az 'Üzenet:' szekció! Kapott: {customer_demand!r}"
    )
    
    message_part = customer_demand.split("Üzenet:")[-1].strip()
    check(
        len(message_part) > 0 and message_part.lower() != "none",
        f"customerDemand 'Üzenet:' része nem lehet üres! Kapott: {message_part!r}"
    )

    # 3. additionalInformation ellenőrzése
    additional_info = str(payload.get("additionalInformation") or "").strip()
    check(
        bool(additional_info),
        "additionalInformation mezőnek léteznie kell, nem lehet üres!"
    )

    # Ha van Profile az adatban (vagy log params-ban, vagy a szövegben magában)
    # Támogatja mindkét formátumot: "Profile: /profiles/39814587" és "Profile: [39814587|http://...]"
    if "Profile:" in additional_info:
        profile_pattern = r"Profile:\s+(?:/profiles/)?(\d+|\[[^|\]]+\|http://[^|\]]+/\])"
        profile_match = re.search(profile_pattern, additional_info)
        check(
            bool(profile_match),
            f"A 'Profile' formátuma az additionalInformation-ben hibás! Kapott: {additional_info!r}"
        )
    else:
        errors.append(f"A belépett ügyfélhez tartozó 'Profile:' hiányzik az additionalInformation-ből! Kapott: {additional_info!r}")

    # Ha van Customer az adatban
    # Támogatja mindkét formátumot: "Customer: 686264319" és "Customer: [686264319|http://...]"
    if "Customer:" in additional_info:
        customer_pattern = r"Customer:\s+(\d+|\[[^|\]]+\|http://[^|\]]+/\])"
        customer_match = re.search(customer_pattern, additional_info)
        check(
            bool(customer_match),
            f"A 'Customer' formátuma az additionalInformation-ben hibás! Kapott: {additional_info!r}"
        )
    else:
        errors.append(f"A választott vevőhöz tartozó 'Customer:' hiányzik az additionalInformation-ből! Kapott: {additional_info!r}")

    # RiskCheck / RiskMang eredmény ellenőrzése (ha szerepel a szövegben)
    if "RiskCheck" in additional_info or "customerCheck" in additional_info:
        # Elfogadja a "RiskCheck eredmény:" és a "customerCheck: {response}" formákat is
        check(
            "Részletek:" in additional_info,
            f"A RiskCheck szekcióból hiányzik a 'Részletek:' rész! Kapott: {additional_info!r}"
        )

    # Ha a teszt elbukott, kiírjuk az összes hibát összefoglalva
    if errors:
        formatted = "\n - ".join(errors)
        pytest.fail(f"Holocron Lead payload eltérések ({len(errors)} db):\n - {formatted}")
