# LandingPage -> IDC-BFF -> SFA-VLWI -> Opportunity létrehozás tesztje

from __future__ import annotations

import pandas as pd
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from log_analyzer import fetch_logs_from_dashboards, get_nested, parse_timestamp


def _load_opportunity_payload() -> tuple[dict[str, Any], datetime]:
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

    # Kifejezetten a <-- CLIENT_REQUEST_BODY REST POST /lwi/sfa_vlwi/opportunities sort keressük
    target_rows = df[
        df["log.msg"].astype(str).str.contains(
            r"<--\s+CLIENT_REQUEST_BODY\s+REST\s+POST\s+/lwi/sfa_vlwi/opportunities",
            regex=True,
            na=False,
        )
    ]

    opp_rows = df[
        (df["log.msg"].astype(str).str.contains(r"/lwi/sfa_vlwi/opportunities", regex=False, na=False))
        & (df["log.msg"].astype(str).str.contains(r"\bPOST\b", regex=True, na=False))
    ]

    # Csak az 'idc-bff' által küldött hívásokat tartjuk meg
    idc_rows = opp_rows[
        opp_rows["actor"].astype(str).apply(lambda a: a.split("|")[0].strip() == "idc-bff")
    ]

    if "kubernetes.container_name" in idc_rows.columns and not idc_rows.empty:
        pod_filtered = idc_rows[
            idc_rows["kubernetes.container_name"].astype(str).str.strip() == "idc-bff"
        ]
        if not pod_filtered.empty:
            idc_rows = pod_filtered

    if idc_rows.empty:
        found_actors = sorted({
            str(a).split("|")[0].strip()
            for a in opp_rows.get("actor", pd.Series(dtype=str)).dropna()
            if str(a).split("|")[0].strip()
        })
        pytest.fail(
            f"Nem található 'idc-bff' által küldött POST /lwi/sfa_vlwi/opportunities logsor. "
            f"Talált opportunity POST sorok száma: {len(opp_rows)}, "
            f"talált actorok ezeken a sorokon: {found_actors or 'nincs'}."
        )

    row = idc_rows.iloc[-1]
    def _is_missing(val: Any) -> bool:
        if val is None:
            return True
        if isinstance(val, (dict, list)):
            return len(val) == 0
        try:
            if pd.isna(val):
                return True
        except Exception:
            pass
        return str(val).strip() in ("", "None", "nan", "NaN")

    payload_dict: dict[str, Any] | None = None
    chosen_row = None

    # Végigmegyünk az idc_rows sorain (legfrissebbel kezdve), és az első érvényes payloadot vesszük
    for _, candidate in reversed(list(idc_rows.iterrows())):
        src = candidate.get("_source")
        if isinstance(src, str):
            try:
                src = json.loads(src)
            except Exception:
                src = {}
        if not isinstance(src, dict):
            src = {}

        raw_payload = get_nested(src, "log.communicationPayload.payload.string")
        if _is_missing(raw_payload):
            raw_payload = candidate.get("log.communicationPayload.payload.string")
        if _is_missing(raw_payload):
            raw_payload = candidate.get("payload")
        if _is_missing(raw_payload):
            raw_payload = src.get("payload")

        if _is_missing(raw_payload):
            continue

        if isinstance(raw_payload, dict):
            payload_dict = raw_payload
            chosen_row = candidate
            break

        try:
            parsed = json.loads(str(raw_payload).strip())
            if isinstance(parsed, dict):
                payload_dict = parsed
                chosen_row = candidate
                break
        except json.JSONDecodeError:
            continue

    assert payload_dict is not None and chosen_row is not None, (
        "Az 'idc-bff' opportunity logsorokban nem található érvényes (nem 'nan'/üres) JSON payload."
    )

    log_dt = parse_timestamp(chosen_row["@timestamp"])
    return payload_dict, log_dt

def test_idc_bff_enterprise_opportunity_creation():
    payload, log_dt = _load_opportunity_payload()
    errors: list[str] = []

    def check(cond: bool, msg: str):
        if not cond:
            errors.append(msg)

    # 1. Alap mezők
    check(payload.get("type") == "acquisition", f"type várt: 'acquisition', kapott: {payload.get('type')!r}")
    check(payload.get("subType") == "iTSiMonthly", f"subType várt: 'iTSiMonthly', kapott: {payload.get('subType')!r}")

    check(
        payload.get("status") == "qualifiedLead",
        f"status várt: 'qualifiedLead', kapott: {payload.get('status')!r}",
    )
    check(
        payload.get("completionProbability") == 5,
        f"completionProbability várt: 5, kapott: {payload.get('completionProbability')!r}",
    )
    check(
        payload.get("expectedDuration") == 36,
        f"expectedDuration várt: 36, kapott: {payload.get('expectedDuration')!r}",
    )
    check(
        payload.get("contractType") == "salesAgreement",
        f"contractType várt: 'salesAgreement', kapott: {payload.get('contractType')!r}",
    )
    check(
        payload.get("leadSource") == "landingPagesMicrosite",
        f"leadSource várt: 'landingPagesMicrosite', kapott: {payload.get('leadSource')!r}",
    )

    # 2. Dátumok (sysdate + 60 nap a log időbélyegéhez viszonyítva)
    expected_date_str = (log_dt.date() + timedelta(days=60)).isoformat()
    check(
        payload.get("expectedCompletionDate") == expected_date_str,
        f"expectedCompletionDate várt: '{expected_date_str}', kapott: {payload.get('expectedCompletionDate')!r}",
    )
    check(
        payload.get("expectedBillingDate") == expected_date_str,
        f"expectedBillingDate várt: '{expected_date_str}', kapott: {payload.get('expectedBillingDate')!r}",
    )

    # 3. Description szerkezet ellenőrzése
    desc = str(payload.get("description") or "")
    check(
        desc.startswith("RiskCheck eredmény:"),
        f"description nem 'RiskCheck eredmény:'-vel kezdődik (pl. 'null' előtag van benne?): {desc!r}",
    )
    check(
        "RiskCheck eredmény:" in desc and "Részletek:" in desc,
        f"description hiányzó szekciók ('RiskCheck eredmény:' / 'Részletek:'): {desc!r}",
    )

    # 4. opportunityLineItems[]
    line_items = payload.get("opportunityLineItems")
    check(
        isinstance(line_items, list) and len(line_items) == 1,
        f"opportunityLineItems pontosan 1 elemet kell tartalmazzon, kapott: {len(line_items) if isinstance(line_items, list) else type(line_items)}",
    )

    if isinstance(line_items, list) and len(line_items) >= 1:
        item = line_items[0]
        check(
            bool(item.get("id")),
            f"opportunityLineItems[0].id hiányzik vagy üres: {item.get('id')!r}",
        )
        check(
            item.get("quantity") == 1,
            f"opportunityLineItems[0].quantity várt: 1, kapott: {item.get('quantity')!r}",
        )

        # numOfPeriods lehet a lineItem-en és/vagy a financialData-ban is
        fin = item.get("financialData") or {}
        top_periods = item.get("numOfPeriods")
        fin_periods = fin.get("numOfPeriods")
        check(
            fin_periods == 36,
            f"opportunityLineItems[0].financialData.numOfPeriods várt: 36, kapott: {fin_periods!r}",
        )

        # financialData.margins
        margins = fin.get("margins") or []
        margins_by_type = {m.get("type"): m for m in margins if isinstance(m, dict)}
        for m_type in ("recurringMonthly", "acquisition"):
            m_obj = margins_by_type.get(m_type)
            if not m_obj:
                errors.append(f"financialData.margins hiányzó típus: '{m_type}'")
            else:
                val_obj = m_obj.get("value") or {}
                check(
                    val_obj.get("value") == 1 and val_obj.get("currencyCode") == "HUF",
                    f"financialData.margins['{m_type}'] várt: {{value: 1, currencyCode: 'HUF'}}, kapott: {val_obj!r}",
                )

        # financialData.fees
        fees = fin.get("fees") or []
        rec_fees = [f for f in fees if isinstance(f, dict) and f.get("type") == "recurringFee"]
        if not rec_fees:
            errors.append("financialData.fees hiányzó elem: type='recurringFee'")
        else:
            fee_val = rec_fees[0].get("value") or {}
            check(
                fee_val.get("value") == 1 and fee_val.get("currencyCode") == "HUF",
                f"financialData.fees['recurringFee'] várt: {{value: 1, currencyCode: 'HUF'}}, kapott: {fee_val!r}",
            )

        # relatedProductOfferings[0].id -> "AUTO/..."
        offerings = item.get("relatedProductOfferings") or []
        if not offerings:
            errors.append("opportunityLineItems[0].relatedProductOfferings üres vagy hiányzik")
        else:
            off_id = str(offerings[0].get("id") or "")
            check(
                bool(re.match(r"^AUTO/.+", off_id)),
                f"relatedProductOfferings[0].id 'AUTO/<id>' formátumú kell legyen, kapott: {off_id!r}",
            )

    # 5. relatedParties[] (2 elem: owner -> Party, contact -> ContactParty)
    parties = payload.get("relatedParties")
    check(
        isinstance(parties, list) and len(parties) == 2,
        f"relatedParties pontosan 2 elemet kell tartalmazzon, kapott: {len(parties) if isinstance(parties, list) else type(parties)}",
    )
    if isinstance(parties, list):
        by_role = {p.get("role"): p for p in parties if isinstance(p, dict)}

        owner = by_role.get("owner")
        if not owner:
            errors.append("relatedParties-ből hiányzik a role='owner' elem.")
        else:
            check(
                owner.get("entityReferredType") == "Party",
                f"relatedParties[owner].entityReferredType várt: 'Party', kapott: {owner.get('entityReferredType')!r}",
            )
            check(bool(owner.get("id")), "relatedParties[owner].id üres.")

        contact = by_role.get("contact")
        if not contact:
            errors.append("relatedParties-ből hiányzik a role='contact' elem.")
        else:
            check(
                contact.get("entityReferredType") == "ContactParty",
                f"relatedParties[contact].entityReferredType várt: 'ContactParty', kapott: {contact.get('entityReferredType')!r}",
            )
            check(
                contact.get("entityReferredBaseType") == "Party",
                f"relatedParties[contact].entityReferredBaseType várt: 'Party', kapott: {contact.get('entityReferredBaseType')!r}",
            )
            check(bool(contact.get("id")), "relatedParties[contact].id üres.")

    # 6. characteristics[]
    chars = payload.get("characteristics") or []
    chars_by_name = {c.get("name"): c for c in chars if isinstance(c, dict)}

    expected_chars = {
        "processType": ("string", "Webshop"),
        "sourcePortalAssistance": ("string", "nonAssisted"),
    }
    for c_name, (exp_type, exp_val) in expected_chars.items():
        c_obj = chars_by_name.get(c_name)
        if not c_obj:
            errors.append(f"characteristics-ből hiányzik: '{c_name}'")
        else:
            check(
                c_obj.get("valueType") == exp_type and c_obj.get("value") == exp_val,
                f"characteristics['{c_name}'] várt: (valueType={exp_type!r}, value={exp_val!r}), kapott: {c_obj!r}",
            )

    if errors:
        formatted = "\n - ".join(errors)
        pytest.fail(f"Opportunity payload eltérések ({len(errors)} db):\n - {formatted}")