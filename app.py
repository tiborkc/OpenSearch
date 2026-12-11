import json
from datetime import datetime, time, timedelta, timezone
import re

import pandas as pd
import streamlit as st
from dotenv import load_dotenv
from typing import Any

from log_analyzer import (
    compute_call_durations,
    extract_rest_calls,
    fetch_index_patterns,
    fetch_logs_from_dashboards,
    fetch_tenants,
    find_error_cases,
    find_rest_call_pair,
)

from auth_playwright import refresh_security_cookie_silently
from browser_auth_storage import browser_auth_storage

from external_api_client import (
    call_entity_get_api,
    extract_entity_ids_from_df,
    call_amdocs_skip_api,
)

load_dotenv()

st.set_page_config(page_title="OpenSearch Pro Max", layout="wide")


def render_smart_payload(text_content: str):
    lines = text_content.split("\n")
    if len(lines) > 1:
        header = lines[0]
        payload_body = "\n".join(lines[1:])
        st.caption(f"Log event: `{header}`")
        try:
            json_obj = json.loads(payload_body.strip())
            st.json(json_obj)
        except Exception:
            st.code(text_content, language="json" if "{" in text_content else "text")
    else:
        st.code(text_content, language="text")


def _safe_remove_query_param(key: str) -> None:
    try:
        del st.query_params[key]
    except Exception:
        pass


def _now_utc_sec() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _compute_quick_window(window: str, ref_utc: datetime) -> tuple[datetime, datetime] | None:
    ref_sec = ref_utc.replace(microsecond=0)
    if window == "1 ó":
        return ref_sec - timedelta(hours=1), ref_sec
    if window == "4 ó":
        return ref_sec - timedelta(hours=4), ref_sec
    if window == "Ma":
        start_today = datetime.combine(ref_sec.date(), time.min, tzinfo=timezone.utc)
        return start_today, ref_sec
    return None


def _set_window_in_state(start_utc: datetime, end_utc: datetime) -> None:
    s = start_utc.astimezone(timezone.utc).replace(microsecond=0)
    e = end_utc.astimezone(timezone.utc).replace(microsecond=0)
    st.session_state["start_date_val"] = s.date()
    st.session_state["start_time_val"] = s.time()
    st.session_state["end_date_val"] = e.date()
    st.session_state["end_time_val"] = e.time()


def _refresh_time_window_to_now(ref_utc: datetime | None = None) -> tuple[datetime, datetime]:
    now_sec = (ref_utc or _now_utc_sec()).astimezone(timezone.utc).replace(microsecond=0)
    quick_window = st.session_state.get("quick_window_val", "1 ó")
    computed = _compute_quick_window(quick_window, now_sec)
    if computed is not None:
        start_utc, end_utc = computed
        _set_window_in_state(start_utc, end_utc)
        return start_utc, end_utc

    prev_start = datetime.combine(
        st.session_state["start_date_val"],
        st.session_state["start_time_val"],
        tzinfo=timezone.utc,
    ).replace(microsecond=0)
    prev_end = datetime.combine(
        st.session_state["end_date_val"],
        st.session_state["end_time_val"],
        tzinfo=timezone.utc,
    ).replace(microsecond=0)

    if prev_end > prev_start:
        duration = prev_end - prev_start
        start_utc = now_sec - duration
    else:
        start_utc = min(prev_start, now_sec)

    end_utc = now_sec
    _set_window_in_state(start_utc, end_utc)
    return start_utc, end_utc


def _build_filled_details(row: pd.Series) -> dict:
    details = {}
    for col_name, val in row.items():
        if col_name == "_source":
            continue
        if val is None or (not isinstance(val, (dict, list)) and pd.isna(val)):
            continue
        val_str = str(val).strip()
        if val_str in ("", "None", "nan", "{}", "[]", '{"string":""}', '{"string": ""}'):
            continue
        parsed_val = val
        if isinstance(val, str) and (val.startswith("{") or val.startswith("[")):
            try:
                parsed_val = json.loads(val)
            except Exception:
                pass
        details[col_name] = parsed_val
    return details


def _infer_target_service(path: str, m2m_target: str = "") -> str:
    if m2m_target and m2m_target not in ("UNKNOWN", "None", "nan"):
        return m2m_target
    if not path:
        return "Ismeretlen célrendszer"
    parts = [p for p in path.strip("/").split("/") if p]
    if len(parts) >= 2 and parts[0] == "lwi":
        return f"{parts[1]} ({path})"
    return path


def _pretty_payload_text(raw_items: list[str]) -> str:
    if not raw_items:
        return "Nincs elérhető payload."
    cleaned_blocks = []
    for item in raw_items:
        lines = item.split("\n")
        body = "\n".join(lines[1:]).strip() if len(lines) > 1 else item.strip()
        try:
            parsed = json.loads(body)
            cleaned_blocks.append(json.dumps(parsed, indent=2, ensure_ascii=False))
        except Exception:
            cleaned_blocks.append(body)
    return "\n\n---\n\n".join(cleaned_blocks)


def _clean_sender_text(raw_who: str) -> str:
    text = (raw_who or "").strip()
    if not text:
        return "Ismeretlen küldő"
    if " — " in text:
        return text.rsplit(" — ", 1)[-1].strip()
    return text


def _clean_receiver_text(raw_what: str, path_hint: str = "") -> str:
    if path_hint and path_hint.strip():
        return path_hint.strip()
    text = (raw_what or "").strip()
    if not text:
        return "Ismeretlen cél"
    slash_idx = text.find("/")
    if slash_idx != -1:
        sub = text[slash_idx:]
        pipe_idx = sub.find("|")
        if pipe_idx != -1:
            sub = sub[:pipe_idx]
        return sub.strip().split()[0] if sub.strip() else "Ismeretlen cél"
    return text


def _extract_ticket_candidates(df_source: pd.DataFrame, tenant_name: str, fallback_corr_id: str) -> list[dict]:
    candidates: list[dict] = []
    if df_source is None or df_source.empty:
        return candidates

    errors = find_error_cases(df_source)
    for idx, case in enumerate(errors, start=1):
        sender = _clean_sender_text(case.who)
        target = _clean_receiver_text(case.what)
        req_text = _pretty_payload_text(case.request_summary)
        resp_text = _pretty_payload_text(case.response_summary)

        corr_id = fallback_corr_id
        req_id = ""
        path = ""
        method = ""
        status = ""
        func_name = ""

        if case.raw_sources:
            first_src = case.raw_sources[0] if isinstance(case.raw_sources, list) else case.raw_sources
            if isinstance(first_src, dict):
                corr_id = (
                    first_src.get("log.correlationId")
                    or first_src.get("log.params.x-correlation-id")
                    or corr_id
                )
                req_id = first_src.get("request_id") or first_src.get("log.requestId") or ""
                path = first_src.get("path") or ""
                method = first_src.get("method") or ""
                status = str(first_src.get("status") or "")
                func_name = first_src.get("log.params.x-function-name") or ""
                if path:
                    target = _clean_receiver_text(case.what, path)

        candidates.append({
            "label": f"[{tenant_name}] #{idx} | {case.timestamp} | {sender} -> {case.what[:70]}",
            "tenant": tenant_name,
            "timestamp": str(case.timestamp),
            "sender": sender,
            "receiver": target,
            "method": method,
            "path": path,
            "status": status,
            "function_name": func_name,
            "summary": case.what,
            "request_body": req_text,
            "response_body": resp_text,
            "correlation_id": str(corr_id or fallback_corr_id),
            "request_id": str(req_id),
        })

    if not candidates and "status" in df_source.columns:
        status_series = pd.to_numeric(df_source["status"], errors="coerce")
        err_rows = df_source[status_series >= 400]
        for idx, (_, row) in enumerate(err_rows.iterrows(), start=1):
            paired = find_rest_call_pair(df_source, row.name)
            req_row = paired["request"] if paired else row
            resp_row = paired["response"] if paired else row

            actor = str(resp_row.get("actor") or req_row.get("actor") or "Ismeretlen")
            self_m2m = str(req_row.get("log.params.x-self-m2m-user-id") or "")
            target_m2m = str(req_row.get("log.params.x-m2m-user-id") or "")
            path = str(req_row.get("path") or resp_row.get("path") or "")
            method = str(req_row.get("method") or resp_row.get("method") or "")
            status = str(resp_row.get("status") or "")
            func_name = str(req_row.get("log.params.x-function-name") or "")
            corr_id = str(
                resp_row.get("log.correlationId")
                or req_row.get("log.correlationId")
                or fallback_corr_id
            )
            req_id = str(resp_row.get("request_id") or req_row.get("request_id") or "")

            sender = f"{actor} ({self_m2m})" if self_m2m and self_m2m != actor else actor
            receiver = _infer_target_service(path, target_m2m)

            req_payload = req_row.get("payload") or req_row.get("log.communicationPayload.payload.string") or ""
            resp_payload = (
                resp_row.get("payload")
                or resp_row.get("log.communicationPayload.payload.string")
                or resp_row.get("log.msg")
                or ""
            )

            candidates.append({
                "label": f"[{tenant_name}] HTTP {status} | {resp_row.get('@timestamp', '')} | {sender} -> {method} {path}",
                "tenant": tenant_name,
                "timestamp": str(resp_row.get("@timestamp", "")),
                "sender": sender,
                "receiver": receiver,
                "method": method,
                "path": path,
                "status": status,
                "function_name": func_name,
                "summary": f"HTTP {status} hiba ({method} {path})",
                "request_body": _pretty_payload_text([str(req_payload)]) if str(req_payload).strip() else "Nincs request payload.",
                "response_body": _pretty_payload_text([str(resp_payload)]) if str(resp_payload).strip() else "Nincs response payload.",
                "correlation_id": corr_id,
                "request_id": req_id,
            })

    return candidates


# ── SESSION STATE ──────────────────────────────────────────────────────────────

now_init = _now_utc_sec()
_env_cookie = ""

_defaults: dict = {
    "correlation_id_val": "",
    "quick_window_val": "1 ó",
    "selected_env": "Dev 1",
    "start_date_val": (now_init - timedelta(hours=1)).date(),
    "start_time_val": (now_init - timedelta(hours=1)).time(),
    "end_date_val": now_init.date(),
    "end_time_val": now_init.time(),
    "logs_df": None,
    "last_queried_range": None,
    "size_limit_val": 500,
    "show_all_tenants_val": False,
    "tenants_dict": {},
    "last_fetched_tenant": None,
    "tenants_loaded_for_cookie": None,
    "index_selectbox_idx": 0,
    "index_patterns": [],
    "selected_tenant_val": "",
    "selected_index_val": "",
    "last_selected_env": None,
    "url_state_restored": False,
    "session_cookie_value": _env_cookie,
    "res_username_value": "",
    "res_password_value": "",
    "last_order_api_result": {},
}

for _k, _v in _defaults.items():
    if _k not in st.session_state:
        st.session_state[_k] = _v

if st.session_state.get("cookie_just_refreshed"):
    st.session_state["auth_cookie_needs_display"] = True
if st.session_state.pop("auth_cookie_needs_display", False):
    st.session_state["cookie_input_widget"] = st.session_state.get("session_cookie_value", "")

if (
    "res_username_widget" in st.session_state
    and "res_password_widget" in st.session_state
    and (
        (st.session_state.get("res_username_widget") or "").strip()
        != st.session_state.get("res_username_value", "")
        or st.session_state.get("res_password_widget")
        != st.session_state.get("res_password_value", "")
    )
):
    st.session_state["session_cookie_value"] = ""
    st.session_state["cookie_input_widget"] = ""
    st.session_state["tenants_dict"] = {}
    st.session_state["tenants_loaded_for_cookie"] = None
    st.session_state["last_fetched_tenant"] = None
    st.session_state["res_username_value"] = (st.session_state.get("res_username_widget") or "").strip()
    st.session_state["res_password_value"] = st.session_state.get("res_password_widget", "")

_saved_browser_auth = browser_auth_storage(
    username=st.session_state.get("res_username_value", ""),
    password=st.session_state.get("res_password_value", ""),
    cookie=st.session_state.get("session_cookie_value", ""),
)

if (
    not st.session_state.get("browser_auth_restored")
    and isinstance(_saved_browser_auth, dict)
    and _saved_browser_auth.get("restored") is True  
    and (                                             
        _saved_browser_auth.get("username")
        or _saved_browser_auth.get("password")
        or _saved_browser_auth.get("cookie")
    )
):
    _restored_username = (_saved_browser_auth.get("username") or "").strip()
    _restored_password = _saved_browser_auth.get("password", "")
    _restored_cookie   = _saved_browser_auth.get("cookie", "")

    st.session_state["res_username_widget"]  = _restored_username
    st.session_state["res_password_widget"]  = _restored_password
    st.session_state["res_username_value"]   = _restored_username
    st.session_state["res_password_value"]   = _restored_password
    st.session_state["cookie_input_widget"]  = _restored_cookie
    st.session_state["session_cookie_value"] = _restored_cookie
    st.session_state["browser_auth_restored"] = True


if "cookie_input_widget" not in st.session_state:
    st.session_state["cookie_input_widget"] = ""


@st.dialog("API lekérdezés eredménye", width="large")
def _show_api_response_dialog(result: dict[str, Any]) -> None:
    st.caption(
        f"Környezet: `{result.get('env', '')}` | Típus: `{result.get('entity_type', '')}` | "
        f"ID: `{result.get('entity_id', '')}`"
    )
    if result.get("url"):
        st.code(result["url"], language="text")

    status_code = result.get("status_code")
    if result.get("ok"):
        st.success(f"Sikeres válasz (HTTP {status_code})")
    else:
        st.error(f"Hiba: {result.get('error') or 'Ismeretlen hiba'}")

    body_text = result.get("body_text") or ""
    if body_text:
        st.markdown("**Válasz:**")
        st.code(
            body_text,
            language="json" if body_text.lstrip().startswith(("{", "[")) else "text",
        )
    else:
        st.info("A válasz törzse üres.")


# ── URL STATE RESTORE ──────────────────────────────────────────────────────────

_saved = st.query_params

if not st.session_state["url_state_restored"]:
    _env_from_url = _saved.get("env")
    if _env_from_url in ("Dev 1", "Dev 2"):
        st.session_state["selected_env"] = _env_from_url

    if "cols" in _saved and _saved["cols"].strip():
        _url_cols = [c.strip() for c in _saved["cols"].split(",") if c.strip()]
        if _url_cols:
            st.session_state["persistent_visible_columns"] = _url_cols

    for _param, _key in {
        "tenant": "selected_tenant_val",
        "index": "selected_index_val",
    }.items():
        if _param in _saved:
            st.session_state[_key] = _saved[_param]

    if _saved.get("restore") == "1":
        if "id" in _saved:
            st.session_state["correlation_id_val"] = _saved["id"]

        if "size" in _saved:
            try:
                st.session_state["size_limit_val"] = max(10, min(500, int(_saved["size"])))
            except ValueError:
                pass

        if "all_tenants" in _saved:
            st.session_state["show_all_tenants_val"] = _saved["all_tenants"] == "1"

        restored_any_time = False
        for _param, _key in (
            ("start_date", "start_date_val"),
            ("start_time", "start_time_val"),
            ("end_date", "end_date_val"),
            ("end_time", "end_time_val"),
        ):
            if _param in _saved:
                try:
                    st.session_state[_key] = (
                        datetime.fromisoformat(_saved[_param]).date()
                        if "date" in _param
                        else time.fromisoformat(_saved[_param]).replace(microsecond=0)
                    )
                    restored_any_time = True
                except ValueError:
                    pass

        if restored_any_time:
            st.session_state["quick_window_val"] = "Egyéni"

    st.session_state["url_state_restored"] = True


def extract_product_ids_from_order_response(body_text: str) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    try:
        data = json.loads(body_text)
    except Exception:
        return result
    order_items = data if isinstance(data, list) else data.get("orderItems", [])
    if not isinstance(order_items, list):
        return result
    for item in order_items:
        for instance in (item.get("instanceItems") or []):
            product = instance.get("product") or {}
            pid = (product.get("id") or "").strip()
            if pid and pid not in seen:
                seen.add(pid)
                result.append(pid)
    return result


def _payload_has_quote_reference(raw_payload: Any, quote_id: str) -> bool:
    if isinstance(raw_payload, str):
        try:
            payload_obj = json.loads(raw_payload)
        except (TypeError, ValueError):
            return False
    else:
        payload_obj = raw_payload

    quote_id = str(quote_id).strip()
    if not quote_id:
        return False

    def walk(node: Any, in_quote_ref: bool = False) -> bool:
        if isinstance(node, dict):
            for key, value in node.items():
                normalized_key = re.sub(r"[^a-z0-9]", "", str(key).lower())
                quote_context = in_quote_ref or normalized_key.startswith("quote")
                if normalized_key in {"quoteid", "quoteidentifier"}:
                    if str(value).strip() == quote_id:
                        return True
                if quote_context and normalized_key in {"id", "identifier", "value", "href"}:
                    value_text = str(value).strip()
                    if value_text == quote_id or value_text.rstrip("/").endswith("/" + quote_id):
                        return True
                if walk(value, quote_context):
                    return True
        elif isinstance(node, list):
            return any(walk(item, in_quote_ref) for item in node)
        return False

    return walk(payload_obj)


# ── SIDEBAR ────────────────────────────────────────────────────────────────────

ENV_MAP: dict[str, str] = {
    "Dev 1": "https://dashboards-dev1.os.telekom.intra",
    "Dev 2": "https://dashboards-dev2.os.telekom.intra",
}

with st.sidebar:
    st.header("Kapcsolat és szűrők")

    env_list = list(ENV_MAP.keys())
    chosen_env: str = st.selectbox(
        "Környezet",
        options=env_list,
        index=env_list.index(st.session_state["selected_env"])
        if st.session_state["selected_env"] in env_list
        else 0,
        key="selected_env",
        help="Válassz a Dev 1 és Dev 2 környezetek közül.",
    )
    base_url: str = ENV_MAP[chosen_env]

    if (
        st.session_state["last_selected_env"] is not None
        and st.session_state["last_selected_env"] != chosen_env
    ):
        st.session_state["tenants_dict"] = {}
        st.session_state["index_patterns"] = []
        st.session_state["last_fetched_tenant"] = None
        st.session_state["tenants_loaded_for_cookie"] = None
        st.session_state["selected_tenant_val"] = ""
        st.session_state["selected_index_val"] = ""
        st.session_state["logs_df"] = None
        st.session_state["last_queried_range"] = None
        st.session_state["last_selected_env"] = chosen_env
        st.query_params["env"] = chosen_env
        st.query_params["restore"] = "0"
        _safe_remove_query_param("tenant")
        _safe_remove_query_param("index")
        st.rerun()

    if st.session_state["last_selected_env"] is None:
        st.session_state["last_selected_env"] = chosen_env

    credentials_visible = st.session_state.get(
        "show_res_credentials",
        not bool(st.session_state.get("session_cookie_value", "").strip()),
    )
    if st.session_state.get("session_cookie_value", "").strip() and not credentials_visible:
        if st.button("RES belépési adatok módosítása", use_container_width=True):
            st.session_state["show_res_credentials"] = True
            st.rerun()
        res_username = st.session_state.get("res_username_value", "")
        res_password = st.session_state.get("res_password_value", "")
        session_cookie = st.session_state.get("session_cookie_value", "")
    else:
        res_username: str = st.text_input("RES user", key="res_username_widget")
        res_password: str = st.text_input("RES password", key="res_password_widget", type="password")
        session_cookie: str = st.text_input(
            "security_authentication",
            key="cookie_input_widget",
            type="password",
            help="401-es válasznál automatikusan frissül a Playwright segítségével.",
        )

    if (
        res_username.strip() != st.session_state["res_username_value"]
        or res_password != st.session_state["res_password_value"]
    ):
        st.session_state["session_cookie_value"] = ""
        st.session_state["cookie_input_widget"] = ""
        st.session_state["tenants_dict"] = {}
        st.session_state["tenants_loaded_for_cookie"] = None
        st.session_state["last_fetched_tenant"] = None

    st.session_state["res_username_value"] = res_username.strip()
    st.session_state["res_password_value"] = res_password

    if session_cookie != st.session_state["session_cookie_value"]:
        st.session_state["session_cookie_value"] = session_cookie

    active_cookie: str = st.session_state.get("session_cookie_value", "").strip() or ""

    has_auth_source = bool(
        active_cookie
        or (st.session_state["res_username_value"] and st.session_state["res_password_value"])
    )

    auto_refresh_tenants = bool(st.session_state.pop("cookie_just_refreshed", False))
    needs_initial_tenant_load = bool(
        has_auth_source
        and not st.session_state["tenants_dict"]
        and st.session_state["tenants_loaded_for_cookie"] != active_cookie
    )

    manual_refresh = False
    if has_auth_source:
        manual_refresh = st.button("Frissítés", use_container_width=True)
        if manual_refresh or auto_refresh_tenants or needs_initial_tenant_load:
            try:
                latest_cookie = (
                    st.session_state.get("session_cookie_value") or active_cookie or ""
                ).strip()
                with st.spinner("Betöltés..."):
                    if not latest_cookie and st.session_state["res_username_value"] and st.session_state["res_password_value"]:
                        latest_cookie = refresh_security_cookie_silently(
                            base_url=base_url,
                            username=st.session_state["res_username_value"],
                            password=st.session_state["res_password_value"],
                        )
                        st.session_state["session_cookie_value"] = latest_cookie
                        st.session_state["auth_cookie_needs_display"] = True
                        st.session_state["auth_cookie_just_acquired"] = True
                    fetched_tenants = fetch_tenants(latest_cookie, base_url)
                    after_cookie = (
                        st.session_state.get("session_cookie_value") or latest_cookie or ""
                    ).strip()
                    st.session_state["tenants_dict"] = fetched_tenants
                    st.session_state["show_res_credentials"] = False
                    st.session_state["tenants_loaded_for_cookie"] = after_cookie
                    st.session_state["last_fetched_tenant"] = None
                    if fetched_tenants:
                        enabled_count = sum(1 for v in fetched_tenants.values() if v)
                        st.toast(f"{len(fetched_tenants)} tenant betöltve ({enabled_count} aktív)")
                    else:
                        st.warning("Nem sikerült tenantokat betölteni. Ellenőrizd a belépést, majd próbáld újra a Frissítés gombbal.")
            except Exception as exc:
                st.error(f"Tenant lekérdezési hiba: {exc}")

    if st.session_state.pop("auth_cookie_just_acquired", False):
        st.rerun()

    tenants_dict: dict[str, bool] = st.session_state["tenants_dict"]
    saved_tenant: str = st.session_state.get("selected_tenant_val", "")

    show_all_tenants: bool = False
    selected_tenant: str = ""

    if tenants_dict:
        show_all_tenants = st.toggle(
            "Inaktív tenantok megjelenítése",
            key="show_all_tenants_val",
            help="Ha bekapcsolod, a false értékű tenantok is látszanak.",
        )
        tenant_options = (
            sorted(tenants_dict.keys())
            if show_all_tenants
            else sorted(k for k, v in tenants_dict.items() if v)
        )
        if tenant_options:
            selected_tenant = st.selectbox(
                "Tenantok",
                options=[""] + tenant_options,
                index=(tenant_options.index(saved_tenant) + 1) if saved_tenant in tenant_options else 0,
                key="selected_tenant_val",
                help="Válaszd ki a tenantot.",
                placeholder="Válassz...",
            )
        else:
            st.warning("Nincs találat a szűrőre.")
            selected_tenant = ""
    else:
        pending_tenant = (st.session_state.get("selected_tenant_val") or "").strip()
        if has_auth_source or pending_tenant:
            selected_tenant = pending_tenant
            st.selectbox(
                "Tenant",
                options=[pending_tenant] if pending_tenant else [],
                index=0 if pending_tenant else None,
                key="tenant_pending_restore_widget",
                disabled=True,
                placeholder="Tenantok betöltése...",
            )
        else:
            selected_tenant = st.selectbox(
                "Tenant",
                options=["global"],
                index=0,
                key="selected_tenant_val",
                help="A tenantok automatikusan frissülnek.",
            )
        st.caption("A tenantok automatikusan frissülnek, amint érvényes a belépés.")


    if selected_tenant:
        st.query_params["tenant"] = selected_tenant
    else:
        _safe_remove_query_param("tenant")

    if st.session_state.get("selected_index_val"):
        st.query_params["index"] = st.session_state["selected_index_val"]
    else:
        _safe_remove_query_param("index")

    has_selected_tenant = bool((selected_tenant or "").strip())

    if has_selected_tenant:
        if has_auth_source and selected_tenant != st.session_state["last_fetched_tenant"]:
            try:
                with st.spinner(f"Indexek betöltése ({selected_tenant})..."):
                    fetched = fetch_index_patterns(active_cookie, base_url, tenant=selected_tenant)
                    st.session_state["index_patterns"] = fetched
                    st.session_state["last_fetched_tenant"] = selected_tenant
                    st.session_state["index_selectbox_idx"] = 0
            except Exception as exc:
                st.error(f"Index lekérdezési hiba: {exc}")

        index_options: list[str] = st.session_state.get("index_patterns") or []
        saved_index: str = st.session_state.get("selected_index_val") or ""
        if not index_options and st.query_params.get("restore") == "1" and saved_index:
            index_options = [saved_index]
        default_index = (
            index_options.index(saved_index)
            if saved_index in index_options
            else min(st.session_state["index_selectbox_idx"], max(0, len(index_options) - 1))
        )
        index_pattern: str = st.selectbox(
            "Index",
            options=index_options,
            index=default_index if index_options else None,
            key="selected_index_val",
            placeholder="Válassz indexet",
            disabled=len(index_options) == 0,
        )
    else:
        st.session_state["index_patterns"] = []
        st.session_state["last_fetched_tenant"] = None
        index_pattern = st.selectbox(
            "Index",
            options=[],
            index=None,
            placeholder="Nincs kiválasztva Tenant",
            disabled=True,
        )

    is_sidebar_disabled = not (has_selected_tenant and index_pattern)

    correlation_id: str = st.text_input(
        "ID",
        key="correlation_id_val",
        disabled=is_sidebar_disabled,
        placeholder="Nincs kiválasztva Tenant" if is_sidebar_disabled else "Keresés...",
    )

    st.write("**Időablak (UTC):**")
    q_col1, q_col2, q_col3 = st.columns(3)
    for col, label in ((q_col1, "1 ó"), (q_col2, "4 ó"), (q_col3, "Ma")):
        if col.button(
            label,
            use_container_width=True,
            disabled=is_sidebar_disabled,
            type="primary" if st.session_state["quick_window_val"] == label else "secondary",
        ):
            st.session_state["quick_window_val"] = label
            computed = _compute_quick_window(label, _now_utc_sec())
            if computed is not None:
                _set_window_in_state(*computed)
            st.rerun()

    previous_time_range = (
        st.session_state["start_date_val"],
        st.session_state["start_time_val"].replace(microsecond=0),
        st.session_state["end_date_val"],
        st.session_state["end_time_val"].replace(microsecond=0),
    )

    col_d1, col_d2 = st.columns(2)
    with col_d1:
        start_date = st.date_input("Kezdő dátum", value=previous_time_range[0], disabled=is_sidebar_disabled)
        start_t = st.time_input("-tól", value=previous_time_range[1], step=timedelta(seconds=1), disabled=is_sidebar_disabled).replace(microsecond=0)
    with col_d2:
        end_date = st.date_input("Záró dátum", value=previous_time_range[2], disabled=is_sidebar_disabled)
        end_t = st.time_input("-ig", value=previous_time_range[3], step=timedelta(seconds=1), disabled=is_sidebar_disabled).replace(microsecond=0)

    current_time_range = (start_date, start_t, end_date, end_t)
    if current_time_range != previous_time_range:
        st.session_state["quick_window_val"] = "Egyéni"

    st.session_state["start_date_val"] = start_date
    st.session_state["start_time_val"] = start_t
    st.session_state["end_date_val"] = end_date
    st.session_state["end_time_val"] = end_t

    size_limit: int = st.number_input(
        "Max találatok",
        min_value=500,
        max_value=1000,
        step=50,
        key="size_limit_val",
        disabled=is_sidebar_disabled,
    )

    run_btn = st.button(
        "Lekérdezés és elemzés",
        type="primary",
        use_container_width=True,
        disabled=is_sidebar_disabled,
    )

    if run_btn:
        st.session_state["logs_df"] = None
        st.session_state["last_queried_range"] = None
        st.session_state["last_order_api_result"] = {}

        _refreshed_start, _refreshed_end = _refresh_time_window_to_now(_now_utc_sec())

        st.query_params["restore"] = "1"
        st.query_params["env"] = chosen_env
        st.query_params["tenant"] = selected_tenant
        st.query_params["index"] = index_pattern or ""
        st.query_params["id"] = correlation_id.strip()
        st.query_params["start_date"] = _refreshed_start.date().isoformat()
        st.query_params["start_time"] = _refreshed_start.time().isoformat()
        st.query_params["end_date"] = _refreshed_end.date().isoformat()
        st.query_params["end_time"] = _refreshed_end.time().isoformat()
        st.query_params["size"] = str(size_limit)
        st.query_params["all_tenants"] = "1" if show_all_tenants else "0"


# ── LEKÉRDEZÉS ────────────────────────────────────────────────────────────────

_saved_corr_id: str = (st.session_state.get("correlation_id_val") or "").strip()
_saved_index: str = (st.session_state.get("selected_index_val") or "").strip()
_saved_tenant: str = (st.session_state.get("selected_tenant_val") or "").strip()

restore_search = (
    st.query_params.get("restore") == "1"
    and st.session_state.get("logs_df") is None
    and bool(_saved_corr_id)
    and bool(_saved_index)
    and bool(_saved_tenant)
    and bool(active_cookie or (st.session_state.get("res_username_value") and st.session_state.get("res_password_value")))
)

if run_btn or restore_search:
    _corr_id = correlation_id.strip() if run_btn else _saved_corr_id
    _index = (index_pattern or "").strip() if run_btn else _saved_index
    _tenant = (selected_tenant or "").strip() if run_btn else _saved_tenant
    _base_url = base_url

    _start_utc = datetime.combine(
        st.session_state["start_date_val"],
        st.session_state["start_time_val"],
        tzinfo=timezone.utc,
    ).replace(microsecond=0)

    _end_utc = datetime.combine(
        st.session_state["end_date_val"],
        st.session_state["end_time_val"],
        tzinfo=timezone.utc,
    ).replace(microsecond=0)

    if not _corr_id:
        st.warning("Adj meg egy ID-t!")
    elif not _index:
        st.warning("Nincs kiválasztott index!")
    elif not _tenant:
        st.warning("Nincs kiválasztott tenant!")
    else:
        try:
            cookie_before: str = st.session_state.get("session_cookie_value", "").strip() or ""
            with st.spinner("Logok betöltése..."):
                df_result = fetch_logs_from_dashboards(
                    correlation_id=_corr_id,
                    start_utc=_start_utc,
                    end_utc=_end_utc,
                    session_cookie=cookie_before,
                    base_url=_base_url,
                    index_pattern=_index,
                    size=int(st.session_state["size_limit_val"]),
                    tenant=_tenant,
                )
                st.session_state["logs_df"] = df_result
                st.session_state["last_order_api_result"] = {}
                st.session_state["last_queried_range"] = (
                    _start_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    _end_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
                )
                st.toast("Lekérdezés kész!")

            cookie_after: str = st.session_state.get("session_cookie_value", "").strip() or ""
            if st.session_state.get("cookie_just_refreshed") or cookie_after != cookie_before:
                st.session_state["cookie_input_widget"] = cookie_after
                st.session_state["session_cookie_value"] = cookie_after
                st.session_state["tenants_dict"] = {}
                st.session_state["tenants_loaded_for_cookie"] = None
                st.session_state.pop("cookie_just_refreshed", None)
                st.rerun()

            if run_btn:
                st.rerun()

        except Exception as exc:
            st.error(f"Lekérdezési hiba: {exc}")


# ── EREDMÉNYEK ────────────────────────────────────────────────────────────────

df = st.session_state["logs_df"]
queried_range = st.session_state.get("last_queried_range")
if df is None:
    df = pd.DataFrame()

st.markdown(
    """
    <style>
        section.main > div { max-width: 100% !important; }
        .block-container {
            padding-left: 1rem !important;
            padding-right: 1rem !important;
            padding-top: 3.75rem !important;
        }
        [data-testid="stAlert"] {
            margin-top: 0.25rem;
            z-index: 1;
        }
        button[data-baseweb="tab"] { font-size: 16px !important; font-weight: 600 !important; }
    </style>
    """,
    unsafe_allow_html=True,
)

tab1, tab2, tab3, tab4 = st.tabs([
    "1. Hibák és metrikák",
    "2. Összes hívás",
    "3. Hibaleírás generálás",
    "4. API lekérdezések",
])

# ── TAB 4 ─────────────────────────────────────────────────────────────────────

with tab4:
    st.subheader("Statikus lekérdezés")
    st.caption(f"Környezet: {chosen_env}")
    if "manual_api_results" not in st.session_state:
        st.session_state["manual_api_results"] = {}

    manual_api_entities = [
        ("shopping_cart", "ShoppingCart", "ShoppingCart ID"),
        ("quote", "Quote", "Quote ID"),
        ("agreement", "Agreement", "Agreement ID"),
        ("order", "Order", "Order ID"),
        ("pi_product", "PI Product", "PI Product ID"),
    ]
    for row_start in range(0, len(manual_api_entities), 3):
        api_columns = st.columns(3)
        for column, (api_type, api_label, id_label) in zip(api_columns, manual_api_entities[row_start:row_start + 3]):
            with column:
                with st.container(border=True):
                    with st.form(f"manual_api_form_{api_type}"):
                        st.markdown(f"**{api_label}**")
                        api_entity_id = st.text_input(
                            id_label,
                            key=f"manual_api_id_{api_type}",
                            placeholder=id_label,
                            label_visibility="collapsed",
                        )
                        submitted = st.form_submit_button("Lekérdezés", type="primary", use_container_width=True)

                    if submitted:
                        entity_id = api_entity_id.strip()
                        if not entity_id:
                            st.session_state["manual_api_results"][api_type] = {
                                "ok": False,
                                "env": chosen_env,
                                "entity_type": api_type,
                                "entity_id": "",
                                "url": "",
                                "status_code": None,
                                "error": f"Add meg a(z) {id_label} értékét.",
                                "body_text": "",
                            }
                        else:
                            with st.spinner(f"{api_label} lekérdezése..."):
                                st.session_state["manual_api_results"][api_type] = call_entity_get_api(
                                    entity_type=api_type,
                                    entity_id=entity_id,
                                    env_name=chosen_env,
                                    corr_id="",
                                )

                    api_result = st.session_state["manual_api_results"].get(api_type)
                    if api_result:
                        with st.expander("Response", expanded=False):
                            if not api_result.get("ok") and api_result.get("error"):
                                st.caption(api_result["error"])
                            if api_result.get("url"):
                                st.caption(f"URL: {api_result['url']}")
                            response_body = api_result.get("body_text") or ""
                            if response_body:
                                try:
                                    formatted = json.dumps(json.loads(response_body), indent=2, ensure_ascii=False)
                                except (json.JSONDecodeError, TypeError):
                                    formatted = response_body
                                with st.container(height=200):
                                    st.code(formatted, language="json" if response_body.lstrip().startswith(("{", "[")) else "text")

if df is not None:
    if df.empty:
        st.warning("Nincs találat a megadott ID-ra.")
    error_cases = find_error_cases(df) if not df.empty else []
    calls = extract_rest_calls(df) if not df.empty else []

# ── TAB 1 ─────────────────────────────────────────────────────────────────────

with tab1:
    if df.empty:
        st.info("A kiválasztott tenantban nincs találat erre az ID-ra.")
    else:
        m1, m2, m3 = st.columns(3)
        m1.metric("Összes log", len(df))
        m2.metric("REST hívás", len(calls))
        m3.metric("Hibák / figyelmeztetések", len(error_cases))

        # ── Hiba kártyák – Tab2 stílusú részlet nézettel ──────────────────────
        if error_cases:
            st.markdown("### Hibák és figyelmeztetések")
            st.caption(f"{len(error_cases)} talált eset")

            for case_idx, case in enumerate(error_cases):
                is_server_error = case.status is not None and case.status >= 500

                who_parts = [
                    part.strip()
                    for part in case.who.split("—")
                    if part.strip().lower() not in {"nan", "nan nan", "none", ""}
                ]
                display_who = " · ".join(who_parts) or "Ismeretlen forrás"

                message = case.what.splitlines()[0].strip()
                if "StackTrace:" in message:
                    message = message.split("StackTrace:", 1)[0].strip()
                if len(message) > 220:
                    message = message[:217].rstrip() + "…"

                status_label = f"HTTP {case.status}" if case.status is not None else "Hiba"

                with st.container(border=True):
                    # ── Fejléc sor ────────────────────────────────────────────
                    hdr_col1, hdr_col2, hdr_col3 = st.columns([1, 5, 2])
                    with hdr_col1:
                        st.markdown(
                            f"<span style='font-weight:700; font-size:.95rem;'>{status_label}</span>",
                            unsafe_allow_html=True,
                        )
                    with hdr_col2:
                        st.markdown(
                            f"<span style='font-weight:600;'>{display_who}</span>",
                            unsafe_allow_html=True,
                        )
                    with hdr_col3:
                        st.caption(case.timestamp)

                    # ── Üzenet ────────────────────────────────────────────────
                    st.write(message or "Hiba részletei megtekinthetők lent.")

                    # ── Részletek: Tab2 stílusú request/response nézet ────────
                    with st.expander("Request / Response részletek"):
                        # Megpróbáljuk megkeresni a párban lévő REST sorokat
                        raw_df_row: pd.Series | None = None
                        if case.raw_sources:
                            first_src = (
                                case.raw_sources[0]
                                if isinstance(case.raw_sources, list)
                                else case.raw_sources
                            )
                            if isinstance(first_src, dict):
                                # Megkeressük a df-ben az egyező sort
                                for col_check in ("log.correlationId", "@timestamp", "log.requestId"):
                                    cid = first_src.get(col_check)
                                    if cid and col_check in df.columns:
                                        matched = df[df[col_check] == cid]
                                        if not matched.empty:
                                            raw_df_row = matched.iloc[0]
                                            break

                        paired = find_rest_call_pair(df, raw_df_row.name) if raw_df_row is not None else None

                        if paired:
                            req_row = paired["request"]
                            resp_row = paired["response"]

                            col_req, col_resp = st.columns(2)

                            with col_req:
                                req_ts = req_row.get("@timestamp", "")
                                req_m  = req_row.get("method", "")
                                req_p  = req_row.get("path", "")
                                st.markdown(
                                    f"**REQUEST** "
                                    f"<span style='font-size:.8rem; color:#888;'>"
                                    f"{req_ts} &nbsp;|&nbsp; {req_m} {req_p}"
                                    f"</span>",
                                    unsafe_allow_html=True,
                                )
                                st.json(_build_filled_details(req_row))

                            with col_resp:
                                resp_ts = resp_row.get("@timestamp", "")
                                resp_st = resp_row.get("status", "")
                                st.markdown(
                                    f"**RESPONSE** "
                                    f"<span style='font-size:.8rem; color:#888;'>"
                                    f"{resp_ts} &nbsp;|&nbsp; HTTP {resp_st}"
                                    f"</span>",
                                    unsafe_allow_html=True,
                                )
                                st.json(_build_filled_details(resp_row))

                        else:
                            # Fallback: a case.request_summary / response_summary alapú megjelenítés
                            col_req, col_resp = st.columns(2)
                            with col_req:
                                st.markdown("**Request**")
                                if case.request_summary:
                                    for item in case.request_summary:
                                        body_lines = item.split("\n")
                                        body = "\n".join(body_lines[1:]).strip() if len(body_lines) > 1 else item.strip()
                                        try:
                                            st.json(json.loads(body))
                                        except Exception:
                                            st.code(item, language="text")
                                else:
                                    st.caption("Nincs kérésadat.")

                            with col_resp:
                                st.markdown("**Response**")
                                if case.response_summary:
                                    for item in case.response_summary:
                                        body_lines = item.split("\n")
                                        body = "\n".join(body_lines[1:]).strip() if len(body_lines) > 1 else item.strip()
                                        try:
                                            st.json(json.loads(body))
                                        except Exception:
                                            st.code(item, language="text")
                                else:
                                    st.caption("Nincs válaszadat.")

        # ── Teljesítmény ──────────────────────────────────────────────────────
        with st.expander("Teljesítmény", expanded=False):
            durations = compute_call_durations(df)
            measured_rows = [d for d in durations if d["duration_ms"] is not None]

            if measured_rows:
                dur_df = pd.DataFrame(measured_rows)

                param_col, metric_col = st.columns([2, 5])
                with param_col:
                    p_col1, p_col2 = st.columns(2)
                    with p_col1:
                        warn_threshold = st.number_input(
                            "Lassú (ms)", min_value=100, max_value=30000, value=1000, step=100,
                            help="E fölött figyelmeztetés."
                        )
                    with p_col2:
                        crit_threshold = st.number_input(
                            "Kritikus (ms)", min_value=100, max_value=60000, value=3000, step=100,
                            help="E fölött kritikus."
                        )

                avg_ms   = dur_df["duration_ms"].mean()
                max_ms   = dur_df["duration_ms"].max()
                min_ms   = dur_df["duration_ms"].min()
                slow_cnt = int((dur_df["duration_ms"] >= warn_threshold).sum())
                crit_cnt = int((dur_df["duration_ms"] >= crit_threshold).sum())
                total    = len(dur_df)

                with metric_col:
                    mc1, mc2, mc3, mc4, mc5, mc6 = st.columns(6)
                    mc1.metric("Hívások",  total)
                    mc2.metric("Átlag",    f"{avg_ms:,.0f} ms")
                    mc3.metric("Min",      f"{min_ms:,.0f} ms")
                    mc4.metric("Max",      f"{max_ms:,.0f} ms")
                    mc5.metric("Lassú",    slow_cnt)
                    mc6.metric("Kritikus", crit_cnt)

                def _category(ms: float) -> str:
                    if ms >= crit_threshold: return "Kritikus"
                    if ms >= warn_threshold: return "Lassú"
                    return "Normal"

                def _color(ms: float, is_error: bool) -> str:
                    if is_error or ms >= crit_threshold: return "#c0392b"
                    if ms >= warn_threshold:             return "#d35400"
                    return "#27ae60"

                dur_df["category"] = dur_df["duration_ms"].apply(_category)
                dur_df["color"]    = dur_df.apply(lambda r: _color(r["duration_ms"], r["is_error"]), axis=1)
                dur_df["label"]    = dur_df.apply(
                    lambda r: f"{r['method']}  {r['path']}"
                    if len(f"{r['method']}  {r['path']}") <= 50
                    else f"{r['method']}  {r['path'][:47]}…",
                    axis=1,
                )

                chart_left, chart_right = st.columns([3, 1])

                with chart_left:
                    st.markdown("#### Hívások válaszideje")
                    try:
                        import plotly.graph_objects as go
                        top_df    = dur_df.sort_values("duration_ms", ascending=False).head(15)
                        sorted_df = top_df.sort_values("duration_ms", ascending=True)

                        fig_bar = go.Figure()
                        fig_bar.add_trace(go.Bar(
                            x=sorted_df["duration_ms"],
                            y=sorted_df["label"],
                            orientation="h",
                            marker=dict(color=sorted_df["color"], line=dict(width=0)),
                            hovertemplate=(
                                "<b>%{y}</b><br>Válaszidő: <b>%{x:.0f} ms</b><br>"
                                "Időpont: %{customdata[0]}<br>HTTP: %{customdata[2]}<extra></extra>"
                            ),
                            customdata=sorted_df[["timestamp", "actor", "status"]].values,
                            showlegend=False,
                        ))
                        fig_bar.add_vline(x=warn_threshold, line_dash="dot", line_color="#d35400", line_width=1)
                        fig_bar.add_vline(x=crit_threshold, line_dash="dot", line_color="#c0392b", line_width=1)
                        fig_bar.update_layout(
                            height=min(380, len(sorted_df) * 24 + 50),
                            margin=dict(l=0, r=10, t=10, b=20),
                            xaxis=dict(title="Válaszidő (ms)", showgrid=True, gridcolor="#333333", zeroline=False),
                            yaxis=dict(autorange="reversed", showgrid=False),
                            paper_bgcolor="rgba(0,0,0,0)",
                            plot_bgcolor="rgba(0,0,0,0)",
                            bargap=0.15,
                            font=dict(size=11),
                        )
                        st.plotly_chart(fig_bar, use_container_width=True)
                    except ImportError:
                        fallback_df = (
                            dur_df.sort_values("duration_ms", ascending=False)
                            .head(15)
                            .set_index("label")[["duration_ms"]]
                        )
                        st.bar_chart(fallback_df, height=300)

                with chart_right:
                    st.markdown("#### Megoszlás")
                    cat_counts = dur_df["category"].value_counts().reindex(
                        ["Normal", "Lassú", "Kritikus"], fill_value=0
                    )
                    try:
                        import plotly.graph_objects as go
                        fig_pie = go.Figure(go.Pie(
                            labels=cat_counts.index.tolist(),
                            values=cat_counts.values.tolist(),
                            marker=dict(colors=["#27ae60", "#d35400", "#c0392b"]),
                            hole=0.6,
                            textinfo="percent",
                            textfont=dict(size=10),
                            hovertemplate="<b>%{label}</b><br>Darab: %{value}<extra></extra>",
                        ))
                        fig_pie.update_layout(
                            height=200,
                            margin=dict(l=0, r=0, t=10, b=10),
                            paper_bgcolor="rgba(0,0,0,0)",
                            showlegend=False,
                        )
                        st.plotly_chart(fig_pie, use_container_width=True)
                    except ImportError:
                        st.write(dict(cat_counts))

                    st.markdown(
                        f"""
                        <div style="font-size:0.75rem; display:flex; flex-direction:column; gap:2px; padding:0 5px;">
                            <div><span style="display:inline-block;width:8px;height:8px;border-radius:50%;
                                background:#27ae60;margin-right:4px;"></span>Normal (&lt;{warn_threshold} ms)</div>
                            <div><span style="display:inline-block;width:8px;height:8px;border-radius:50%;
                                background:#d35400;margin-right:4px;"></span>Lassú (≥{warn_threshold} ms)</div>
                            <div><span style="display:inline-block;width:8px;height:8px;border-radius:50%;
                                background:#c0392b;margin-right:4px;"></span>Kritikus (≥{crit_threshold} ms)</div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

                st.markdown("#### Minden hívás részletesen")
                display_df = (
                    dur_df.sort_values("duration_ms", ascending=False)[[
                        "timestamp", "method", "path", "actor", "status", "duration_ms", "category",
                    ]]
                    .rename(columns={
                        "timestamp":   "Időpont",
                        "method":      "Method",
                        "path":        "Path",
                        "actor":       "Actor",
                        "status":      "HTTP",
                        "duration_ms": "Válaszidő (ms)",
                        "category":    "Kategória",
                    })
                    .reset_index(drop=True)
                )

                def _row_style(row: pd.Series) -> list[str]:
                    cat = row.get("Kategória", "Normal")
                    style = (
                        "background-color:#3b1a1a; color:#ff8a80" if cat == "Kritikus"
                        else "background-color:#3b2d0a; color:#ffd54f" if cat == "Lassú"
                        else ""
                    )
                    return [style] * len(row)

                st.dataframe(
                    display_df.style.apply(_row_style, axis=1),
                    use_container_width=True,
                    hide_index=True,
                    height=300,
                    column_config={
                        "Időpont":        st.column_config.TextColumn("Időpont",        width=150),
                        "Method":         st.column_config.TextColumn("Method",         width=70),
                        "Path":           st.column_config.TextColumn("Path",           width="large"),
                        "Actor":          st.column_config.TextColumn("Actor",          width=120),
                        "HTTP":           st.column_config.TextColumn("HTTP",           width=60),
                        "Válaszidő (ms)": st.column_config.NumberColumn("Válaszidő (ms)", width=110, format="%.0f ms"),
                        "Kategória":      st.column_config.TextColumn("Kategória",      width=90),
                    },
                )
            else:
                st.info("Nincs mérhető válaszidő-adat a betöltött logokban.")

# ── TAB 2 ─────────────────────────────────────────────────────────────────────

with tab2:
    if df.empty:
        st.info("Nincs megjeleníthető logsor a kiválasztott tenantban.")
    else:
        extracted_ids = extract_entity_ids_from_df(df)
        current_corr_for_api = (
            st.session_state.get("correlation_id_val", "")
            or st.query_params.get("id", "")
        ).strip()

        clean_cart_ids      = extracted_ids.shopping_cart_ids
        clean_quote_ids     = extracted_ids.quote_ids
        clean_agreement_ids = extracted_ids.agreement_ids
        clean_order_ids     = extracted_ids.order_ids

        if re.fullmatch(r"\d{6}-E\d{8,9}", current_corr_for_api):
            clean_order_ids = [
                order_id for order_id in extracted_ids.order_ids
                if order_id == current_corr_for_api
            ]
        elif current_corr_for_api and current_corr_for_api.isdigit():
            if current_corr_for_api in clean_quote_ids:
                clean_quote_ids = [current_corr_for_api]
            else:
                clean_quote_ids = []

            valid_orders = []

            def order_text_pattern(order_id):
                return re.compile(rf"(?<![A-Za-z0-9-]){re.escape(order_id)}(?![A-Za-z0-9-])")

            for order_id in extracted_ids.order_ids:
                order_pattern = order_text_pattern(order_id)
                linked_in_payload = False
                for _, order_row in df.iterrows():
                    payload_value = order_row.get("payload")
                    payload_text = str(payload_value or "")
                    path_text = str(order_row.get("path") or "")
                    if not (order_pattern.search(payload_text) or order_pattern.search(path_text)):
                        continue
                    if _payload_has_quote_reference(payload_value, current_corr_for_api):
                        linked_in_payload = True
                        break
                if linked_in_payload:
                    valid_orders.append(order_id)
            clean_order_ids = valid_orders

            valid_carts = []
            for cart_id in extracted_ids.shopping_cart_ids:
                cart_pattern  = rf"\b{re.escape(cart_id)}\b"
                quote_pattern = rf"\b{re.escape(current_corr_for_api)}\b"
                cart_rows = df[
                    df["log.msg"].fillna("").str.contains(cart_pattern,  regex=True, na=False) |
                    df["payload"].fillna("").str.contains(cart_pattern,  regex=True, na=False)
                ]
                if not cart_rows.empty:
                    if (
                        cart_rows["log.msg"].fillna("").str.contains(quote_pattern, regex=True, na=False).any()
                        or cart_rows["payload"].fillna("").str.contains(quote_pattern, regex=True, na=False).any()
                    ):
                        valid_carts.append(cart_id)
            clean_cart_ids = valid_carts

            valid_agreements = []
            for agr_id in extracted_ids.agreement_ids:
                agr_pattern   = rf"\b{re.escape(agr_id)}\b"
                quote_pattern = rf"\b{re.escape(current_corr_for_api)}\b"
                agr_rows = df[
                    df["log.msg"].fillna("").str.contains(agr_pattern,   regex=True, na=False) |
                    df["payload"].fillna("").str.contains(agr_pattern,   regex=True, na=False)
                ]
                if not agr_rows.empty:
                    if (
                        agr_rows["log.msg"].fillna("").str.contains(quote_pattern, regex=True, na=False).any()
                        or agr_rows["payload"].fillna("").str.contains(quote_pattern, regex=True, na=False).any()
                    ):
                        valid_agreements.append(agr_id)
            clean_agreement_ids = valid_agreements

        else:
            valid_orders = []
            for order_id in extracted_ids.order_ids:
                oid_re = re.compile(rf"(?<![A-Za-z0-9-]){re.escape(order_id)}(?![A-Za-z0-9-])")
                for _, row in df.iterrows():
                    path_text = str(row.get("path") or "")
                    if oid_re.search(path_text):
                        valid_orders.append(order_id)
                        break
            clean_order_ids = valid_orders

        entity_specs = [
            ("ShoppingCart", "shopping_cart", clean_cart_ids),
            ("Quote",        "quote",         clean_quote_ids),
            ("Agreement",    "agreement",     clean_agreement_ids),
            ("Order",        "order",         clean_order_ids),
        ]

        active_buttons: list[tuple[str, str, str]] = []
        for base_label, ent_type, id_list in entity_specs:
            for idx_id, ent_id in enumerate(id_list):
                btn_text = base_label if len(id_list) == 1 else f"{base_label} #{idx_id + 1}"
                active_buttons.append((btn_text, ent_type, ent_id))

        amdocs_buttons: list[tuple[str, str]] = [
            (
                "Amdocs Skip" if len(clean_order_ids) == 1 else f"Amdocs Skip #{idx_id + 1}",
                ent_id,
            )
            for idx_id, ent_id in enumerate(clean_order_ids)
        ]

        last_order_results: dict = st.session_state.get("last_order_api_result", {})
        pi_buttons: list[tuple[str, str]] = []
        for _order_id, _order_res in last_order_results.items():
            if _order_res.get("ok"):
                product_ids = extract_product_ids_from_order_response(_order_res.get("body_text", ""))
                if product_ids:
                    pi_buttons.append(("PI Product", product_ids[0]))
                break

        all_btn_count = len(active_buttons) + len(amdocs_buttons) + len(pi_buttons)

        if all_btn_count > 0:
            btn_cols = st.columns(all_btn_count)
            col_idx  = 0

            for i, (btn_text, ent_type, ent_id) in enumerate(active_buttons):
                with btn_cols[col_idx]:
                    if st.button(btn_text, key=f"quick_get_{ent_type}_{i}_{ent_id}", use_container_width=True):
                        with st.spinner(f"{btn_text} lekérdezés..."):
                            api_res = call_entity_get_api(
                                entity_type=ent_type,
                                entity_id=ent_id,
                                env_name=chosen_env,
                                corr_id=current_corr_for_api,
                            )
                        if ent_type == "order":
                            stored = dict(st.session_state.get("last_order_api_result", {}))
                            stored[ent_id] = api_res
                            st.session_state["last_order_api_result"] = stored
                        _show_api_response_dialog(api_res)
                col_idx += 1

            for i, (btn_text, ent_id) in enumerate(amdocs_buttons):
                with btn_cols[col_idx]:
                    if st.button(btn_text, key=f"amdocs_skip_{i}_{ent_id}", use_container_width=True):
                        with st.spinner(f"{btn_text} küldés..."):
                            api_res = call_amdocs_skip_api(
                                entity_id=ent_id,
                                env_name=chosen_env,
                                corr_id=current_corr_for_api,
                            )
                        _show_api_response_dialog(api_res)
                col_idx += 1

            for i, (btn_text, pi_id) in enumerate(pi_buttons):
                with btn_cols[col_idx]:
                    if st.button(btn_text, key=f"pi_product_{i}_{pi_id}", use_container_width=True):
                        with st.spinner(f"{btn_text} lekérdezés..."):
                            api_res = call_entity_get_api(
                                entity_type="pi_product",
                                entity_id=pi_id,
                                env_name=chosen_env,
                                corr_id=current_corr_for_api,
                            )
                        _show_api_response_dialog(api_res)
                col_idx += 1

        full_df = df.copy()
        for col_name in full_df.columns:
            full_df[col_name] = full_df[col_name].fillna("").astype(str)

        all_columns = list(full_df.columns)

        default_visible = [c for c in ["actor", "log.msg"] if c in all_columns]
        if not default_visible:
            default_visible = all_columns[:2]

        if "persistent_visible_columns" not in st.session_state:
            st.session_state["persistent_visible_columns"] = list(default_visible)

        valid_persistent_cols = [c for c in st.session_state["persistent_visible_columns"] if c in all_columns]
        if not valid_persistent_cols:
            valid_persistent_cols = list(default_visible)

        st.session_state["persistent_visible_columns"]  = valid_persistent_cols
        st.session_state["temp_multiselect_key"]        = list(valid_persistent_cols)

        def on_column_change():
            updated = [c for c in st.session_state.get("temp_multiselect_key", []) if c in all_columns]
            st.session_state["persistent_visible_columns"] = updated
            if updated:
                st.query_params["cols"] = ",".join(updated)
            else:
                _safe_remove_query_param("cols")

        ctrl_col1, ctrl_col2, ctrl_col3 = st.columns([5, 4, 2])

        with ctrl_col1:
            st.multiselect(
                "Oszlopok:",
                options=all_columns,
                key="temp_multiselect_key",
                on_change=on_column_change,
                label_visibility="collapsed",
            )

        with ctrl_col2:
            global_search = st.text_input(
                "Kereső",
                key="tab2_global_search",
                placeholder="Keresés az összes mezőben…",
                label_visibility="collapsed",
            ).strip()

        filtered_df = full_df.copy()
        if global_search:
            mask = filtered_df.apply(
                lambda row: row.str.contains(global_search, case=False, na=False).any(), axis=1
            )
            filtered_df = filtered_df[mask]

        with ctrl_col3:
            badge_color = "#e53935" if global_search and len(filtered_df) < len(full_df) else "#3949ab"
            st.markdown(
                f"""
                <div style='display:flex;align-items:center;justify-content:flex-end;height:100%;padding-top:4px;'>
                    <span style='background:#eef0fb;color:{badge_color};border-radius:20px;
                        padding:3px 14px;font-size:.82rem;font-weight:700;'>
                        {len(filtered_df)} / {len(full_df)} sor
                    </span>
                </div>
                """,
                unsafe_allow_html=True,
            )

        col_cfg: dict = {}
        for c in all_columns:
            if c == "actor":
                col_cfg[c] = st.column_config.TextColumn("Actor",   width=140)
            elif c == "status":
                col_cfg[c] = st.column_config.TextColumn("HTTP",    width=70)
            elif c == "@timestamp":
                col_cfg[c] = st.column_config.TextColumn("Időpont", width=170)
            elif c == "method":
                col_cfg[c] = st.column_config.TextColumn("Method",  width=80)
            elif c == "path":
                col_cfg[c] = st.column_config.TextColumn("Path",    width=260)
            elif c == "log.msg":
                col_cfg[c] = st.column_config.TextColumn("log.msg", width="large")
            elif c == "payload":
                col_cfg[c] = st.column_config.TextColumn("Payload", width="large")
            elif c == "tenant":
                col_cfg[c] = st.column_config.TextColumn("Tenant",  width=140)
            else:
                col_cfg[c] = st.column_config.TextColumn(c,         width="medium")

        active_cols = st.session_state["persistent_visible_columns"]

        try:
            selection = st.dataframe(
                filtered_df,
                use_container_width=True,
                hide_index=True,
                column_order=active_cols,
                column_config=col_cfg,
                height=720,
                on_select="rerun",
                selection_mode="single-row",
            )

            selected_rows = (
                selection.selection.rows if selection and selection.selection else []
            )

            if selected_rows:
                row_pos = selected_rows[0]
                raw_row = filtered_df.iloc[row_pos]

                st.markdown("---")

                ts_val  = raw_row.get("@timestamp", "")
                act_val = raw_row.get("actor", "")
                mth_val = raw_row.get("method", "")
                pth_val = raw_row.get("path", "")
                st_val  = raw_row.get("status", "")

                header_parts = [
                    p for p in [
                        ts_val, act_val,
                        f"{mth_val} {pth_val}".strip(),
                        f"HTTP {st_val}".strip("HTTP "),
                    ] if p.strip()
                ]
                st.markdown(
                    f"### Kijelölt sor &nbsp;"
                    f"<span style='font-size:.85rem;color:#888;font-weight:400'>"
                    f"{' &nbsp;·&nbsp; '.join(header_parts)}</span>",
                    unsafe_allow_html=True,
                )

                paired = find_rest_call_pair(df, raw_row.name)

                if paired:
                    req_row  = paired["request"]
                    resp_row = paired["response"]

                    col_req, col_resp = st.columns(2)

                    with col_req:
                        req_ts = req_row.get("@timestamp", "")
                        req_m  = req_row.get("method", "")
                        req_p  = req_row.get("path", "")
                        st.markdown(
                            f"**REQUEST** "
                            f"<span style='font-size:.8rem; color:#555; margin-left:.5rem;'>"
                            f"{req_ts} &nbsp;|&nbsp; {req_m} {req_p}</span>",
                            unsafe_allow_html=True,
                        )
                        st.json(_build_filled_details(req_row))

                    with col_resp:
                        resp_ts = resp_row.get("@timestamp", "")
                        resp_st = resp_row.get("status", "")
                        st.markdown(
                            f"**RESPONSE** "
                            f"<span style='font-size:.8rem; margin-left:.5rem;'>"
                            f"{resp_ts} &nbsp;|&nbsp; <span style='font-weight:700;'>HTTP {resp_st}</span>"
                            f"</span>",
                            unsafe_allow_html=True,
                        )
                        st.json(_build_filled_details(resp_row))

                else:
                    st.caption(
                        "Ehhez a sorhoz nem található párosítható REST Request/Response — "
                        "az összes kitöltött mező látható alább."
                    )
                    main_details  = {}
                    other_details = {}
                    for col_name, val in raw_row.items():
                        if col_name == "_source":
                            continue
                        dv = _build_filled_details(pd.Series({col_name: val}))
                        if dv:
                            if col_name in active_cols:
                                main_details[col_name] = dv[col_name]
                            else:
                                other_details[col_name] = dv[col_name]

                    det_col1, det_col2 = st.columns(2)
                    with det_col1:
                        st.markdown(
                            "<div style='border-left:4px solid #1e88e5;border-radius:8px;"
                            "padding:.4rem .8rem;margin-bottom:.4rem;'>"
                            "<strong>Aktív nézet mezői</strong></div>",
                            unsafe_allow_html=True,
                        )
                        if main_details:
                            st.json(main_details)
                        else:
                            st.caption("Nincs kitöltött érték az aktív oszlopokban.")

                    with det_col2:
                        st.markdown(
                            "<div style='border-left:4px solid #8e24aa;border-radius:8px;"
                            "padding:.4rem .8rem;margin-bottom:.4rem;'>"
                            "<strong>Egyéb háttéradatok</strong></div>",
                            unsafe_allow_html=True,
                        )
                        if other_details:
                            st.json(other_details)
                        else:
                            st.caption("Nincs egyéb kitöltött háttéradat.")

        except TypeError:
            st.dataframe(
                filtered_df,
                use_container_width=True,
                hide_index=True,
                column_order=active_cols,
                column_config=col_cfg,
                height=720,
            )
            st.info("Sor részletek megtekintéséhez frissítsd a Streamlit-et ≥ 1.35 verzióra.")

# ── TAB 3 ─────────────────────────────────────────────────────────────────────

with tab3:
    st.subheader("Hibajegy leírás")
    st.caption(
        "Összegyűjti a kiválasztott tenant betöltött logjaiban talált hibákat, "
        "és strukturált, másolható hibaleírást készít."
    )

    corr_fallback = (
        st.session_state.get("correlation_id_val", "")
        or st.query_params.get("id", "")
    ).strip()

    all_candidates: list[dict] = []
    primary_tenant_name = st.session_state.get("selected_tenant_val") or "kiválasztott"
    primary_source_df   = df
    if primary_source_df is not None and not primary_source_df.empty:
        all_candidates.extend(
            _extract_ticket_candidates(primary_source_df, primary_tenant_name, corr_fallback)
        )

    if not all_candidates:
        st.info(
            "Nem találtam automatikusan kiemelhető hibát (vagy 4xx/5xx választ) a betöltött logokban. "
            "Ha mégis szeretnél leírást készíteni, alább kézzel is kitöltheted a mezőket."
        )
        selected_candidate = {
            "label":          "__manual__",
            "tenant":         primary_tenant_name,
            "timestamp":      queried_range[0] if queried_range else "",
            "sender":         "",
            "receiver":       "",
            "method":         "",
            "path":           "",
            "status":         "",
            "function_name":  "",
            "summary":        "",
            "request_body":   "",
            "response_body":  "",
            "correlation_id": corr_fallback,
            "request_id":     "",
        }
    else:
        candidate_map = {c["label"]: c for c in all_candidates}
        chosen_label  = st.selectbox(
            "Válaszd ki a hibás esetet:",
            options=list(candidate_map.keys()),
            key="tab3_chosen_candidate",
        )
        selected_candidate = candidate_map[chosen_label]

    active_candidate_key = selected_candidate.get("label", "__manual__")
    if st.session_state.get("tab3_loaded_candidate_key") != active_candidate_key:
        st.session_state["tab3_loaded_candidate_key"] = active_candidate_key
        st.session_state["t5_corr_input"]  = selected_candidate["correlation_id"]
        st.session_state["t5_sender_input"] = selected_candidate["sender"]
        st.session_state["t5_receiver_input"] = selected_candidate["receiver"]
        st.session_state["t5_env_input"]   = f"{chosen_env} / {selected_candidate['tenant']}"
        st.session_state["t5_ts_input"]    = selected_candidate["timestamp"]
        st.session_state["t5_sum_input"]   = selected_candidate["summary"]
        st.session_state["t5_req_input"]   = selected_candidate["request_body"]
        st.session_state["t5_resp_input"]  = selected_candidate["response_body"]

    col_f1, col_f2 = st.columns(2)
    with col_f1:
        t5_corr_id = st.text_input("Correlation ID",           key="t5_corr_input")
        t5_sender  = st.text_input("forrás rendszer / actor",  key="t5_sender_input")
        t5_receiver = st.text_input("cél rendszer / végpont",  key="t5_receiver_input")
    with col_f2:
        t5_env_tenant = st.text_input("Környezet / Tenant",    key="t5_env_input")
        t5_timestamp  = st.text_input("Időpont",               key="t5_ts_input")
        t5_summary    = st.text_input("Rövid hibaösszefoglaló", key="t5_sum_input")

    col_p1, col_p2 = st.columns(2)
    with col_p1:
        t5_req  = st.text_area("Request",          height=240, key="t5_req_input")
    with col_p2:
        t5_resp = st.text_area("Response / Hiba",  height=240, key="t5_resp_input")

    st.divider()
    st.markdown("### Generált hibaleírás")

    lines: list[str] = [
        "Hibaleírás",
        "",
        f"- **Környezet / Tenant:** {t5_env_tenant}",
        f"- **Időpont:** {t5_timestamp}",
        f"- **ID:** `{t5_corr_id}`",
    ]
    if selected_candidate.get("request_id"):
        lines.append(f"- **Request ID:** `{selected_candidate['request_id']}`")
    lines.extend([
        f"- **Küldő:** `{t5_sender}`",
        f"- **Fogadó:** `{t5_receiver}`",
    ])
    if selected_candidate.get("function_name"):
        lines.append(f"- **Funkció (`x-function-name`):** `{selected_candidate['function_name']}`")
    if selected_candidate.get("status"):
        lines.append(f"- **HTTP státusz:** `{selected_candidate['status']}`")

    lines.extend([
        "",
        "Request",
        t5_req.strip(),
        "",
        "Response",
        t5_resp.strip(),
    ])

    st.code("\n".join(lines).strip(), language="markdown")
