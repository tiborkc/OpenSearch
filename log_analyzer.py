from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
import requests
import streamlit as st
import urllib3

from auth_playwright import refresh_security_cookie_silently

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

REST_PATTERN = re.compile(
    r"(?P<dir>-->|<--)\s+(?P<kind>[A-Z_]+)\s+REST\s+(?P<status>\d{3})?\s*"
    r"(?P<method>GET|POST|PUT|PATCH|DELETE)\s+(?P<path>\S+)"
)

ERROR_WORD_PATTERN = re.compile(
    r"\b(error|exception|fail|failed|timeout|invalid|unauthorized|forbidden)\b",
    re.IGNORECASE,
)

#  Üres / zajos sorok kiszűréséhez 
_NOISE_MSG_PATTERN = re.compile(
    r"^\s*(\{\}|\[\]|null|undefined|—+|-+|\.+)\s*$",
    re.IGNORECASE,
)

# Ezeket az actor-neveket figyelmen kívül hagyjuk a deduplikációnál
_SYSTEM_ACTORS = frozenset({"", "unknown", "none", "null"})


@dataclass
class ErrorCase:
    timestamp: str
    who: str
    what: str
    status: int | None
    request_summary: list[str] = field(default_factory=list)
    response_summary: list[str] = field(default_factory=list)
    context_logs: list[str] = field(default_factory=list)
    raw_sources: list[dict[str, Any]] = field(default_factory=list)


# Segédfüggvények

def _format_utc_ms(dt: datetime) -> str:
    utc_dt = dt.astimezone(timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def get_nested(data: Any, dotted_key: str, default: Any = None) -> Any:
    if not isinstance(data, dict):
        return default
    if dotted_key in data:
        return data[dotted_key]
    cur: Any = data
    for part in dotted_key.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur


def _extract_payload(src: dict[str, Any]) -> str:
    if not isinstance(src, dict) or not src:
        return ""

    raw_str = get_nested(src, "log.communicationPayload.payload.string")
    if isinstance(raw_str, str):
        cleaned = raw_str.strip()
        if not cleaned or cleaned in ('{"string":""}', '{"string": ""}'):
            return ""
        return cleaned

    payload_obj = get_nested(src, "log.communicationPayload.payload")
    if isinstance(payload_obj, dict):
        s = payload_obj.get("string")
        if isinstance(s, str) and s.strip():
            return s.strip()
        non_empty = {
            k: v
            for k, v in payload_obj.items()
            if k != "string" and v not in (None, "", {}, [])
        }
        if non_empty:
            return json.dumps(non_empty, ensure_ascii=False, indent=2)
        return ""

    return ""


def _format_payload_for_display(payload_str: str) -> str:
    if not payload_str:
        return ""
    stripped = payload_str.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
            return json.dumps(parsed, ensure_ascii=False, indent=2)
        except Exception:
            pass
    return payload_str


def _extract_request_id(src: dict[str, Any]) -> str:
    if not isinstance(src, dict) or not src:
        return ""
    for key in ("log.requestId", "log.params.x-request-id", "log.contextId"):
        val = get_nested(src, key)
        if val:
            return str(val).strip()
    return ""


def _extract_actor(src: dict[str, Any]) -> str:
    if not isinstance(src, dict) or not src:
        return ""
    parts = [
        get_nested(src, "kubernetes.container_name"),
        get_nested(src, "log.hostname"),
        get_nested(src, "log.loggerName"),
        get_nested(src, "log.initiatorChannel"),
    ]
    clean = [str(p).strip() for p in parts if p and str(p).strip()]
    if not clean:
        return ""
    return clean[0].split("|")[0].strip()


def parse_timestamp(ts_val: Any) -> datetime:
    if isinstance(ts_val, datetime):
        return ts_val if ts_val.tzinfo else ts_val.replace(tzinfo=timezone.utc)

    s = str(ts_val).strip()
    if " @ " in s:
        cleaned = s.replace(" @ ", " ")
        for fmt in ("%b %d, %Y %H:%M:%S.%f", "%b %d, %Y %H:%M:%S"):
            try:
                return datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue

    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ── HTTP réteg ───────────────────────────────────────────────────────────────

def _request_with_auto_reauth(
    method: str,
    url: str,
    base_url: str,
    session_cookie: str,
    headers: dict[str, str],
    **kwargs: Any,
) -> requests.Response:
    """Elküldi a kérést; 401/403 esetén háttérben frissíti a cookie-t és egyszer újrapróbálja."""
    active_cookie = (session_cookie or "").strip()
    req_headers = dict(headers)
    if active_cookie:
        req_headers["Cookie"] = f"security_authentication={active_cookie}"

    resp = requests.request(method, url, headers=req_headers, **kwargs)

    if resp.status_code in (401, 403):
        new_cookie = refresh_security_cookie_silently(
            base_url=base_url,
            username=st.session_state.get("res_username_value", ""),
            password=st.session_state.get("res_password_value", ""),
        )
        try:
            st.session_state["session_cookie_value"] = new_cookie
            st.session_state["cookie_just_refreshed"] = True
            st.toast(
                "Auth key automatikusan frissült, tenantok frissítése...",
                icon="🔑",
            )
        except Exception:
            pass

        req_headers["Cookie"] = f"security_authentication={new_cookie}"
        resp = requests.request(method, url, headers=req_headers, **kwargs)

    return resp


# ── Tenant / index API-k ─────────────────────────────────────────────────────

def fetch_tenants(session_cookie: str, base_url: str) -> dict[str, bool]:
    root_url = base_url.rstrip("/")
    url = f"{root_url}/api/v1/configuration/account?dataSourceId="

    headers = {
        "accept": "*/*",
        "content-type": "application/json",
        "osd-version": "3.7.0",
        "osd-xsrf": "osd-fetch",
    }

    EXCLUDED_TENANT_PATTERNS = re.compile(
        r"^(global|private|__user__|admin)$",
        re.IGNORECASE,
    )

    def _is_system_tenant(name: str) -> bool:
        if EXCLUDED_TENANT_PATTERNS.match(name):
            return True
        if not any(c in name for c in ("-", "_")):
            return True
        return False

    try:
        resp = _request_with_auto_reauth(
            "GET",
            url,
            base_url=root_url,
            session_cookie=session_cookie,
            headers=headers,
            verify=False,
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json()
            tenants: dict[str, bool] = (
                data.get("tenants")
                or data.get("data", {}).get("tenants")
                or {}
            )
            return {
                name: enabled
                for name, enabled in tenants.items()
                if not _is_system_tenant(name)
            }
        else:
            print(f"Tenant API hiba: {resp.status_code} - {resp.text[:200]}")
    except Exception as e:
        print(f"Tenant fetch exception: {e}")
    return {}


def fetch_index_patterns(
    session_cookie: str,
    base_url: str,
    tenant: str = "global",
) -> list[str]:
    fallback_list = ["k8s-ict-cm-dev1-default*", "k8s-b2b-cm-dev1_tenant*"]
    root_url = base_url.rstrip("/")
    url = f"{root_url}/api/saved_objects/_find?type=index-pattern&per_page=100"

    headers = {
        "osd-xsrf": "osd-fetch",
        "Content-Type": "application/json",
        "securitytenant": tenant or "global",
    }

    try:
        resp = _request_with_auto_reauth(
            "GET",
            url,
            base_url=root_url,
            session_cookie=session_cookie,
            headers=headers,
            verify=False,
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json()
            patterns = []
            for obj in data.get("saved_objects", []):
                title = obj.get("attributes", {}).get("title")
                if title:
                    patterns.append(title)
            return sorted(patterns) if patterns else fallback_list
    except Exception as e:
        print(f"Index lekérdezési hiba: {e}")
    return fallback_list


# ── Log lekérdezés ───────────────────────────────────────────────────────────

def fetch_logs_from_dashboards(
    correlation_id: str,
    start_utc: datetime,
    end_utc: datetime,
    session_cookie: str,
    base_url: str | None = None,
    index_pattern: str | None = None,
    size: int = 500,
    verify_ssl: bool | None = None,
    tenant: str = "global",
) -> pd.DataFrame:
    root_url = (base_url or os.getenv("OS_DASHBOARDS_URL", "")).rstrip("/")
    idx = index_pattern or os.getenv("OS_INDEX_PATTERN", "k8s-ict-cm-dev1-default*")
    ssl_verify = (
        verify_ssl
        if verify_ssl is not None
        else os.getenv("OS_VERIFY_SSL", "false").lower() == "true"
    )

    url = f"{root_url}/internal/search/opensearch-with-long-numerals"
    headers = {
        "Accept": "*/*",
        "Content-Type": "application/json",
        "Origin": root_url,
        "Referer": f"{root_url}/app/data-explorer/discover",
        "osd-version": "3.7.0",
        "osd-xsrf": "osd-fetch",
        "securitytenant": tenant or "global",
    }

    safe_size = max(1, min(int(size), 5000))

    payload = {
        "params": {
            "index": idx,
            "body": {
                "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "boolean"}}],
                "size": safe_size,
                "stored_fields": ["*"],
                "_source": {"excludes": []},
                "query": {
                    "bool": {
                        "must": [],
                        "filter": [
                            {
                                "multi_match": {
                                    "type": "phrase",
                                    "query": correlation_id.strip(),
                                    "lenient": True,
                                }
                            },
                            {
                                "range": {
                                    "@timestamp": {
                                        "gte": _format_utc_ms(start_utc),
                                        "lte": _format_utc_ms(end_utc),
                                        "format": "strict_date_optional_time",
                                    }
                                }
                            },
                        ],
                        "should": [],
                        "must_not": [],
                    }
                },
            },
        }
    }

    resp = _request_with_auto_reauth(
        "POST",
        url,
        base_url=root_url,
        session_cookie=session_cookie,
        json=payload,
        headers=headers,
        verify=ssl_verify,
        timeout=30,
    )
    resp.raise_for_status()
    data = resp.json()

    raw_resp = data.get("rawResponse") or data
    hits = raw_resp.get("hits", {}).get("hits", [])

    rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()          # _id alapú deduplikáció már itt

    for h in hits:
        doc_id = h.get("_id", "")
        if doc_id and doc_id in seen_ids:
            continue
        if doc_id:
            seen_ids.add(doc_id)

        src = h.get("_source", {})
        if not isinstance(src, dict):
            src = {}

        # A 10 jegyű Quote ID-ket önálló azonosítóként kezeljük. A phrase
        # keresés a hyphenekkel tagolt Agreement ID-k végződésére is illeszkedhet.
        query_id = correlation_id.strip()
        if re.fullmatch(r"\d{10}", query_id):
            exact_id = re.compile(
                rf"(?<![A-Za-z0-9-]){re.escape(query_id)}(?![A-Za-z0-9-])"
            )
            source_text = json.dumps(src, ensure_ascii=False, default=str)
            if not exact_id.search(source_text):
                continue

        ts_raw = get_nested(src, "time") or get_nested(src, "@timestamp") or ""
        msg = (
            get_nested(src, "log.msg")
            or get_nested(src, "message")
            or get_nested(src, "msg")
            or str(src)
        )

        # Zajos / üres sorok kiszűrése már a lekérdezés szintjén
        msg_str = str(msg).strip()
        if not msg_str or _NOISE_MSG_PATTERN.match(msg_str):
            continue

        payload_str = _extract_payload(src)
        actor       = _extract_actor(src)
        req_id      = _extract_request_id(src)
        corr_val    = (
            get_nested(src, "log.correlationId")
            or get_nested(src, "log.params.x-correlation-id")
            or get_nested(src, "correlationId")
            or ""
        )

        rows.append(
            {
                "@timestamp":       ts_raw,
                "log.msg":          msg_str,
                "payload":          payload_str,
                "actor":            actor,
                "request_id":       req_id,
                "log.correlationId": str(corr_val).strip() if corr_val else "",
                "_source":          src,
                "_id":              doc_id,
                "_index":           h.get("_index"),
                "_score":           h.get("_score"),
                "_type":            h.get("_type"),
            }
        )

    base_df = pd.DataFrame(rows)
    return normalize_logs_df(base_df)


# ── Normalizálás ─────────────────────────────────────────────────────────────

def normalize_logs_df(df: pd.DataFrame) -> pd.DataFrame:
    _EMPTY_COLS = [
        "dt", "@timestamp", "log.msg", "payload", "actor", "request_id",
        "dir", "kind", "status", "method", "path", "_source",
    ]
    if df.empty:
        return pd.DataFrame(columns=_EMPTY_COLS)

    out = df.copy()
    for col, default in [
        ("_source",    {}),
        ("payload",    ""),
        ("actor",      ""),
        ("request_id", ""),
    ]:
        if col not in out.columns:
            out[col] = default

    # Timestamp parse + rendezés
    out["dt"] = out["@timestamp"].apply(parse_timestamp)
    out = out.sort_values("dt", ascending=False).reset_index(drop=True)

    # REST mező kinyerés vektorizáltan
    msgs = out["log.msg"].astype(str)
    matched = msgs.str.strip().apply(lambda m: REST_PATTERN.search(m))

    out["dir"]    = matched.apply(lambda m: m.group("dir")    if m else None)
    out["kind"]   = matched.apply(lambda m: m.group("kind")   if m else None)
    out["method"] = matched.apply(lambda m: m.group("method") if m else None)
    out["path"]   = matched.apply(lambda m: m.group("path")   if m else None)
    out["status"] = pd.Series(
        [
            int(match.group("status"))
            if match and match.group("status")
            else None
            for match in matched
        ],
        index=out.index,
        dtype=object,
    )

    # ── Duplikált sorok eltávolítása ─────────────────────────────────────────
    # Prioritás: _id → (timestamp + actor + log.msg) fingerprint
    if "_id" in out.columns:
        before = len(out)
        out = out.drop_duplicates(subset=["_id"], keep="first")
        dropped = before - len(out)
        if dropped:
            print(f"[normalize] {dropped} duplikált sor eltávolítva (_id alapján)")
    else:
        fp_cols = [c for c in ("@timestamp", "actor", "log.msg") if c in out.columns]
        if fp_cols:
            before = len(out)
            out = out.drop_duplicates(subset=fp_cols, keep="first")
            dropped = before - len(out)
            if dropped:
                print(f"[normalize] {dropped} duplikált sor eltávolítva (fingerprint alapján)")

    # ── Értelmetlen sorok kiszűrése (üres msg + nincs payload) ──────────────
    has_msg     = out["log.msg"].str.strip().ne("")
    has_payload = out["payload"].str.strip().ne("") if "payload" in out.columns else pd.Series(True, index=out.index)
    out = out[has_msg | has_payload].reset_index(drop=True)

    return out


# ── Hibadetektálás ───────────────────────────────────────────────────────────

def _is_real_error(row: pd.Series) -> bool:
    status = row.get("status")
    if pd.notna(status) and int(status) >= 400:
        return True
    if pd.notna(status) and 200 <= int(status) < 300:
        return False

    msg     = str(row.get("log.msg") or "")
    payload = str(row.get("payload") or "")
    if re.search(r'"severity"\s*:\s*"ERROR"', payload, re.IGNORECASE):
        return True
    if status is None and ERROR_WORD_PATTERN.search(msg):
        return True
    return False


def _format_log_with_payload(r: pd.Series) -> str:
    line = f"{r['@timestamp']} | {r['log.msg']}"
    p = str(r.get("payload") or "").strip()
    if p:
        line += f"\n{_format_payload_for_display(p)}"
    return line


def find_error_cases(
    df: pd.DataFrame,
    lookback_rows: int = 6,
    lookahead_rows: int = 1,
) -> list[ErrorCase]:
    if df.empty:
        return []

    work_df = (
        df.sort_values("dt", ascending=True).reset_index(drop=True)
        if "dt" in df.columns
        else df.reset_index(drop=True)
    )

    cases: list[ErrorCase] = []
    consumed_indices: set[int] = set()

    for idx in range(len(work_df) - 1, -1, -1):
        row = work_df.iloc[idx]
        if idx in consumed_indices or not _is_real_error(row):
            continue

        msg    = str(row["log.msg"])
        method = row.get("method")
        path   = row.get("path")
        status = int(row["status"]) if pd.notna(row.get("status")) else None

        # Azonos path + status csoportosítás
        group_indices = [idx]
        for offset in (-1, 1):
            j = idx + offset
            if 0 <= j < len(work_df) and j not in consumed_indices:
                cand      = work_df.iloc[j]
                cand_kind = str(cand.get("kind") or "").upper()
                if (
                    "RESPONSE" in cand_kind
                    and cand.get("path") == path
                    and cand.get("status") == row.get("status")
                ):
                    group_indices.append(j)

        group_indices = sorted(set(group_indices))
        for gi in group_indices:
            consumed_indices.add(gi)

        # Request összegyűjtés
        req_blocks: list[str] = []
        search_start = max(0, group_indices[0] - lookback_rows)
        for j in range(group_indices[0] - 1, search_start - 1, -1):
            r      = work_df.iloc[j]
            r_kind = str(r.get("kind") or "").upper()
            if "REQUEST" in r_kind and "BODY" in r_kind and (not path or r.get("path") == path):
                req_blocks.insert(0, _format_log_with_payload(r))
                break

        if not req_blocks:
            for j in range(group_indices[0] - 1, search_start - 1, -1):
                r      = work_df.iloc[j]
                r_kind = str(r.get("kind") or "").upper()
                if "REQUEST" in r_kind and (not path or r.get("path") == path):
                    req_blocks.insert(0, _format_log_with_payload(r))
                    break

        # Response + raw_sources összegyűjtés
        resp_blocks:     list[str]            = []
        raw_sources:     list[dict[str, Any]] = []
        payload_snippets: list[str]           = []

        for gi in group_indices:
            r      = work_df.iloc[gi]
            r_kind = str(r.get("kind") or "").upper()
            if "RESPONSE" in r_kind and "BODY" in r_kind:
                resp_blocks.append(_format_log_with_payload(r))
                p = str(r.get("payload") or "").strip()
                if p:
                    payload_snippets.append(p)
                src = r.get("_source")
                if isinstance(src, dict) and src:
                    raw_sources.append(src)

        if not resp_blocks:
            for gi in group_indices:
                r = work_df.iloc[gi]
                resp_blocks.append(_format_log_with_payload(r))
                src = r.get("_source")
                if isinstance(src, dict) and src:
                    raw_sources.append(src)

        # Kontextus sorok
        ctx_start = max(0, group_indices[0] - 1)
        ctx_end   = min(len(work_df), group_indices[-1] + lookahead_rows + 1)
        ctx_lines = [
            f"{r['@timestamp']} | {r['log.msg']}"
            for _, r in work_df.iloc[ctx_start:ctx_end].iterrows()
        ]

        actor        = str(row.get("actor") or "").strip()
        endpoint_str = f"{method or ''} {path or ''}".strip()
        who = " — ".join([p for p in [endpoint_str, actor] if p]) or "Ismeretlen forrás"

        what_parts = []
        if status is not None:
            what_parts.append(f"HTTP {status}")
        what_parts.append(msg.strip())
        if payload_snippets:
            what_parts.append(payload_snippets[-1][:240])
        what = " | ".join(what_parts)

        cases.append(
            ErrorCase(
                timestamp=str(row["@timestamp"]),
                who=who,
                what=what,
                status=status,
                request_summary=req_blocks or ["(Nincs külön REQUEST sor ehhez a híváshoz)"],
                response_summary=resp_blocks,
                context_logs=ctx_lines,
                raw_sources=raw_sources,
            )
        )

    return cases


# ── REST hívás segédek ───────────────────────────────────────────────────────

def extract_rest_calls(df: pd.DataFrame) -> list[dict[str, Any]]:
    if df.empty:
        return []
    calls = df[df["method"].notna()].copy()
    return calls[
        ["@timestamp", "actor", "dir", "kind", "status", "method", "path", "log.msg", "payload"]
    ].to_dict(orient="records")


def find_rest_call_pair(
    df: pd.DataFrame,
    selected_index: Any,
) -> dict[str, pd.Series | None] | None:
    """Párosítja a kijelölt REST sort a hozzá legközelebbi ellentétes irányú sorral."""
    if df.empty or selected_index not in df.index:
        return None

    selected = df.loc[selected_index]
    method   = selected.get("method")
    path     = selected.get("path")
    if pd.isna(method) or pd.isna(path) or not method or not path:
        return None

    kind      = str(selected.get("kind") or "").upper()
    direction = str(selected.get("dir") or "")

    if "REQUEST" in kind or direction == "-->":
        selected_side    = "request"
        counterpart_kind = "RESPONSE"
        time_relation    = "after"
    elif "RESPONSE" in kind or direction == "<--":
        selected_side    = "response"
        counterpart_kind = "REQUEST"
        time_relation    = "before"
    else:
        return None

    candidates = df[
        (df["method"] == method)
        & (df["path"] == path)
        & df["kind"].fillna("").astype(str).str.upper().str.contains(counterpart_kind)
    ].copy()
    if candidates.empty:
        return None

    selected_dt = selected.get("dt")
    if not isinstance(selected_dt, datetime):
        try:
            selected_dt = parse_timestamp(selected.get("@timestamp"))
        except Exception:
            return None

    candidates["_pair_dt"] = candidates["dt"].apply(
        lambda v: v if isinstance(v, datetime) else parse_timestamp(v)
    )
    if time_relation == "after":
        candidates = candidates[candidates["_pair_dt"] >= selected_dt]
    else:
        candidates = candidates[candidates["_pair_dt"] <= selected_dt]
    if candidates.empty:
        return None

    candidates["_pair_distance"] = candidates["_pair_dt"].apply(
        lambda v: abs((v - selected_dt).total_seconds())
    )
    candidates["_pair_body"] = (
        candidates["kind"].fillna("").astype(str).str.upper().str.contains("BODY")
    )
    candidates = candidates.sort_values(
        ["_pair_distance", "_pair_body"], ascending=[True, False]
    )
    counterpart_dt = candidates.iloc[0]["_pair_dt"]

    def prefer_body(reference_row: pd.Series, side_token: str) -> pd.Series:
        ref_dt = reference_row.get("dt")
        if not isinstance(ref_dt, datetime):
            return reference_row
        same_side = df[
            (df["method"] == method)
            & (df["path"] == path)
            & df["kind"].fillna("").astype(str).str.upper().str.contains(side_token)
            & df["kind"].fillna("").astype(str).str.upper().str.contains("BODY")
        ].copy()
        if same_side.empty:
            return reference_row
        same_side["_body_distance"] = same_side["dt"].apply(
            lambda v: abs((v - ref_dt).total_seconds())
            if isinstance(v, datetime) else float("inf")
        )
        nearby = same_side[same_side["_body_distance"] <= 2.0]
        if nearby.empty:
            return reference_row
        return nearby.sort_values("_body_distance").iloc[0].drop(
            labels=["_body_distance"], errors="ignore"
        )

    counterpart = candidates.iloc[0].drop(
        labels=["_pair_dt", "_pair_distance", "_pair_body"], errors="ignore"
    )
    if selected_side == "request":
        return {
            "request":  prefer_body(selected, "REQUEST"),
            "response": prefer_body(counterpart, "RESPONSE"),
        }
    return {
        "request":  prefer_body(counterpart, "REQUEST"),
        "response": prefer_body(selected, "RESPONSE"),
    }

# Teljesítmény-mérés

def _parse_ts_safe(ts_val: Any) -> datetime | None:
    """parse_timestamp wrapper, None-t ad vissza hiba esetén."""
    try:
        return parse_timestamp(ts_val)
    except Exception:
        return None


def compute_call_durations(df: pd.DataFrame) -> list[dict[str, Any]]:
    """
    Minden REQUEST–RESPONSE párhoz kiszámítja az eltelt milliszekundumot.

    A find_rest_call_pair logikájára épít, így pontosan ugyanazt a párosítást
    használja, mint a Tab 2 sorkijelölős nézete.

    Visszatér:
        list[dict] – időrendbe rendezve, mezők:
            timestamp   : str   – request @timestamp
            method      : str
            path        : str
            actor       : str
            status      : str   – HTTP státusz (response-ból)
            duration_ms : float | None
            is_error    : bool  – státusz >= 400
    """
    if df is None or df.empty:
        return []

    # Csak REQUEST oldalon indulunk – RESPONSE-nál is megtalálnánk ugyanazt a párt
    req_mask = (
        df["kind"].fillna("").astype(str).str.upper().str.contains("REQUEST")
        & df["method"].notna()
        & df["path"].notna()
    )
    request_rows = df[req_mask].copy()

    results: list[dict[str, Any]] = []
    visited: set[Any] = set()          # df.index értékek

    for idx in request_rows.index:
        if idx in visited:
            continue

        paired = find_rest_call_pair(df, idx)
        if paired is None:
            continue

        req_row  = paired["request"]
        resp_row = paired["response"]

        # Mindkét oldalt megjelöljük, hogy ne dolgozzuk fel kétszer
        for side in (req_row, resp_row):
            if side is not None and hasattr(side, "name"):
                visited.add(side.name)

        req_dt  = _parse_ts_safe(req_row.get("@timestamp"))
        resp_dt = _parse_ts_safe(resp_row.get("@timestamp")) if resp_row is not None else None

        duration_ms: float | None = None
        if req_dt and resp_dt and resp_dt >= req_dt:
            duration_ms = (resp_dt - req_dt).total_seconds() * 1000

        status_raw = str(
            (resp_row.get("status") if resp_row is not None else None)
            or req_row.get("status")
            or ""
        )
        try:
            is_error = int(float(status_raw)) >= 400
        except (ValueError, TypeError):
            is_error = False

        results.append({
            "timestamp":   str(req_row.get("@timestamp") or ""),
            "method":      str(req_row.get("method") or ""),
            "path":        str(req_row.get("path")   or ""),
            "actor":       str(req_row.get("actor")  or ""),
            "status":      status_raw,
            "duration_ms": duration_ms,
            "is_error":    is_error,
        })

    # Időrendbe rendezés a request timestamp alapján
    results.sort(key=lambda x: x["timestamp"])
    return results

