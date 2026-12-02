from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

import pandas as pd
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


@dataclass
class ExtractedIds:
    shopping_cart_ids: list[str] = field(default_factory=list)
    quote_ids: list[str] = field(default_factory=list)
    agreement_ids: list[str] = field(default_factory=list)
    order_ids: list[str] = field(default_factory=list)


API_CONFIG_BY_ENV: dict[str, dict[str, Any]] = {
    "Dev 1": {
        "verify_ssl": False,
        "timeout": 20,
        "api_keys": {
            "agreement":    os.getenv("DEV1_AGREEMENT_API_KEY", ""),
            "quote":        os.getenv("DEV1_QUOTE_API_KEY", ""),
            "shopping_cart": os.getenv("DEV1_CART_API_KEY", ""),
            "order":        os.getenv("DEV1_ORDER_API_KEY", ""),
            "pi_product":    os.getenv("DEV1_PI_PRODUCT_API_KEY", ""),
        },
        "endpoints": {
            "agreement":    "https://dev1-mt-agreement.paas.telekom.hu/agreements/internal/v2/agreements/{id}",
            "quote":        "https://dev1-mt-quote-management.paas.telekom.hu/quoteManagement/int/v1/quotes/{id}",
            "shopping_cart": "https://dev1-b2b-pom.paas.telekom.hu/b2bShoppingCart/int/v2/shoppingCarts/{id}",
            "order":        "https://dev1-b2b-pom.paas.telekom.hu/productOrdering/int/v3/productOrders/{id}",
            "amdocs_skip":  "https://dev1-b2b-pom.paas.telekom.hu/productOrdering/int/v3/productOrders/{id}?fields=state%2C%20subState",
            "pi_product": "https://dev1-pi2-api.paas.telekom.hu/productInventory/int/v4/products/{id}",
        },
    },
    "Dev 2": {
        "verify_ssl": False,
        "timeout": 20,
        "api_keys": {
            "agreement":    os.getenv("DEV2_AGREEMENT_API_KEY", ""),
            "quote":        os.getenv("DEV2_QUOTE_API_KEY", ""),
            "shopping_cart": os.getenv("DEV2_CART_API_KEY", ""),
            "order":        os.getenv("DEV2_ORDER_API_KEY", ""),
            "pi_product":    os.getenv("DEV2_PI_PRODUCT_API_KEY", "")
        },
        "endpoints": {
            "agreement":    "https://dev2-mt-agreement.paas.telekom.hu/agreements/internal/v2/agreements/{id}",
            "quote":        "https://dev2-mt-quote-management.paas.telekom.hu/quoteManagement/int/v1/quotes/{id}",
            "shopping_cart": "https://dev2-b2b-pom.paas.telekom.hu/b2bShoppingCart/int/v2/shoppingCarts/{id}",
            "order":        "https://dev2-b2b-pom.paas.telekom.hu/productOrdering/int/v3/productOrders/{id}",
            "amdocs_skip":  "https://dev2-b2b-pom.paas.telekom.hu/productOrdering/int/v3/productOrders/{id}?fields=state%2C%20subState",
            "pi_product": "https://dev2-pi2-api.paas.telekom.hu/productInventory/int/v4/products/{id}",
        },
    },
}
# ── Regex minták ─────────────────────────────────────────────────────────────
#
# UUID formátum: 8-36 hex karakter és kötőjelek  →  nem nyel le path-szegmenseket
# A (?:[/?#]|$) biztosítja, hogy az ID után csak határoló vagy string-vége jöhet.

CART_PATH_RE = re.compile(
    r"/shoppingCarts/([0-9a-fA-F-]{8,36})(?:[/?#]|$)"
)

QUOTE_PATH_RE = re.compile(
    r"/quotes/([0-9a-zA-Z_-]{4,64})(?:[/?#]|$)"
)

# Illeszkedik:
#   /agreements/{uuid}
#   /agreements/internal/v2/agreements/{uuid}
AGREEMENT_PATH_RE = re.compile(
    r"/agreements/(?:internal/v\d+/agreements/)?((?:AA-\d{2}-\d{4}-\d{10})|(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}))(?:[/?#]|$)"
)

EXTERNAL_ORDER_ID_RE = re.compile(r"\b\d{6}-E\d{8,9}\b")


# ── Segédfüggvények ──────────────────────────────────────────────────────────

def _try_parse_json(raw: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if s.startswith("{") or s.startswith("["):
        try:
            return json.loads(s)
        except Exception:
            return None
    return None


def _collect_strings_from_obj(obj: Any, out: list[str]) -> None:
    """Rekurzívan összegyűjti az externalId / orderId mezők értékeit."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in ("externalid", "orderid", "order_id") and v is not None:
                val_str = str(v).strip()
                if val_str:
                    out.append(val_str)
            _collect_strings_from_obj(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_strings_from_obj(item, out)


# ── ID kinyerés ──────────────────────────────────────────────────────────────

def extract_entity_ids_from_df(df: pd.DataFrame) -> ExtractedIds:
    """Kigyűjti a logokból a shoppingCart, quote, agreement és order ID-kat."""
    result = ExtractedIds()
    if df is None or df.empty:
        return result

    seen_cart:  set[str] = set()
    seen_quote: set[str] = set()
    seen_agr:   set[str] = set()
    seen_order: set[str] = set()

    def _add_unique(val: str, target: list[str], seen: set[str]) -> None:
        cleaned = (val or "").strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            target.append(cleaned)

    for _, row in df.iterrows():
        msg        = str(row.get("log.msg") or "")
        path       = str(row.get("path") or "")
        payload_raw = row.get("payload")
        src_raw    = row.get("_source")

        # Path + log.msg összefűzve a regex kereséshez
        combined_text = f"{path} {msg}"

        # 1. ShoppingCart ID
        for m in CART_PATH_RE.finditer(combined_text):
            _add_unique(m.group(1), result.shopping_cart_ids, seen_cart)

        # 2. Quote ID
        for m in QUOTE_PATH_RE.finditer(combined_text):
            _add_unique(m.group(1), result.quote_ids, seen_quote)

        # 3. Agreement ID – UUID és AA-... formátum, /actions és egyéb szegmensek kizárva
        for m in AGREEMENT_PATH_RE.finditer(combined_text):
            _add_unique(m.group(1), result.agreement_ids, seen_agr)

        # 4. Payload elemzés
        parsed_payload = _try_parse_json(payload_raw)
        if parsed_payload is None and isinstance(src_raw, dict):
            nested_str = (
                src_raw.get("log", {})
                .get("communicationPayload", {})
                .get("payload", {})
                .get("string")
                if isinstance(src_raw.get("log"), dict)
                else None
            )
            parsed_payload = _try_parse_json(nested_str)

        if parsed_payload is not None:
            # ShoppingCart ID a payload body-ból
            if isinstance(parsed_payload, dict) and "/shoppingCarts/" in combined_text:
                cart_id = parsed_payload.get("id")
                if isinstance(cart_id, str) and cart_id.strip():
                    _add_unique(cart_id, result.shopping_cart_ids, seen_cart)

            # Order externalId / orderId mezők
            order_candidates: list[str] = []
            _collect_strings_from_obj(parsed_payload, order_candidates)
            for cand in order_candidates:
                _add_unique(cand, result.order_ids, seen_order)

        # 5. Tartalék: külső rendelésszám regex a szövegben
        payload_str = (
            payload_raw
            if isinstance(payload_raw, str)
            else json.dumps(payload_raw or "", ensure_ascii=False)
        )
        for m in EXTERNAL_ORDER_ID_RE.finditer(f"{msg} {payload_str}"):
            _add_unique(m.group(0), result.order_ids, seen_order)

    return result


# ── API hívás ────────────────────────────────────────────────────────────────

def _get_env_api_key(entity_type: str, env_name: str) -> str:
    env_prefix = "DEV1" if env_name == "Dev 1" else "DEV2"
    key_map = {
        "agreement":    f"{env_prefix}_AGREEMENT_API_KEY",
        "quote":        f"{env_prefix}_QUOTE_API_KEY",
        "shopping_cart": f"{env_prefix}_CART_API_KEY",
        "order":        f"{env_prefix}_ORDER_API_KEY",
        "amdocs_skip":  f"{env_prefix}_ORDER_API_KEY",
        "pi_product":   f"{env_prefix}_PI_PRODUCT_API_KEY",
    }
    env_var_name = key_map.get(entity_type, "")
    from_env = (os.getenv(env_var_name, "") if env_var_name else "").strip()
    if from_env:
        return from_env
    env_cfg = API_CONFIG_BY_ENV.get(env_name, API_CONFIG_BY_ENV["Dev 1"])
    return ((env_cfg.get("api_keys") or {}).get(entity_type) or "").strip()



def build_get_headers(
    entity_type: str,
    env_name: str,
    corr_id: str = "",
) -> dict[str, str]:
    api_key  = _get_env_api_key(entity_type, env_name)
    trace_id = (corr_id or "").strip() or "corr-opensearch-pro-max"

    headers: dict[str, str] = {
        "Accept":                  "application/json",
        "x-context-id":            trace_id,
        "x-correlation-id":        trace_id,
        "x-request-session-id":    trace_id,
        "x-request-tracking-id":   trace_id,
        "x-request-id":            trace_id,
        "brand":                   "MT",
    }

    if entity_type == "agreement":
        headers.update({
            "x-channel-id":   "B2B",
            "x-m2m-user-id":  "m2mUserId123",
        })
    elif entity_type == "quote":
        headers.update({
            "x-channel-id":          "IFE",
            "x-http-method-override": "POST",
        })
    elif entity_type == "shopping_cart":
        headers.update({
            "x-channel-id":         "IFE",
            "x-source-system-user": "opensearch-pro-max",
            "x-source-system":      "opensearch-pro-max",
        })
    elif entity_type == "order":
        headers.update({
            "x-channel-id":         "IFE_DPS",
            "x-m2m-user-id":        "1",
            "x-source-system-user": "opensearch-pro-max",
            "x-source-system":      "opensearch-pro-max",
        })
    elif entity_type == "pi_product":
        headers.update({
            "x-channel-id":         "IFE_DPS",
            "x-m2m-user-id":        "1",
            "x-source-system-user": "opensearch-pro-max",
            "x-source-system":      "opensearch-pro-max",
        })
    elif entity_type == "amdocs_skip":
        headers.update({
            "x-channel-id":         "B2B",
            "x-m2m-user-id":        "m2mUserId123",
            "X-Client-Version":     "client213",
            "X-Client-Id":          "clientId123",
            "x-source-system":      "postman",
            "x-source-system-user": "postman",
            "Content-Type":         "application/json",
        })

    if api_key:
        headers["x-api-key"] = api_key

    return headers



def call_entity_get_api(
    entity_type: str,
    entity_id: str,
    env_name: str = "Dev 1",
    corr_id: str = "",
) -> dict[str, Any]:
    """Végrehajtja a kiválasztott entitás GET hívását az adott környezetre."""
    env_cfg      = API_CONFIG_BY_ENV.get(env_name, API_CONFIG_BY_ENV["Dev 1"])
    template_url = ((env_cfg.get("endpoints") or {}).get(entity_type) or "").strip()

    if not template_url:
        return {
            "ok":          False,
            "env":         env_name,
            "entity_type": entity_type,
            "entity_id":   entity_id,
            "url":         "",
            "status_code": None,
            "error":       f"Nincs beállítva GET URL a '{env_name}' környezethez ({entity_type}).",
            "body_text":   "",
        }

    url     = template_url.format(id=entity_id)
    headers = build_get_headers(entity_type=entity_type, env_name=env_name, corr_id=corr_id)
    verify  = bool(env_cfg.get("verify_ssl", False))
    timeout = int(env_cfg.get("timeout", 20))

    try:
        resp     = requests.get(url, headers=headers, verify=verify, timeout=timeout)
        raw_text = resp.text or ""
        try:
            formatted_body = json.dumps(resp.json(), indent=2, ensure_ascii=False)
        except Exception:
            formatted_body = raw_text

        ok = 200 <= resp.status_code < 300
        return {
            "ok":          ok,
            "env":         env_name,
            "entity_type": entity_type,
            "entity_id":   entity_id,
            "url":         url,
            "status_code": resp.status_code,
            "error":       "" if ok else f"HTTP {resp.status_code}",
            "body_text":   formatted_body,
        }
    except Exception as exc:
        return {
            "ok":          False,
            "env":         env_name,
            "entity_type": entity_type,
            "entity_id":   entity_id,
            "url":         url,
            "status_code": None,
            "error":       str(exc),
            "body_text":   "",
        }

def call_amdocs_skip_api(
    entity_id: str,
    env_name: str = "Dev 1",
    corr_id: str = "",
) -> dict[str, Any]:
    """PATCH hívás az Amdocs Skip végpontra a megadott external order ID-ra."""
    env_cfg      = API_CONFIG_BY_ENV.get(env_name, API_CONFIG_BY_ENV["Dev 1"])
    template_url = ((env_cfg.get("endpoints") or {}).get("amdocs_skip") or "").strip()

    if not template_url:
        return {
            "ok":          False,
            "env":         env_name,
            "entity_type": "amdocs_skip",
            "entity_id":   entity_id,
            "url":         "",
            "status_code": None,
            "error":       f"Nincs beállítva Amdocs Skip URL a '{env_name}' környezethez.",
            "body_text":   "",
        }

    url     = template_url.format(id=entity_id)
    headers = build_get_headers(entity_type="amdocs_skip", env_name=env_name, corr_id=corr_id)
    verify  = bool(env_cfg.get("verify_ssl", False))
    timeout = int(env_cfg.get("timeout", 20))

    payload = {"state": "inProgress", "subState": "skip"}

    try:
        resp     = requests.patch(url, headers=headers, json=payload, verify=verify, timeout=timeout)
        raw_text = resp.text or ""
        try:
            formatted_body = json.dumps(resp.json(), indent=2, ensure_ascii=False)
        except Exception:
            formatted_body = raw_text

        ok = 200 <= resp.status_code < 300
        return {
            "ok":          ok,
            "env":         env_name,
            "entity_type": "amdocs_skip",
            "entity_id":   entity_id,
            "url":         url,
            "status_code": resp.status_code,
            "error":       "" if ok else f"HTTP {resp.status_code}",
            "body_text":   formatted_body,
        }
    except Exception as exc:
        return {
            "ok":          False,
            "env":         env_name,
            "entity_type": "amdocs_skip",
            "entity_id":   entity_id,
            "url":         url,
            "status_code": None,
            "error":       str(exc),
            "body_text":   "",
        }

