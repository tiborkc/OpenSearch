from __future__ import annotations

from dataclasses import dataclass, field
import re
import pandas as pd


@dataclass
class CallContext:
    tenant: str
    index_pattern: str
    actors: set[str] = field(default_factory=set)
    paths: set[str] = field(default_factory=set)
    segment: str = "UNKNOWN"  # "SOHO" | "ENTERPRISE" | "UNKNOWN"
    has_landing_page_opp_call: bool = False
    # Új flag a Holocron Lead specifikus hívásának detektálásához
    has_holocron_lead_call: bool = False


@dataclass
class ApiTestSpec:
    test_id: str
    title: str
    allowed_tenants: set[str] = field(default_factory=set)
    required_actors: set[str] = field(default_factory=set)
    required_path_regex: str | None = None
    segment: str = "ANY"  # "ANY" | "SOHO" | "ENTERPRISE"
    require_landing_page_opp: bool = False
    # Új feltétel az új tesztesethez
    require_holocron_lead: bool = False


TEST_CATALOG: list[ApiTestSpec] = [
    ApiTestSpec(
        test_id="tests/test_idc_bff.py::test_idc_bff_enterprise_opportunity_creation",
        title="IDC-BFF Enterprise Opportunity létrehozás (Landing Page)",
        allowed_tenants={"ict-cm", "k8s-ict-cm-dev1-default*"},
        required_actors={"idc-bff"},
        required_path_regex=r"/lwi/sfa_vlwi/opportunities",
        segment="ENTERPRISE",
        require_landing_page_opp=True,
    ),
    # ÚJ TESZTESET JAVÍTVA: 
    # A required_path_regex-et átállítottuk a logban ténylegesen megjelenő backend végpontra!
    ApiTestSpec(
        test_id="tests/test_holocron_lead.py::test_holocron_custom_lead_creation",
        title="Holocron 2.0 egyedi konfigurációs Lead létrehozás",
        allowed_tenants={"ict-cm", "k8s-ict-cm-dev1-default*"},
        # Elfogadjuk a common-service vagy idc-bff actort is
        required_actors=set(), 
        required_path_regex=r"/lwi/mt_lead_mgmt/reactiveb2bleadmgmt_ak/leadFromRobot",
        segment="ANY",
        require_holocron_lead=True,
    ),
]


def _has_landing_page_opportunity_call(df: pd.DataFrame) -> bool:
    if df is None or df.empty:
        return False

    msg_series = df["log.msg"].astype(str) if "log.msg" in df.columns else pd.Series("", index=df.index)
    path_series = df["path"].astype(str) if "path" in df.columns else pd.Series("", index=df.index)
    method_series = df["method"].astype(str) if "method" in df.columns else pd.Series("", index=df.index)
    actor_series = (
        df["actor"].astype(str).apply(lambda a: a.split("|")[0].strip().lower())
        if "actor" in df.columns
        else pd.Series("", index=df.index)
    )

    opp_mask = (
        msg_series.str.contains(r"/lwi/sfa_vlwi/opportunities", regex=False, na=False)
        | path_series.str.contains(r"/lwi/sfa_vlwi/opportunities", regex=False, na=False)
    ) & (
        msg_series.str.contains(r"\bPOST\b", regex=True, na=False)
        | method_series.str.upper().eq("POST")
    )

    lp_opp_rows = df[opp_mask & (actor_series == "idc-bff")]
    if lp_opp_rows.empty:
        return False

    if "kubernetes.container_name" in lp_opp_rows.columns:
        container_ok = lp_opp_rows["kubernetes.container_name"].astype(str).str.strip().str.lower().isin(
            {"", "none", "nan", "idc-bff"}
        )
        if not lp_opp_rows[container_ok].empty:
            lp_opp_rows = lp_opp_rows[container_ok]

    return not lp_opp_rows.empty


def _has_holocron_lead_call(df: pd.DataFrame) -> bool:
    """
    Ellenőrzi, hogy történt-e POST hívás a megadott Holocron Lead végpontra.
    JAVÍTVA: A valós logolt backend útvonalat keresi!
    """
    if df is None or df.empty:
        return False

    msg_series = df["log.msg"].astype(str) if "log.msg" in df.columns else pd.Series("", index=df.index)
    path_series = df["path"].astype(str) if "path" in df.columns else pd.Series("", index=df.index)
    method_series = df["method"].astype(str) if "method" in df.columns else pd.Series("", index=df.index)

    # A logokban szereplő valós backend végpont mintája
    holocron_path_pattern = r"/lwi/mt_lead_mgmt/reactiveb2bleadmgmt_ak/leadFromRobot"

    lead_mask = (
        msg_series.str.contains(holocron_path_pattern, regex=False, na=False)
        | path_series.str.contains(holocron_path_pattern, regex=False, na=False)
    ) & (
        msg_series.str.contains(r"\bPOST\b", regex=True, na=False)
        | method_series.str.upper().eq("POST")
    )

    return not df[lead_mask].empty


def detect_call_context(df: pd.DataFrame, tenant: str, index_pattern: str) -> CallContext:
    ctx = CallContext(tenant=tenant, index_pattern=index_pattern)
    if df is None or df.empty:
        return ctx

    if "actor" in df.columns:
        ctx.actors = {
            str(a).split("|")[0].strip()
            for a in df["actor"].dropna()
            if str(a).split("|")[0].strip()
        }

    if "path" in df.columns:
        ctx.paths = {str(p).strip() for p in df["path"].dropna() if str(p).strip()}

    combined_text = "\n".join(
        f"{r.get('log.msg', '')}\n{r.get('payload', '')}"
        for _, r in df.iterrows()
    )

    has_enterprise_hint = bool(
        re.search(
            r"\b(enterprise|b2bNonAssisted|nonAssisted|iTSiMonthly|companyId|taxNumber|adoszam)\b",
            combined_text,
            re.IGNORECASE,
        )
    )
    has_soho_hint = bool(
        re.search(r"\b(soho|smallOffice|homeOffice)\b", combined_text, re.IGNORECASE)
    )

    if has_soho_hint and not has_enterprise_hint:
        ctx.segment = "SOHO"
    elif has_enterprise_hint and not has_soho_hint:
        ctx.segment = "ENTERPRISE"
    else:
        ctx.segment = "UNKNOWN"

    ctx.has_landing_page_opp_call = _has_landing_page_opportunity_call(df)
    ctx.has_holocron_lead_call = _has_holocron_lead_call(df)

    return ctx


def select_applicable_tests(
    specs: list[ApiTestSpec],
    ctx: CallContext,
) -> tuple[list[ApiTestSpec], list[tuple[ApiTestSpec, str]]]:
    selected: list[ApiTestSpec] = []
    skipped: list[tuple[ApiTestSpec, str]] = []

    for spec in specs:
        tenant_ok = not spec.allowed_tenants or (
            ctx.tenant in spec.allowed_tenants
            or any(t and t in ctx.index_pattern for t in spec.allowed_tenants)
            or any(t and t in ctx.tenant for t in spec.allowed_tenants)
        )
        if not tenant_ok:
            skipped.append(
                (spec, f"Tenant/index nem egyezik (`{ctx.tenant}` / `{ctx.index_pattern}`)")
            )
            continue

        if spec.required_actors and not (spec.required_actors & ctx.actors):
            skipped.append(
                (spec, f"Hiányzó actor a logokban (várt: `{', '.join(sorted(spec.required_actors))}`)")
            )
            continue

        if spec.required_path_regex and not any(
            re.search(spec.required_path_regex, p) for p in ctx.paths
        ):
            skipped.append(
                (spec, f"Nincs illeszkedő path (`{spec.required_path_regex}`)")
            )
            continue

        if spec.require_landing_page_opp and not ctx.has_landing_page_opp_call:
            skipped.append(
                (
                    spec,
                    "Nincs Landing Page opportunity létrehozás (`idc-bff` -> `POST /lwi/sfa_vlwi/opportunities`) a logokban.",
                )
            )
            continue

        if spec.require_holocron_lead and not ctx.has_holocron_lead_call:
            skipped.append(
                (
                    spec,
                    "Nincs Holocron Lead létrehozás (`POST /lwi/mt_lead_mgmt/reactiveb2bleadmgmt_ak/leadFromRobot`) a logokban.",
                )
            )
            continue

        if spec.segment != "ANY":
            if ctx.segment == "UNKNOWN":
                skipped.append(
                    (spec, "Szegmens (`SOHO` / `ENTERPRISE`) nem állapítható meg egyértelműen")
                )
                continue
            if spec.segment != ctx.segment:
                skipped.append(
                    (spec, f"Szegmens eltérés: teszt=`{spec.segment}`, log=`{ctx.segment}`")
                )
                continue

        selected.append(spec)

    return selected, skipped
