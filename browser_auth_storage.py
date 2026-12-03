from pathlib import Path

import streamlit.components.v1 as components


_auth_storage = components.declare_component(
    "opensearch_browser_auth_storage",
    path=str(Path(__file__).resolve().parent / "browser_auth_storage"),
)


def browser_auth_storage(username: str, password: str, cookie: str):
    return _auth_storage(
        username=username,
        password=password,
        cookie=cookie,
        key="browser_auth_storage",
        default=None,
    )
