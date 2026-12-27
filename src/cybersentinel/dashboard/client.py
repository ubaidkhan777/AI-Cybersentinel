"""Thin client for the CyberSentinel FastAPI backend."""
import os

import requests

API = os.environ.get("CYBERSENTINEL_API", "http://127.0.0.1:8000")


class ApiError(Exception):
    pass


def get(path: str, **params):
    try:
        r = requests.get(f"{API}{path}", params={k: v for k, v in params.items() if v is not None},
                         timeout=8)
    except requests.RequestException as exc:
        raise ApiError(f"Cannot reach the API at {API} ({type(exc).__name__})") from exc
    if r.status_code == 404:
        raise ApiError(r.json().get("detail", "not found"))
    r.raise_for_status()
    return r.json()


def set_status(incident_id: int, status: str) -> dict:
    try:
        r = requests.post(f"{API}/incidents/{incident_id}/status", json={"status": status}, timeout=8)
        r.raise_for_status()
        return r.json()
    except requests.RequestException as exc:
        raise ApiError(f"Could not update incident: {exc}") from exc
