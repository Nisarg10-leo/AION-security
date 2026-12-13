"""Optional public-advisory classification. The provider never receives topology or credentials from the inventory."""

import json
import os
import re
from functools import lru_cache

import requests

from .quarantine_gate import review

ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/"
ACTIONS = ("VERIFY_INVENTORY", "REVIEW_PATCH")


@lru_cache(maxsize=64)
def _gemini(advisory_id, digest, title, model):
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key or not re.fullmatch(r"[a-zA-Z0-9.-]{1,80}", model):
        return None
    prompt = (
        "Classify this public advisory summary for defensive maintenance review. "
        'Return a JSON object with an exact copy under "excerpt" and an "action" '
        "of VERIFY_INVENTORY or REVIEW_PATCH. Do not propose operations or infer impact. "
        + json.dumps({"advisory": advisory_id, "summary": title})
    )
    try:
        with requests.post(
            ENDPOINT + model + ":generateContent",
            headers={"x-goog-api-key": api_key},
            json={
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {
                    "responseMimeType": "application/json",
                    "maxOutputTokens": 160,
                },
            },
            timeout=(3, 8),
            allow_redirects=False,
            stream=True,
        ) as response:
            if response.status_code != 200:
                return None
            body = bytearray()
            for chunk in response.iter_content(8192):
                body.extend(chunk)
                if len(body) > 64_000:
                    return None
        parsed = json.loads(body)
        text = parsed["candidates"][0]["content"]["parts"][0]["text"]
        value = json.loads(text)
        if (
            set(value) == {"action", "excerpt"}
            and value["action"] in ACTIONS
            and isinstance(value["excerpt"], str)
        ):
            return value
    except (requests.RequestException, ValueError, TypeError, KeyError, IndexError):
        return None
    return None


def draft(report, advisory_id, service_id, *, online=False) -> dict:
    default = {
        "advisory_id": advisory_id,
        "service_id": service_id,
        "source_sha256": report["snapshot_sha256"],
        "proposedBy": "offline",
        "action": "VERIFY_INVENTORY",
        "excerpt": report["advisories"]
        .get(advisory_id, {})
        .get("title", "Unrecognized advisory"),
    }
    declared = [report["topology"]["ingress"], service_id] in report["topology"][
        "can_reach"
    ]
    if (
        online
        and declared
        and advisory_id in report["advisories"]
        and os.environ.get("GEMINI_API_KEY")
    ):
        candidate = _gemini(
            advisory_id,
            report["snapshot_sha256"],
            default["excerpt"],
            os.environ.get("GEMINI_MODEL", "gemini-2.5-flash"),
        )
        if candidate is not None:
            default.update(candidate)
            default["proposedBy"] = "gemini"
    return review(default, report)


def gate_demo(report, *, online=False):
    return {
        "invented": draft(report, "CVE-2099-10000", "app-inventory"),
        "isolated": draft(report, "CVE-2023-32681", "isolated-hr-portal"),
        "control": draft(report, "CVE-2023-44271", "admin-preview"),
        "eligible_for_review": draft(
            report, "CVE-2023-32681", "app-inventory", online=online
        ),
    }
