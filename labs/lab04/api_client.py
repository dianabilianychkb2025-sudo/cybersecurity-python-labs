"""HTTP-клієнт для отримання відомостей про вразливості з NVD CVE API 2.0."""

from __future__ import annotations

import os
from typing import Any

import requests

NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_TIMEOUT: tuple[float, float] = (3.05, 10)
HTTP_OK: int = 200


class UnexpectedStatusError(Exception):
    """Виняток для неочікуваного HTTP-статусу (відмінного від 200)."""

    def __init__(self, status_code: int) -> None:
        """Зберігає отриманий код HTTP-статусу."""
        self.status_code = status_code
        super().__init__(f"Unexpected HTTP status: {status_code}")


def build_headers() -> dict[str, str]:
    """Формує HTTP-заголовки запиту з урахуванням NVD_API_KEY."""
    headers: dict[str, str] = {"Accept": "application/json"}
    raw_key = os.getenv("NVD_API_KEY")
    if raw_key is not None:
        cleaned_key = raw_key.strip()
        if cleaned_key:
            headers["apiKey"] = cleaned_key
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконує один GET-запит до NVD API за вказаним ідентифікатором CVE."""
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=DEFAULT_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != HTTP_OK:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
