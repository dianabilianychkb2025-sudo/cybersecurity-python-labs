"""Тести HTTP-клієнта NVD API."""

from __future__ import annotations

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

HTTP_OK: int = 200
HTTP_UNAVAILABLE: int = 503
EXPECTED_TIMEOUT: tuple[float, float] = (3.05, 10)


def test_build_headers_without_key() -> None:
    """Без NVD_API_KEY повертається лише заголовок Accept."""
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_build_headers_ignores_whitespace_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Порожній або пробільний NVD_API_KEY ігнорується."""
    monkeypatch.setenv("NVD_API_KEY", "   \t  ")
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_build_headers_with_key_strips_whitespace(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Непорожній ключ очищується від пробілів і передається у apiKey."""
    monkeypatch.setenv("NVD_API_KEY", "  fake-test-key-123  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-test-key-123",
    }


def test_fetch_uses_expected_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Перевіряє параметри, заголовки, таймаут та вимкнення редиректів."""
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = Mock(spec=requests.Response)
    response.status_code = HTTP_OK
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = payload

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response("CVE-2099-10001") == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=EXPECTED_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_raises_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """HTTP-помилка піднімає requests.HTTPError."""
    response = Mock(spec=requests.Response)
    response.status_code = HTTP_UNAVAILABLE
    response.raise_for_status.side_effect = requests.HTTPError(
        "Service Unavailable",
        response=response,
    )
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(return_value=response),
    )

    with pytest.raises(requests.HTTPError):
        api_client.fetch_response("CVE-2099-10001")


def test_fetch_raises_invalid_json(monkeypatch: pytest.MonkeyPatch) -> None:
    """Некоректне JSON-тіло піднімає JSONDecodeError."""
    response = Mock(spec=requests.Response)
    response.status_code = HTTP_OK
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON",
        "{",
        1,
    )
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(return_value=response),
    )

    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response("CVE-2099-10001")
