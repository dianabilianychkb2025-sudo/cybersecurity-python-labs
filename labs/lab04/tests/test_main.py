"""Інтеграційні та CLI-тести для labs.lab04.main."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main

EXIT_SUCCESS: int = 0
EXIT_DATA_ERROR: int = 1
EXIT_ARG_ERROR: int = 2


def test_cli_local_file_success(capsys: pytest.CaptureFixture[str]) -> None:
    """Локальний запуск із синтетичним файлом формує звіт для варіанта 5."""
    sample_path = Path("labs/lab04/data/nvd_sample.json")
    exit_code = main.main(
        ["--cve", "CVE-2099-10001", "--input", str(sample_path)],
    )

    captured = capsys.readouterr()
    assert exit_code == EXIT_SUCCESS
    assert captured.err == ""

    report = json.loads(captured.out)
    assert report == {
        "cve_id": "CVE-2099-10001",
        "variant": 5,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {
            "threshold": 7.0,
            "field": "confidentialityImpact",
            "expected": "HIGH",
        },
        "observed": "HIGH",
        "decision": "review",
    }


def test_cli_missing_input_file(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Неіснуючий локальний файл повертає код 1 і повідомлення у stderr."""
    missing_file = tmp_path / "does_not_exist.json"
    exit_code = main.main(
        ["--cve", "CVE-2099-10001", "--input", str(missing_file)],
    )

    captured = capsys.readouterr()
    assert exit_code == EXIT_DATA_ERROR
    assert captured.out == ""
    assert captured.err.strip() != ""


def test_cli_invalid_json_file(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Пошкоджений JSON-файл повертає код 1 і повідомлення у stderr."""
    broken_file = tmp_path / "broken.json"
    broken_file.write_text("{not-valid-json", encoding="utf-8")

    exit_code = main.main(
        ["--cve", "CVE-2099-10001", "--input", str(broken_file)],
    )

    captured = capsys.readouterr()
    assert exit_code == EXIT_DATA_ERROR
    assert captured.out == ""
    assert captured.err.strip() != ""


@pytest.mark.parametrize(
    "bad_cve",
    ["cve-2021-44228", "CVE-21-44228", "CVE-2021-123"],
)
def test_cli_invalid_cve_format(
    bad_cve: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Неправильний формат CVE повертає код 2 і пише пояснення у stderr."""
    exit_code = main.main(["--cve", bad_cve])

    captured = capsys.readouterr()
    assert exit_code == EXIT_ARG_ERROR
    assert captured.out == ""
    assert captured.err.strip() != ""


def test_cli_missing_cve_argument_exits_2() -> None:
    """Відсутність обов'язкового --cve завершує роботу argparse з кодом 2."""
    with pytest.raises(SystemExit) as exc_info:
        main.main([])
    assert exc_info.value.code == EXIT_ARG_ERROR


@pytest.mark.parametrize("bad_variant", [0, 16, True, "5"])
def test_cli_invalid_variant_number(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_variant: object,
) -> None:
    """Некоректний VARIANT_NUMBER у модулі main повертає код 2."""
    monkeypatch.setattr(main, "VARIANT_NUMBER", bad_variant)
    exit_code = main.main(["--cve", "CVE-2099-10001"])

    captured = capsys.readouterr()
    assert exit_code == EXIT_ARG_ERROR
    assert captured.out == ""
    assert captured.err.strip() != ""


def test_cli_network_timeout_does_not_leak_secrets(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Мережевий таймаут повертає код 1 і не виводить ключ чи стек."""
    monkeypatch.setenv("NVD_API_KEY", "super-secret-api-key")
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(side_effect=requests.exceptions.Timeout("secret-url-details")),
    )

    exit_code = main.main(["--cve", "CVE-2021-44228"])
    captured = capsys.readouterr()

    assert exit_code == EXIT_DATA_ERROR
    assert captured.out == ""
    assert "super-secret-api-key" not in captured.err
    assert "Traceback" not in captured.err
