"""Tests for the EVE entity name lookup CLI command."""

import json
from pathlib import Path

import pytest

import pfmsoft.eve_auth_manager.cli.util.name_lookup as cli_module
import pfmsoft.eve_auth_manager.name_lookup as search_module
from pfmsoft.eve_auth_manager.cli.util.name_lookup import name_lookup


def test_search_stdout_writes_json(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Search should emit plain JSON to stdout when requested."""
    expected = {"inventory_types": [{"id": 34, "name": "Tritanium"}]}

    class FakeResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, list[dict[str, int | str]]]:
            return expected

    class FakeSession:
        def post(self, *, url: str, json: list[str]) -> FakeResponse:
            assert url == search_module.SEARCH_ENDPOINT
            assert json == ["Tritanium"]
            return FakeResponse()

    class FakeClientManager:
        def __enter__(self) -> FakeSession:
            return FakeSession()

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

    monkeypatch.setattr(
        search_module,
        "client_manager",
        lambda **kwargs: FakeClientManager(),
    )

    name_lookup(["Tritanium"], quiet=True)

    assert json.loads(capsys.readouterr().out) == expected


def test_search_writes_results_to_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Search should write JSON results to the requested file path."""
    expected = {"characters": [{"id": 123, "name": "Jane Capsuleer"}]}
    output_path = tmp_path / "search-results.json"

    class FakeResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, list[dict[str, int | str]]]:
            return expected

    class FakeSession:
        def post(self, *, url: str, json: list[str]) -> FakeResponse:
            assert url == search_module.SEARCH_ENDPOINT
            assert json == ["Jane Capsuleer"]
            return FakeResponse()

    class FakeClientManager:
        def __enter__(self) -> FakeSession:
            return FakeSession()

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

    monkeypatch.setattr(
        search_module,
        "client_manager",
        lambda **kwargs: FakeClientManager(),
    )

    name_lookup(["Jane Capsuleer"], file_path=output_path, quiet=True)

    assert json.loads(output_path.read_text(encoding="utf-8")) == expected


def test_search_exits_cleanly_when_no_results(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Search should exit successfully when ESI returns no matches."""

    class FakeResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, object]:
            return {}

    class FakeSession:
        def post(self, *, url: str, json: list[str]) -> FakeResponse:
            assert url == search_module.SEARCH_ENDPOINT
            assert json == ["Missing Name"]
            return FakeResponse()

    class FakeClientManager:
        def __enter__(self) -> FakeSession:
            return FakeSession()

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

    monkeypatch.setattr(
        search_module,
        "client_manager",
        lambda **kwargs: FakeClientManager(),
    )

    name_lookup(["Missing Name"], quiet=True)
    assert json.loads(capsys.readouterr().out) == {}


def test_search_rich_stdout_prints_results_and_status_message(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Search should print status separately from JSON results."""
    expected = {"characters": [{"id": 123, "name": "Jane Capsuleer"}]}
    printed: list[object] = []
    console_kwargs: list[dict[str, object]] = []

    class FakeResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, list[dict[str, int | str]]]:
            return expected

    class FakeSession:
        def post(self, *, url: str, json: list[str]) -> FakeResponse:
            assert url == search_module.SEARCH_ENDPOINT
            assert json == ["Jane Capsuleer"]
            return FakeResponse()

    class FakeClientManager:
        def __enter__(self) -> FakeSession:
            return FakeSession()

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

    class FakeConsole:
        def __init__(self, **kwargs: object) -> None:
            console_kwargs.append(dict(kwargs))

        def print(self, message: object) -> None:
            printed.append(message)

    monkeypatch.setattr(
        search_module,
        "client_manager",
        lambda **kwargs: FakeClientManager(),
    )
    monkeypatch.setattr(cli_module, "Console", FakeConsole)

    name_lookup(["Jane Capsuleer"], quiet=False)

    assert console_kwargs == [{"stderr": True}]
    assert printed == ["Searching for the following names: Jane Capsuleer"]
    assert json.loads(capsys.readouterr().out) == expected


def test_search_writes_results_to_file_reports_output_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Search should report the saved output path when writing to a file."""
    expected = {"characters": [{"id": 123, "name": "Jane Capsuleer"}]}
    output_path = tmp_path / "search-results.json"
    printed: list[object] = []
    save_calls: dict[str, object] = {}

    class FakeResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, list[dict[str, int | str]]]:
            return expected

    class FakeSession:
        def post(self, *, url: str, json: list[str]) -> FakeResponse:
            assert url == search_module.SEARCH_ENDPOINT
            assert json == ["Jane Capsuleer"]
            return FakeResponse()

    class FakeClientManager:
        def __enter__(self) -> FakeSession:
            return FakeSession()

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

    class FakeConsole:
        def __init__(self, **kwargs: object) -> None:
            return None

        def print(self, message: object) -> None:
            printed.append(message)

    def fake_save_text_file(**kwargs: object) -> Path:
        save_calls.update(kwargs)
        output_path.write_text(f"{kwargs['text']}\n", encoding="utf-8")
        return output_path

    monkeypatch.setattr(
        search_module,
        "client_manager",
        lambda **kwargs: FakeClientManager(),
    )
    monkeypatch.setattr(cli_module, "Console", FakeConsole)
    monkeypatch.setattr(cli_module, "save_text_file", fake_save_text_file)

    name_lookup(
        ["Jane Capsuleer"],
        file_path=output_path,
        indent=2,
        overwrite=True,
        quiet=False,
    )

    assert save_calls == {
        "text": json.dumps(expected, indent=2),
        "directory": tmp_path,
        "filename": "search-results.json",
        "overwrite": True,
    }
    assert printed == [
        "Searching for the following names: Jane Capsuleer",
        f"Output written to {output_path}",
    ]
