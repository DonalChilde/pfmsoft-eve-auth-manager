# /// script
# requires-python = ">=3.15"
# dependencies = [
#   "pytest>=9.2.0",
#   "pytest-cov>=7.1.0",
#   "ruff>=0.17.6",
# ]
# [tool.uv]
# exclude-newer = "1 week"
# ///
"""Tests for the text file saving utility."""

import sys
from pathlib import Path

import pytest

from pfmsoft.eve_auth_manager.snippets.save_text import save_text_file


def test_creates_parent_directories_and_appends_newline(tmp_path: Path) -> None:
    """Create missing parent directories and append a trailing newline."""
    directory = tmp_path / "nested" / "output"

    output_file = save_text_file(
        text="hello",
        directory=directory,
        filename="message.txt",
    )

    assert output_file == directory / "message.txt"
    assert output_file.read_text(encoding="utf-8") == "hello\n"


def test_does_not_append_newline_when_disabled(tmp_path: Path) -> None:
    """Write text without a trailing newline when requested."""
    output_file = save_text_file(
        text="hello",
        directory=tmp_path,
        filename="message.txt",
        add_newline=False,
    )

    assert output_file.read_text(encoding="utf-8") == "hello"


def test_writes_using_requested_encoding(tmp_path: Path) -> None:
    """Encode output using the requested text encoding."""
    output_file = save_text_file(
        text="café",
        directory=tmp_path,
        filename="message.txt",
        encoding="latin-1",
        add_newline=False,
    )

    assert output_file.read_bytes() == b"caf\xe9"


def test_refuses_to_overwrite_existing_file(tmp_path: Path) -> None:
    """Preserve an existing file when overwriting is disabled."""
    output_file = tmp_path / "message.txt"
    output_file.write_text("original", encoding="utf-8")

    with pytest.raises(FileExistsError):
        save_text_file(
            text="replacement",
            directory=tmp_path,
            filename=output_file.name,
        )

    assert output_file.read_text(encoding="utf-8") == "original"


def test_overwrites_existing_file_when_enabled(tmp_path: Path) -> None:
    """Replace an existing file when overwriting is enabled."""
    output_file = tmp_path / "message.txt"
    output_file.write_text("original", encoding="utf-8")

    result = save_text_file(
        text="replacement",
        directory=tmp_path,
        filename=output_file.name,
        overwrite=True,
        add_newline=False,
    )

    assert result == output_file
    assert output_file.read_text(encoding="utf-8") == "replacement"


if __name__ == "__main__":
    # Pass any extra CLI args (e.g., -v, -k) straight to pytest
    sys.exit(pytest.main([__file__, *sys.argv[1:]]))
