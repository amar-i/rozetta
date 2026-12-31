"""Tests for CLI target parsing helpers."""

from __future__ import annotations

from pathlib import Path


def test_extract_target_from_explicit_path(tmp_path):
    from rozetta.cli import _extract_target_from_text

    target = tmp_path / "test.exe"
    target.write_bytes(b"MZ\x00\x00")
    result = _extract_target_from_text(f"go solve {target} for me")
    assert result == target


def test_extract_target_from_downloads_phrase(tmp_path, monkeypatch):
    from rozetta.cli import _extract_target_from_text

    fake_home = tmp_path / "home"
    downloads = fake_home / "Downloads"
    downloads.mkdir(parents=True)
    target = downloads / "test.exe"
    target.write_bytes(b"MZ\x00\x00")

    monkeypatch.setattr(Path, "home", lambda: fake_home)
    result = _extract_target_from_text("go take file test.exe in downlaodds and solve it")
    assert result == target


def test_extract_java_target_from_downloads_phrase(tmp_path, monkeypatch):
    from rozetta.cli import _extract_target_from_text, _should_solve_as_text_file

    fake_home = tmp_path / "home"
    downloads = fake_home / "Downloads"
    downloads.mkdir(parents=True)
    target = downloads / "VaultDoorTrainning.java"
    target.write_text("public class VaultDoorTrainning {}")

    monkeypatch.setattr(Path, "home", lambda: fake_home)
    result = _extract_target_from_text("next one is VaultDoorTrainning.java also on downlaods")
    assert result == target
    assert _should_solve_as_text_file(result)


def test_direct_existing_path_ignores_long_prose():
    from rozetta.cli import _direct_existing_path

    prose = "Description\n" + ("this is a long challenge description " * 100)
    assert _direct_existing_path(prose) is None


def test_text_contains_description():
    from rozetta.cli import _text_contains_description

    assert _text_contains_description("Author: test Description find the flag in this binary")
    assert not _text_contains_description("go take file test.exe in downloads")


def test_extract_nc_endpoints_from_text():
    from rozetta.cli import _extract_nc_endpoints_from_text

    assert _extract_nc_endpoints_from_text("connect with nc example.com 31337") == [("example.com", 31337)]
    assert _extract_nc_endpoints_from_text("no endpoint") == []


def test_standalone_context_header():
    from rozetta.cli import _is_standalone_context_header

    assert _is_standalone_context_header("Description")
    assert _is_standalone_context_header("Author:")
    assert not _is_standalone_context_header("Description solve this now")


def test_remote_candidates_include_prompt_words():
    from rozetta.cli import _remote_candidates_from_text

    candidates = _remote_candidates_from_text("hidden refrain Crowd prompt")
    assert "refrain" in candidates
    assert "REFRAIN" in candidates
    assert "Crowd" in candidates or "crowd" in candidates


def test_remote_candidates_include_control_flow_payloads_for_interpreters():
    from rozetta.cli import _remote_candidates_from_text

    candidates = _remote_candidates_from_text("Lyrics jump to the refrain like a subroutine call")
    assert ";RETURN 0\n\n" in candidates
    assert "x;RETURN 0" in candidates
    assert ";RETURN 3" in candidates
    assert "CALL refrain" in candidates


def test_sanitize_chat_input_strips_terminal_prompts_and_status():
    from rozetta.cli import _sanitize_chat_input

    pasted = """You> Description
...  Lyrics jump from verses
ROZETTA: observing remote service verbal-sleep.picoctf.net:58958
ROZETTA: probing bounded safe inputs for verbal-sleep.picoctf.net:58958
╭────────────────────╮
...  nc verbal-sleep.picoctf.net 58958
"""
    assert _sanitize_chat_input(pasted) == (
        "Description\n"
        "Lyrics jump from verses\n"
        "nc verbal-sleep.picoctf.net 58958"
    )


def test_collect_buffered_paste_noop_for_non_tty_stdin():
    from rozetta.cli import _collect_buffered_paste

    assert _collect_buffered_paste("Description") == "Description"


def test_build_text_file_prompt_prioritizes_local_source(tmp_path):
    from rozetta.cli import _build_text_file_prompt

    source = tmp_path / "challenge.py"
    source.write_text("print('hello')")
    prompt = _build_text_file_prompt(source, "Description with nc example.com 31337")
    assert "Treat this local file as the primary artifact" in prompt
    assert "server-side flag" in prompt


def test_extract_flag_like_ignores_placeholders():
    from rozetta.cli import _extract_flag_like

    assert _extract_flag_like("answer picoCTF{real_flag}") == "picoCTF{real_flag}"
    assert _extract_flag_like("format picoCTF{FLAG}") is None
