"""Diff generation for plan display.

Two rules govern everything here:

1. A diff is built from the **redacted** render, never the real one. Diffs are
   persisted and shown in a browser; rendered secrets are neither.
2. For a file that carries secrets, no line-level diff is produced at all. The
   redacted render is safe, but the *remote* side of the diff is whatever is
   actually on the host — which is the real file, secrets included.
"""

from __future__ import annotations

import difflib

SUPPRESSED_NOTICE = "# content differs — diff suppressed because this file contains secrets"
BINARY_NOTICE = "# content differs — file is not valid UTF-8"
MAX_DIFF_LINES = 400


def unified_diff(
    *,
    dest: str,
    before: str,
    after: str,
    context: int = 3,
) -> str:
    """A unified diff between two texts, truncated to stay readable."""
    lines = list(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a{dest}",
            tofile=f"b{dest}",
            n=context,
        )
    )
    if not lines:
        return ""

    if len(lines) > MAX_DIFF_LINES:
        kept = lines[:MAX_DIFF_LINES]
        omitted = len(lines) - MAX_DIFF_LINES
        kept.append(f"\n# … {omitted} more diff line(s) omitted\n")
        lines = kept

    return "".join(lines)


def creation_diff(*, dest: str, content: str) -> str:
    """The diff for a file that does not exist on the host yet."""
    return unified_diff(dest=dest, before="", after=content)


def build_diff(
    *,
    dest: str,
    remote_text: str | None,
    redacted: str,
    contains_secrets: bool,
) -> str:
    """Produce the diff to persist and display for one planned file.

    ``remote_text`` is None when the file is absent, unreadable, or deliberately
    not fetched because the file carries secrets.
    """
    if contains_secrets:
        return SUPPRESSED_NOTICE

    if remote_text is None:
        return creation_diff(dest=dest, content=redacted)

    return unified_diff(dest=dest, before=remote_text, after=redacted)


def summarise_metadata(
    *,
    remote_mode: str | None,
    remote_owner: str | None,
    remote_group: str | None,
    want_mode: str,
    want_owner: str | None,
    want_group: str | None,
) -> list[str]:
    """Human-readable notes for mode/ownership drift.

    Reported separately from the content diff so that a permissions-only change
    is visible rather than showing as an empty diff.
    """
    notes: list[str] = []
    if remote_mode is not None and _norm_mode(remote_mode) != _norm_mode(want_mode):
        notes.append(f"mode {remote_mode} → {want_mode}")
    if want_owner and remote_owner and remote_owner != want_owner:
        notes.append(f"owner {remote_owner} → {want_owner}")
    if want_group and remote_group and remote_group != want_group:
        notes.append(f"group {remote_group} → {want_group}")
    return notes


def _norm_mode(mode: str) -> str:
    """Compare 644 and 0644 as equal."""
    return mode.lstrip("0").rjust(3, "0")
