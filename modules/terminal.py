"""Quiet colours for the command line, readable on a black and on a white terminal.

The values are those of the Frost look (terminal colours, version 1.1.0). A colour never
stands alone: there is always a word beside it. Nothing is coloured when the output goes
to a file or when NO_COLOR is set.
"""
import os
import sys

TRUECOLOR = {"accent": "1;38;2;81;121;158", "ok": "38;2;28;134;85", "warn": "38;2;163;105;4",
             "danger": "38;2;225;42;54", "quiet": "38;2;108;119;127"}
ANSI256 = {"accent": "1;38;5;66", "ok": "38;5;29", "warn": "38;5;130", "danger": "38;5;131", "quiet": "38;5;243"}
ANSI16 = {"accent": "1", "ok": "1", "warn": "1", "danger": "1;4", "quiet": ""}


def prepare_output():
    """Show each line at once, also in a file or a container, and never stop at a letter the terminal lacks."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True, errors="backslashreplace")


def _codes():
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb" or not getattr(sys.stdout, "isatty", lambda: False)():
        return {}
    if os.environ.get("WT_SESSION") or os.environ.get("COLORTERM") in ("truecolor", "24bit"):
        return TRUECOLOR
    if os.name == "nt":
        os.system("")  # turns on colour codes in the older Windows console
        return ANSI256
    return ANSI256 if "256" in os.environ.get("TERM", "") else ANSI16


def paint(text, kind):
    """The text in one of the colours above, or as it is."""
    code = _codes().get(kind)
    return f"\033[{code}m{text}\033[0m" if code else str(text)
