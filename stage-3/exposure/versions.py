"""Version text and order of each ecosystem.

``parse`` turns a version into a key. Keys are compared only within one
ecosystem, and two equal keys are the same version however it was written.
"""
import re
from functools import lru_cache

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
MAX_LENGTH = 64

_NUMBER = r"(?:0|[1-9][0-9]{0,8})"
_IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_PLAIN = re.compile(rf"({_NUMBER})\.({_NUMBER})\.({_NUMBER})")
_WREN = re.compile(rf"({_NUMBER})\.({_NUMBER})\.({_NUMBER})"
                   rf"(?:-({_IDENTIFIERS}))?(?:\+{_IDENTIFIERS})?")
_HERON = re.compile(rf"(?:({_NUMBER})!)?({_NUMBER}(?:\.{_NUMBER}){{0,4}})"
                    rf"(?:(a|b|rc|\.post|\.dev)({_NUMBER}))?")
_CRANE = re.compile(rf"(?:({_NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")

_HERON_SUFFIXES = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
_HERON_RELEASE_LENGTH = 5


def _plain(match):
    return tuple(int(part) for part in match.groups())


def _wren_identifier(text: str):
    if not text.isdigit():
        return 0, text
    if len(text) > 9 or (len(text) > 1 and text[0] == "0"):
        raise ValueError("a numeric identifier must be a number")
    return 1, int(text)  # newer than any alphanumeric identifier


def _wren(match):
    major, minor, patch, pre = match.groups()
    # A release is newer than all of its pre-releases.
    suffix = (1, ()) if pre is None else (0, tuple(map(_wren_identifier, pre.split("."))))
    return int(major), int(minor), int(patch), suffix


def _heron(match):
    epoch, release, kind, number = match.groups()
    parts = [int(part) for part in release.split(".")]
    parts += [0] * (_HERON_RELEASE_LENGTH - len(parts))
    return int(epoch or 0), tuple(parts), _HERON_SUFFIXES[kind], int(number or 0)


# Ranks of the characters between digit runs: "~", the end, letters, ".", "+".
_TILDE, _END, _DOT, _PLUS = 0, 1, 200, 201
_RANKS = {"~": _TILDE, ".": _DOT, "+": _PLUS}
_RUNS = re.compile(r"([^0-9]*)([0-9]*)")


def _crane_part(text: str):
    runs = []
    for other, digits in _RUNS.findall(text):
        if not other and not digits:
            continue
        if len(digits) > 9:
            raise ValueError("a run of digits is too long")
        rank = tuple(_RANKS.get(char, ord(char)) for char in other)
        runs.append((rank + (_END,), int(digits or 0)))
    # A part that has ended compares as an empty run and a zero.
    return tuple(runs) + (((_END,), 0),)


def _crane(match):
    epoch, upstream, revision = match.groups()
    return int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0")


_SYNTAX = {"plain": (_PLAIN, _plain), "wren": (_WREN, _wren),
           "heron": (_HERON, _heron), "crane": (_CRANE, _crane)}


@lru_cache(maxsize=65536)
def parse(ecosystem: str, text: str):
    """The key of `text`; ValueError if it is not a version of `ecosystem`."""
    pattern, key = _SYNTAX[ecosystem]
    match = pattern.fullmatch(text) if len(text) <= MAX_LENGTH else None
    if match is None:
        raise ValueError(f"not a {ecosystem} version")
    return key(match)
