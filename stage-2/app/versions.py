"""Version syntax and ordering for each ecosystem.

`parse_version` returns a sort key: two versions are the same version exactly
when their keys are equal, and the keys order as the ecosystem orders versions.
"""
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
MAX_VERSION_LENGTH = 64

_NUM = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(r"(%s)\.(%s)\.(%s)" % (_NUM, _NUM, _NUM))
_IDENTS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_WREN = re.compile(r"(%s)\.(%s)\.(%s)(?:-(%s))?(?:\+(%s))?" % (_NUM, _NUM, _NUM, _IDENTS, _IDENTS))
_NUMBER = re.compile(_NUM)
_HERON = re.compile(r"(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?"
                    % (_NUM, _NUM, _NUM, _NUM, _NUM))
_CRANE_PART = re.compile(r"[0-9A-Za-z.+~]+")
_LONG_DIGITS = re.compile(r"[0-9]{10}")

_HERON_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _parse_plain(text):
    match = _PLAIN.fullmatch(text)
    return None if match is None else tuple(int(part) for part in match.groups())


def _parse_wren(text):
    match = _WREN.fullmatch(text)
    if match is None:
        return None
    major, minor, patch, pre, _build = match.groups()
    if pre is None:
        return (int(major), int(minor), int(patch), (1,))
    identifiers = []
    for ident in pre.split("."):
        if ident.isdigit():
            if _NUMBER.fullmatch(ident) is None:
                return None
            identifiers.append((0, int(ident)))
        else:
            identifiers.append((1, ident))
    return (int(major), int(minor), int(patch), (0, tuple(identifiers)))


def _parse_heron(text):
    match = _HERON.fullmatch(text)
    if match is None:
        return None
    epoch, release, pre_kind, pre_num, post_kind, post_num = match.groups()
    numbers = [int(part) for part in release.split(".")]
    numbers += [0] * (5 - len(numbers))
    kind = pre_kind or post_kind
    number = pre_num if pre_kind else post_num
    return (int(epoch or 0), tuple(numbers), _HERON_SUFFIX_RANK[kind], int(number or 0))


_CRANE_PAD = (((1,),), 0)   # what an exhausted run compares as: end of run, number 0


def _crane_char_weight(char):
    if char == "~":
        return (0,)
    if char == ".":
        return (3,)
    if char == "+":
        return (4,)
    return (2, ord(char))


def _crane_runs(part):
    """Alternating (non-digit run, digit run) pairs as a key; trailing zero pairs
    are dropped and one terminating pad is added so shorter keys compare right."""
    pairs = []
    index = 0
    while index < len(part):
        start = index
        while index < len(part) and not part[index].isdigit():
            index += 1
        letters = part[start:index]
        start = index
        while index < len(part) and part[index].isdigit():
            index += 1
        digits = part[start:index]
        pairs.append((tuple(_crane_char_weight(c) for c in letters) + ((1,),),
                      int(digits) if digits else 0))
    while pairs and pairs[-1] == _CRANE_PAD:
        pairs.pop()
    return tuple(pairs) + (_CRANE_PAD,)


def _parse_crane(text):
    epoch, rest = 0, text
    if ":" in text:
        epoch_text, rest = text.split(":", 1)
        if _NUMBER.fullmatch(epoch_text) is None:
            return None
        epoch = int(epoch_text)
    upstream, revision = rest, "0"
    if "-" in rest:
        upstream, revision = rest.rsplit("-", 1)
    for part in (upstream, revision):
        if _CRANE_PART.fullmatch(part) is None or _LONG_DIGITS.search(part):
            return None
    if upstream[0] not in "0123456789":
        return None
    return (epoch, _crane_runs(upstream), _crane_runs(revision))


_PARSERS = {"plain": _parse_plain, "wren": _parse_wren, "heron": _parse_heron,
            "crane": _parse_crane}


def parse_version(ecosystem, text):
    """Sort key of `text` in `ecosystem`, or None when it is not a version there."""
    if not isinstance(text, str) or not 1 <= len(text) <= MAX_VERSION_LENGTH:
        return None
    return _PARSERS[ecosystem](text)


def in_range(key, rng):
    introduced, fixed = rng
    return (introduced is None or key >= introduced) and (fixed is None or key < fixed)


def in_ranges(key, ranges):
    return any(in_range(key, rng) for rng in ranges)
