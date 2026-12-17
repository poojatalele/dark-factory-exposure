"""Independent reference parsers/comparators for the four ecosystems, written from the spec text."""
import re, functools
N = r"(?:0|[1-9][0-9]{0,8})"
ID = r"[0-9A-Za-z-]+"
WREN = re.compile(r"\A(%s)\.(%s)\.(%s)(?:-(%s(?:\.%s)*))?(?:\+(%s(?:\.%s)*))?\Z" % (N, N, N, ID, ID, ID, ID))
HERON = re.compile(r"\A(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?\Z" % (N, N, N, N, N))
CRANE_PART = re.compile(r"\A[0-9A-Za-z.+~]+\Z")
PLAIN = re.compile(r"\A(%s)\.(%s)\.(%s)\Z" % (N, N, N))

def parse(eco, s):
    """returns comparable key or None if invalid"""
    if not isinstance(s, str) or len(s) > 64: return None
    if eco == "plain":
        m = PLAIN.match(s); return tuple(int(x) for x in m.groups()) if m else None
    if eco == "wren":
        m = WREN.match(s)
        if not m: return None
        pre = m.group(4)
        ids = ()
        if pre is not None:
            out = []
            for i in pre.split("."):
                if i.isdigit():
                    if not re.fullmatch(N, i): return None
                    out.append((0, int(i), ""))
                else: out.append((1, 0, i))
            ids = tuple(out)
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 1 if pre is None else 0, ids)
    if eco == "heron":
        m = HERON.match(s)
        if not m: return None
        rel = [int(x) for x in m.group(2).split(".")]
        rel = tuple(rel + [0] * (5 - len(rel)))
        if m.group(3): suf = ({"a": 1, "b": 2, "rc": 3}[m.group(3)], int(m.group(4)))
        elif m.group(5): suf = ({"dev": 0, "post": 5}[m.group(5)], int(m.group(6)))
        else: suf = (4, 0)
        return (int(m.group(1) or 0), rel, suf)
    if eco == "crane":
        epoch = 0; rest = s
        if ":" in s:
            e, rest = s.split(":", 1)
            if not re.fullmatch(N, e): return None
            epoch = int(e)
        rev = "0"; up = rest
        if "-" in rest:
            up, rev = rest.rsplit("-", 1)
        if not up or not rev or not up[0].isdigit(): return None
        if not CRANE_PART.match(up) or not CRANE_PART.match(rev): return None
        for part in (up, rev):
            for run in re.findall(r"[0-9]+", part):
                if len(run) > 9: return None
        return (epoch, crane_key(up), crane_key(rev))
    return None

def crane_key(part):
    runs = re.findall(r"[^0-9]*|[0-9]+", part)
    # alternate: nondigit(maybe empty), digit(maybe empty)
    toks = re.findall(r"([^0-9]*)([0-9]*)", part)
    out = []
    for nd, d in toks:
        if nd == "" and d == "" : continue
        w = []
        for c in nd:
            w.append(0 if c == "~" else 1000 if c == "." else 1001 if c == "+" else 2 + ord(c))
        w.append(1)
        out.append((tuple(w), int(d) if d else 0))
    out.append(((1,), 0))  # sentinel: padding
    return crane_pad(out)

def crane_pad(out):
    # keep trailing pad so shorter keys behave as followed by empty runs
    return tuple(out) + (((1,), 0),) * 40
