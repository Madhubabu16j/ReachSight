"""Exact sets of traffic: unions of non-overlapping 4-D boxes.

Axes: protocol (0 = tcp, 1 = udp), source address, source port, destination port.
Addresses of both families share one integer axis: IPv4 at 0 .. 2**32-1, IPv6 at V6 .. V6 + 2**128-1.
Every interval is closed: (lo, hi) with lo <= hi.
"""
import ipaddress
from bisect import bisect_left
from functools import lru_cache

V4_MAX = 2**32 - 1
V6 = 2**32
V6_MAX = V6 + 2**128 - 1
ALL_ADDR = ((0, V4_MAX), (V6, V6_MAX))
PROTOS = {"tcp": 0, "udp": 1}
PROTO_NAMES = ("tcp", "udp")
PORTS = (1, 65535)


def addr(text):
    """'10.0.0.4' or '2001:db8::1' -> axis value."""
    if not isinstance(text, str):
        raise ValueError(f"address must be text, not {text!r}")
    ip = ipaddress.ip_address(text.strip())
    return int(ip) if ip.version == 4 else V6 + int(ip)


def addr_text(value):
    return str(ipaddress.IPv4Address(value)) if value <= V4_MAX else str(ipaddress.IPv6Address(value - V6))


def family(value):
    return 4 if value <= V4_MAX else 6


def cidr(text):
    """'10.0.0.0/8' -> ((lo, hi), prefix_len). Host bits are ignored, as clouds do."""
    if not isinstance(text, str):
        raise ValueError(f"CIDR must be text, not {text!r}")
    return _cidr(text.strip())


@lru_cache(maxsize=None)
def _cidr(text):      # a service tag repeats the same thousands of prefixes in every rule that uses it
    net = ipaddress.ip_network(text, strict=False)
    base = 0 if net.version == 4 else V6
    return (base + int(net.network_address), base + int(net.broadcast_address)), net.prefixlen


def cidrs(spec):
    """A CIDR list (or '*') -> sorted, merged list of intervals."""
    if spec == "*":
        return list(ALL_ADDR)
    if isinstance(spec, str):
        spec = [spec]
    out = []
    for item in spec:
        out.extend(ALL_ADDR) if item == "*" else out.append(cidr(item)[0])
    return merge(out)


def ports(spec):
    if spec == "*" or spec is None:
        return [PORTS]
    out = []
    for item in spec:
        lo, hi = (item, item) if isinstance(item, int) else (item[0], item[1])
        if not (1 <= lo <= hi <= 65535):
            raise ValueError(f"bad port range {item!r}")
        out.append((lo, hi))
    return merge(out)


def protos(spec):
    if spec in ("*", None):
        return [(0, 1)]
    names = [spec] if isinstance(spec, str) else spec
    vals = set()
    for n in names:
        if n == "*":
            vals.update((0, 1))
        elif n in PROTOS:
            vals.add(PROTOS[n])
        else:
            raise ValueError(f"bad protocol {n!r}")
    return merge([(v, v) for v in vals])


def merge(intervals):
    out = []
    for lo, hi in sorted(intervals):
        if out and lo <= out[-1][1] + 1:
            if hi > out[-1][1]:
                out[-1] = (out[-1][0], hi)
        else:
            out.append((lo, hi))
    return out


def within(value, intervals):
    return any(lo <= value <= hi for lo, hi in intervals)


def subtract(intervals, cut):
    """Interval list minus interval list, in one pass over both sorted lists (a service tag is thousands of
    intervals, so comparing every interval with every cut is far too slow)."""
    out, cuts, j = [], merge(cut), 0
    for lo, hi in merge(intervals):
        while j < len(cuts) and cuts[j][1] < lo:      # cuts wholly before this interval never matter again
            j += 1
        k = j
        while k < len(cuts) and cuts[k][0] <= hi and lo <= hi:
            clo, chi = cuts[k]
            if clo > lo:
                out.append((lo, clo - 1))
            lo = max(lo, chi + 1)
            k += 1
        if lo <= hi:
            out.append((lo, hi))
    return merge(out)


def _inter(a, b):
    out = []
    for i in range(0, 8, 2):
        lo, hi = max(a[i], b[i]), min(a[i + 1], b[i + 1])
        if lo > hi:
            return None
        out += (lo, hi)
    return tuple(out)


def _minus(a, b):
    """Box a minus box b, as disjoint boxes."""
    if _inter(a, b) is None:
        return [a]
    out, cur = [], list(a)
    for i in range(0, 8, 2):
        if cur[i] < b[i]:
            piece = cur[:]
            piece[i + 1] = b[i] - 1
            out.append(tuple(piece))
            cur[i] = b[i]
        if cur[i + 1] > b[i + 1]:
            piece = cur[:]
            piece[i] = b[i + 1] + 1
            out.append(tuple(piece))
            cur[i + 1] = b[i + 1]
    return out


def clip(intervals, lo, hi):
    """The parts of a sorted, disjoint interval list inside lo..hi (a binary search, not a pass over the list)."""
    k = max(bisect_left(intervals, (lo, lo)) - 1, 0)
    out = []
    while k < len(intervals) and intervals[k][0] <= hi:
        a, b = max(intervals[k][0], lo), min(intervals[k][1], hi)
        if a <= b:
            out.append((a, b))
        k += 1
    return out


def covers(intervals, need):
    """Does a sorted, merged interval list contain every interval of need? Merged lists have no touching pieces, so
    each needed interval must sit inside one piece: a binary search each, not a pass over thousands of ranges."""
    for lo, hi in need:
        k = bisect_left(intervals, (lo, lo))
        if k < len(intervals) and intervals[k][0] <= lo <= hi <= intervals[k][1]:
            continue
        if k and intervals[k - 1][0] <= lo <= hi <= intervals[k - 1][1]:
            continue
        return False
    return True


def _groups(items):
    """Boxes grouped by everything but their source range: {(protocol, ports) as a 6-tuple: merged sources}.

    A service tag such as AzureCloud is thousands of address ranges that all share one rule's protocol and ports.
    Cutting box by box made a real estate take hours; as sorted source lists it is one pass per pair of groups."""
    groups = {}
    for b in items:
        groups.setdefault((b[0], b[1], b[4], b[5], b[6], b[7]), []).append((b[2], b[3]))
    return {k: merge(v) for k, v in groups.items()}


def _k8(k):
    """A group key as a box with a dummy source range, so _inter and _minus work on protocol and ports alone."""
    return k[:2] + (0, 0) + k[2:]


def _k6(b):
    return b[:2] + b[4:]


def _meet(a, b):
    """Two sorted, disjoint interval lists -> their intersection. A short list against a long one (a rule naming a
    few addresses against a service tag) uses binary search; two long ones are walked together once."""
    if len(a) > len(b):
        a, b = b, a
    out = []
    if len(a) * 16 < len(b):
        his = _his(b)
        for lo, hi in a:
            k = bisect_left(his, lo)
            while k < len(b) and b[k][0] <= hi:
                blo, bhi = b[k]
                out.append((lo if lo > blo else blo, hi if hi < bhi else bhi))
                k += 1
        return out
    i = j = 0
    na, nb = len(a), len(b)
    while i < na and j < nb:
        alo, ahi = a[i]
        blo, bhi = b[j]
        lo = alo if alo > blo else blo
        hi = ahi if ahi < bhi else bhi
        if lo <= hi:
            out.append((lo, hi))
        if ahi < bhi:
            i += 1
        else:
            j += 1
    return out


def _his(intervals):
    """The upper ends of a sorted interval list, for binary search (kept per list: the same tag is cut many times)."""
    k = id(intervals)
    got = _HIS.get(k)
    if got is None or got[0] is not intervals:
        if len(_HIS) > 4096:
            _HIS.clear()
        got = _HIS[k] = (intervals, [h for _l, h in intervals])
    return got[1]


_HIS = {}


def _sub_sorted(a, b):
    """Merged interval list minus merged interval list, in one pass and without re-sorting either."""
    out, j, nb = [], 0, len(b)
    for lo, hi in a:
        while j < nb and b[j][1] < lo:
            j += 1
        k = j
        while k < nb and lo <= hi:
            clo, chi = b[k]
            if clo > hi:
                break
            if clo > lo:
                out.append((lo, clo - 1))
            if chi + 1 > lo:
                lo = chi + 1
            k += 1
        if lo <= hi:
            out.append((lo, hi))
    return out


def _add(groups, key, srcs):
    if srcs:
        groups[key] = merge(groups[key] + srcs) if key in groups else srcs


class Boxes:
    """An immutable union of disjoint boxes.

    Kept as {(protocol, source port, destination port) ranges: merged source addresses}: a service tag puts
    thousands of addresses under one rule's protocol and ports, and as one sorted list per group every operation
    is a single pass instead of box against box (which made a real estate take hours)."""

    __slots__ = ("g", "_items")

    def __init__(self, items=()):
        self.g = _groups(items)
        self._items = None

    @classmethod
    def _of(cls, groups):
        b = cls.__new__(cls)
        b.g, b._items = groups, None
        return b

    @property
    def items(self):
        if self._items is None:
            self._items = tuple(k[:2] + s + k[2:] for k, srcs in self.g.items() for s in srcs)
        return self._items

    @classmethod
    def product(cls, proto, src, sport, dport):
        """Every combination of the given interval lists."""
        srcs = merge(src)
        if not srcs:
            return cls._of({})
        out = {}
        for p in proto:
            for sp in sport:
                for dp in dport:
                    _add(out, p + sp + dp, list(srcs))
        return cls._of(out)

    def __bool__(self):
        return bool(self.g)

    def __and__(self, other):
        if not self.g or not other.g:
            return EMPTY
        out = {}
        theirs = list(other.g.items())
        for ka, sa in self.g.items():
            a0, a1, a2, a3, a4, a5 = ka
            for kb, sb in theirs:
                # quick test first: most pairs share no port at all (a rule names a few ports)
                if kb[4] > a5 or a4 > kb[5] or kb[0] > a1 or a0 > kb[1] or kb[2] > a3 or a2 > kb[3]:
                    continue
                both = _meet(sa, sb)
                if both:
                    _add(out, (max(a0, kb[0]), min(a1, kb[1]), max(a2, kb[2]), min(a3, kb[3]), max(a4, kb[4]),
                               min(a5, kb[5])), both)
        return Boxes._of(out)

    def __sub__(self, other):
        if not self.g or not other.g:
            return self
        cur = list(self.g.items())
        for kb, sb in other.g.items():
            b0, b1, b2, b3, b4, b5 = kb
            nxt = []
            for item in cur:
                ka = item[0]
                if b4 > ka[5] or ka[4] > b5 or b0 > ka[1] or ka[0] > b1 or b2 > ka[3] or ka[2] > b3:
                    nxt.append(item)          # no shared protocol or port: untouched
                    continue
                sa = item[1]
                c = _inter(_k8(ka), _k8(kb))
                left = _sub_sorted(sa, sb)
                if len(left) == len(sa) and left == sa:
                    nxt.append(item)
                    continue
                nxt += [(_k6(p), sa) for p in _minus(_k8(ka), _k8(kb))]   # other protocols / ports: all sources
                if left:
                    nxt.append((_k6(c), left))                           # same protocol and ports: what is left
            cur = nxt
            if not cur:
                break
        out = {}
        for k, srcs in cur:
            _add(out, k, srcs)
        return Boxes._of(out)

    def __or__(self, other):
        out = dict(self.g)
        for k, srcs in (other - self).g.items():
            _add(out, k, srcs)
        return Boxes._of(out)

    @staticmethod
    def join(parts):
        """Union of sets already known not to overlap (pieces cut from one another): no subtraction needed, one
        pass. Adding them one at a time with | compared each against everything before it, which hung a real
        estate on a single server."""
        out = {}
        for b in parts:
            for k, srcs in b.g.items():
                out.setdefault(k, []).extend(srcs)
        return Boxes._of({k: merge(v) for k, v in out.items()}) if out else EMPTY

    def contains(self, proto, src, sport, dport):
        return any(k[0] <= proto <= k[1] and k[2] <= sport <= k[3] and k[4] <= dport <= k[5] and clip(srcs, src, src)
                   for k, srcs in self.g.items())

    def axis(self, i):
        """Projection onto one axis (0 proto, 1 src, 2 sport, 3 dport) as merged intervals."""
        if i == 1:
            return merge([s for srcs in self.g.values() for s in srcs])
        j = {0: 0, 2: 2, 3: 4}[i]
        return merge([(k[j], k[j + 1]) for k in self.g])

    def size(self):
        n = 0
        for k, srcs in self.g.items():
            n += (k[1] - k[0] + 1) * (k[3] - k[2] + 1) * (k[5] - k[4] + 1) * sum(hi - lo + 1 for lo, hi in srcs)
        return n


EMPTY = Boxes()


def to_cidrs(intervals):
    """Merged axis intervals -> CIDR strings (IPv4 and IPv6)."""
    out = []
    for lo, hi in merge(intervals):
        for a, b in ((lo, min(hi, V4_MAX)), (max(lo, V6), hi)):
            if a > b:
                continue
            if a <= V4_MAX:
                nets = ipaddress.summarize_address_range(ipaddress.IPv4Address(a), ipaddress.IPv4Address(b))
            else:
                nets = ipaddress.summarize_address_range(ipaddress.IPv6Address(a - V6), ipaddress.IPv6Address(b - V6))
            out += [str(n) for n in nets]
    return out
