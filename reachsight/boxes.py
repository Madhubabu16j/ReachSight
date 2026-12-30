"""Exact sets of traffic: unions of non-overlapping 4-D boxes.

Axes: protocol (0 = tcp, 1 = udp), source address, source port, destination port.
Addresses of both families share one integer axis: IPv4 at 0 .. 2**32-1, IPv6 at V6 .. V6 + 2**128-1.
Every interval is closed: (lo, hi) with lo <= hi.
"""
import ipaddress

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
    net = ipaddress.ip_network(text.strip(), strict=False)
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
    """Interval list minus interval list."""
    out = []
    for lo, hi in intervals:
        pieces = [(lo, hi)]
        for clo, chi in cut:
            nxt = []
            for plo, phi in pieces:
                if chi < plo or clo > phi:
                    nxt.append((plo, phi))
                    continue
                if plo < clo:
                    nxt.append((plo, clo - 1))
                if chi < phi:
                    nxt.append((chi + 1, phi))
            pieces = nxt
        out.extend(pieces)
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


class Boxes:
    """An immutable union of disjoint boxes."""

    __slots__ = ("items",)

    def __init__(self, items=()):
        self.items = tuple(items)

    @classmethod
    def product(cls, proto, src, sport, dport):
        """Every combination of the given interval lists."""
        return cls((p + s + sp + dp) for p in proto for s in src for sp in sport for dp in dport)

    def __bool__(self):
        return bool(self.items)

    def __and__(self, other):
        out = []
        for a in self.items:
            for b in other.items:
                c = _inter(a, b)
                if c is not None:
                    out.append(c)
        return Boxes(out)

    def __sub__(self, other):
        cur = list(self.items)
        for b in other.items:
            if not cur:
                break
            nxt = []
            for a in cur:
                nxt.extend(_minus(a, b))
            cur = nxt
        return Boxes(cur)

    def __or__(self, other):
        return Boxes(self.items + (other - self).items)

    def contains(self, proto, src, sport, dport):
        return any(b[0] <= proto <= b[1] and b[2] <= src <= b[3] and b[4] <= sport <= b[5]
                   and b[6] <= dport <= b[7] for b in self.items)

    def axis(self, i):
        """Projection onto one axis (0 proto, 1 src, 2 sport, 3 dport) as merged intervals."""
        return merge([(b[2 * i], b[2 * i + 1]) for b in self.items])

    def size(self):
        n = 0
        for b in self.items:
            n += (b[1] - b[0] + 1) * (b[3] - b[2] + 1) * (b[5] - b[4] + 1) * (b[7] - b[6] + 1)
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
