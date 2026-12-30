"""Prove it: try a plain TCP connection to the addresses and ports the model says are open.

Safety rules, all enforced here:
- off by default; runs only with --i-own-these on the command line (or the same tick box in the app);
- only addresses that appear in YOUR export, and only ports the model found reachable (TCP only);
- connect, then close at once: no data is sent, nothing is scanned beyond that list;
- at most 2 connections a second and 200 in total; 3 second timeout.
"""
import re
import socket
import time

from . import findings as fnd

LIMIT, RATE, TIMEOUT = 200, 2.0, 3.0
COMMON = [22, 80, 443, 3389, 8080, 8443, 11434, 8265, 8888, 6333, 19530, 5000, 7860, 8000]
WARNING = ("PROVE MODE makes real network connections from this computer to the public addresses in your export.\n"
           "Only run it against addresses you own or are authorised to test. It sends no data: it opens a TCP\n"
           "connection, closes it, and records whether anything answered. Some security teams will still see it.")


def ports_from_text(text):
    if text == "all ports":
        return list(COMMON)
    out = []
    for part in re.findall(r"(\d+)(?:-(\d+))?", text.split(" (+")[0]):
        lo, hi = int(part[0]), int(part[1] or part[0])
        out += list(range(lo, min(hi, lo + 9) + 1))  # a range: its first ten ports
    return out


def plan(topo, regions):
    targets = []
    for f in fnd.build(topo, regions):
        if f.status == "blocked" or "tcp" not in f.protocols:
            continue
        for p in ports_from_text(f.ports):
            t = (f.entry, p, f.target_name)
            if t not in targets:
                targets.append(t)
    return targets[:LIMIT], max(0, len(targets) - LIMIT)


def probe(ip, port, timeout=TIMEOUT):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return "open"
    except ConnectionRefusedError:
        return "refused"
    except (socket.timeout, TimeoutError):
        return "no answer"
    except OSError as e:
        return f"error: {e.strerror or e}"
    finally:
        s.close()


MEANING = {
    "open": "CONFIRMED: something answered from the internet side",
    "refused": "the path is open but nothing listens on this port right now",
    "no answer": "nothing answered: no service, or a gate outside the export (on-premises, provider) drops it",
}


def run(topo, regions, owned, out=print, connect=probe, sleep=time.sleep):
    if not owned:
        raise PermissionError("prove mode needs --i-own-these: only test addresses you own or may test")
    targets, cut = plan(topo, regions)
    out(WARNING)
    out(f"\n{len(targets)} connection(s) to make" + (f" ({cut} more left out: limit {LIMIT})" if cut else "") + ".\n")
    results = []
    for i, (ip, port, name) in enumerate(targets):
        if i:
            sleep(1 / RATE)
        r = connect(ip, port)
        results.append((ip, port, name, r))
        out(f"  {ip}:{port:<6} {name:<30} {r:<10} {MEANING.get(r, '')}")
    return results
