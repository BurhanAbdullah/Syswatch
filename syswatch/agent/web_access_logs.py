#!/usr/bin/env python3
"""Web server access log reader for SYSWATCH (Nginx and Apache).

Reads the tail of a combined-format access log, flags requests that look
like attacks, and returns signals that name the source IP, the request
path and the status. Standard library only. Read-only: this module never
changes the log, never sends anything, and never blocks a request.

What it can say: "this IP requested this path, and the server answered
this status". What it cannot say: whether the attack succeeded. That needs
process and file evidence from the other SYSWATCH monitors.
"""
import ipaddress
import json
import os
import re
from collections import Counter
from urllib.parse import unquote

# Combined log format used by Nginx and Apache by default:
# 203.0.113.9 - - [21/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 200 512 "ref" "agent"
_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]{3,10}) (?P<path>[^ "]{0,2048})(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?:\S+)(?: "[^"]*" "[^"]*")?'
)

TAIL_BYTES = 512 * 1024          # read at most the last 512 KiB per scan
MAX_LINES = 5000                 # and at most this many lines
AUTH_FAIL_THRESHOLD = 10         # 401/403 answers from one IP before it is flagged

PROBE_PATHS = (
    '/wp-admin', '/wp-login.php', '/xmlrpc.php', '/phpmyadmin', '/.env',
    '/.git/', '/.aws/', '/server-status', '/cgi-bin/', '/admin.php',
)
TRAVERSAL = re.compile(r'(\.\./|\.\.\\|%2e%2e|%252e)', re.IGNORECASE)
INJECTION = re.compile(
    r"(union(\s|%20|\+)+select|'(\s|%20)*or(\s|%20)+1=1|<script|%3cscript|"
    r"\$\{jndi:|/etc/passwd|/bin/(ba)?sh|cmd=|wget(\s|%20)|curl(\s|%20))",
    re.IGNORECASE,
)


def parse_line(line):
    """Return a dict for one combined-format line, or None if it does not match."""
    m = _LINE.match(line.rstrip('\n'))
    if not m:
        return None
    try:
        ipaddress.ip_address(m.group('ip'))
    except ValueError:
        return None
    return {
        'ip': m.group('ip'),
        'method': m.group('method'),
        'path': m.group('path'),
        'status': int(m.group('status')),
    }


def _tail_lines(path):
    """Yield up to MAX_LINES complete lines from the end of the file."""
    size = os.path.getsize(path)
    with open(path, 'rb') as fh:
        start = max(0, size - TAIL_BYTES)
        fh.seek(start)
        data = fh.read()
    if start > 0:
        data = data.split(b'\n', 1)[-1]   # drop the partial first line
    lines = data.decode('utf-8', 'replace').splitlines()
    return lines[-MAX_LINES:]


def classify(entry):
    """Return a list of (signal_type, reason) for one parsed request."""
    path = entry['path']
    decoded = unquote(path)
    found = []
    if TRAVERSAL.search(path) or TRAVERSAL.search(decoded):
        found.append(('web_path_traversal', 'directory traversal attempt'))
    if INJECTION.search(path) or INJECTION.search(decoded):
        found.append(('web_injection_attempt', 'injection-style request'))
    low = decoded.lower()
    if any(low.startswith(p) or p in low for p in PROBE_PATHS):
        found.append(('web_probe', 'probe for a sensitive or default path'))
    return found


def scan(path):
    """Scan a web access log. Returns a list of signal dicts.

    Each dict has: type, ip, path, status, count, reason. ``count`` is how
    many matching requests this IP made in the scanned window.
    """
    if not path or not os.path.isfile(path):
        return []
    by_key = {}
    auth_fail = Counter()
    for line in _tail_lines(path):
        entry = parse_line(line)
        if entry is None:
            continue
        if entry['status'] in (401, 403):
            auth_fail[entry['ip']] += 1
        for sig_type, reason in classify(entry):
            key = (sig_type, entry['ip'], entry['path'][:200])
            if key not in by_key:
                by_key[key] = {
                    'type': sig_type, 'ip': entry['ip'], 'path': entry['path'][:200],
                    'status': entry['status'], 'count': 0, 'reason': reason,
                }
            by_key[key]['count'] += 1
            by_key[key]['status'] = entry['status']
    signals = list(by_key.values())
    for ip, n in auth_fail.items():
        if n >= AUTH_FAIL_THRESHOLD:
            signals.append({
                'type': 'web_auth_failures', 'ip': ip, 'path': '', 'status': 0,
                'count': n, 'reason': 'repeated 401 or 403 answers from one address',
            })
    return signals


def describe(signal):
    """One plain sentence for the dashboard: what, from which IP, where."""
    where = f" on {signal['path']}" if signal.get('path') else ''
    return (f"{signal['reason']} from {signal['ip']}{where}, "
            f"{signal['count']} request(s), last status {signal['status'] or 'n/a'}")


DEFAULT_LOGS = (
    '/var/log/nginx/access.log',
    '/var/log/apache2/access.log',
    '/var/log/httpd/access_log',
)


def ingest_scan(engine, paths, seen):
    """Feed new web signals into a causal engine. Returns how many were ingested.

    ``seen`` is a set the caller keeps between runs. A (type, IP, path) that
    was already reported is not reported again, so a probe that repeats on
    every scan produces one alert, not one per scan.
    """
    added = 0
    for path in paths:
        for sig in scan(path):
            key = (sig['type'], sig['ip'], sig['path'])
            if key in seen:
                continue
            seen.add(key)
            engine.ingest(sig['type'], describe(sig))
            added += 1
    return added


def load_seen(path):
    """Load reported (type, IP, path) keys saved by an earlier run."""
    try:
        with open(path, encoding='utf-8') as fh:
            return {tuple(item) for item in json.load(fh)}
    except (OSError, ValueError):
        return set()


def save_seen(path, seen):
    """Save reported keys atomically so the next run does not repeat them."""
    tmp = f"{path}.tmp"
    with open(tmp, 'w', encoding='utf-8') as fh:
        json.dump(sorted(list(item) for item in seen)[-5000:], fh)
    os.replace(tmp, path)
