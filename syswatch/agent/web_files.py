#!/usr/bin/env python3
"""Website file watch for SYSWATCH.

Records a fingerprint (SHA-256, size, permissions, owner) of every file under
the web roots, then reports what was added, changed or deleted since the last
check. Standard library only. Read-only: it never writes into the site.

What it can say: which file changed, when it was first seen changed, and
whether the change looks like a server script (a likely web shell).
What it cannot say: which process made the change. That needs kernel audit
logging, which this module does not configure.
"""
import hashlib
import json
import os
import stat
import time

DEFAULT_ROOTS = (
    '/var/www',
    '/usr/share/nginx/html',
    '/srv/www',
    '/var/www/html',
)
MAX_FILES = 20000             # stop after this many files per check (reported as truncated)
MAX_HASH_BYTES = 50 * 1024 * 1024   # larger files are fingerprinted by size and time only
# Server-side code. A new or changed file of these types is a likely web shell.
SCRIPT_EXTENSIONS = ('.php', '.phtml', '.php5', '.jsp', '.jspx', '.asp', '.aspx',
                     '.cgi', '.pl', '.py', '.rb', '.sh')


def _fingerprint(path, st):
    digest = None
    if st.st_size <= MAX_HASH_BYTES:
        h = hashlib.sha256()
        try:
            with open(path, 'rb') as fh:
                for chunk in iter(lambda: fh.read(65536), b''):
                    h.update(chunk)
            digest = h.hexdigest()
        except OSError:
            return None
    return {
        'sha256': digest,
        'size': st.st_size,
        'mode': stat.S_IMODE(st.st_mode),
        'uid': getattr(st, 'st_uid', -1),
    }


def snapshot(roots, max_files=MAX_FILES):
    """Return ({path: fingerprint}, truncated). Symlinks are not followed."""
    files = {}
    truncated = False
    for root in roots:
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
            for name in filenames:
                full = os.path.join(dirpath, name)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if len(files) >= max_files:
                    return files, True
                fp = _fingerprint(full, st)
                if fp is not None:
                    files[full] = fp
    return files, truncated


def diff(old, new):
    """Return a list of changes between two snapshots."""
    changes = []
    for path in sorted(set(old) | set(new)):
        if path not in old:
            changes.append({'change': 'added', 'path': path, 'now': new[path]})
        elif path not in new:
            changes.append({'change': 'deleted', 'path': path, 'was': old[path]})
        elif old[path] != new[path]:
            changes.append({'change': 'changed', 'path': path, 'was': old[path], 'now': new[path]})
    return changes


def is_script(path):
    return path.lower().endswith(SCRIPT_EXTENSIONS)


def describe(change):
    """One plain sentence for the dashboard."""
    what = {'added': 'new file', 'changed': 'changed file', 'deleted': 'deleted file'}[change['change']]
    risk = ' (server script, possible web shell)' if change['change'] != 'deleted' and is_script(change['path']) else ''
    return f"{what} in the website folder{risk}: {change['path']}"


def load_baseline(path):
    try:
        with open(path, encoding='utf-8') as fh:
            data = json.load(fh)
        return data.get('files', {}), data.get('roots', [])
    except (OSError, ValueError):
        return None, []


def save_baseline(path, files, roots):
    tmp = f"{path}.tmp"
    with open(tmp, 'w', encoding='utf-8') as fh:
        json.dump({'roots': list(roots), 'saved': time.time(), 'files': files}, fh)
    os.replace(tmp, path)


def run_cli(argv, state_dir, notifier=None, engine=None):
    """Check the web folders against the saved baseline.

    ``init`` records a new baseline and reports nothing. The default mode
    reports changes since the last run, then saves the new state, so each
    change is reported once. The site folder itself is only read.
    """
    roots = [a for a in argv if a != 'init'] or [r for r in DEFAULT_ROOTS if os.path.isdir(r)]
    baseline_path = os.path.join(state_dir, 'webfiles-baseline.json')
    current, truncated = snapshot(roots)
    if 'init' in argv or not os.path.isfile(baseline_path):
        save_baseline(baseline_path, current, roots)
        print(json.dumps({'mode': 'init', 'roots': roots, 'files': len(current), 'truncated': truncated}))
        return 0
    old, _ = load_baseline(baseline_path)
    changes = diff(old or {}, current)
    alerts = 0
    for ch in changes:
        if engine is not None:
            engine.ingest('web_file_changed', describe(ch))
        if ch['change'] != 'deleted' and is_script(ch['path']):
            if notifier is not None and notifier('website file changed', describe(ch)):
                alerts += 1
    save_baseline(baseline_path, current, roots)
    print(json.dumps({'mode': 'check', 'roots': roots, 'files': len(current),
                      'changes': len(changes), 'alerts': alerts, 'truncated': truncated}))
    return 0


