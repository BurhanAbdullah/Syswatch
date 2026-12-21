#!/usr/bin/env python3
"""SYSWATCH causal correlation engine.

Correlates normalized security signals into MITRE ATT&CK-style behavioural
chains inside a sliding time window and persists the bounded event history.

Hardening (audit findings SW-2026-003/004):

* State is written atomically (temp file + fsync + os.replace) under an
  inter-process lock, so the CLI signal bridge and the running service can
  no longer corrupt or overwrite each other's evidence.
* The running service re-reads state written by another process, so
  ``syswatch signal`` is visible on the dashboard without a restart.
* A corrupt state file is quarantined (renamed, never silently discarded).
* Signal types are validated, details are length-bounded and stripped of
  control characters to prevent log/terminal injection.
* Optional authenticated encryption at rest via an injected codec
  (``syswatch.security``). An encrypted state file is never read or
  overwritten without a working codec: there is no plaintext fallback.

The runtime remains standard-library only; encryption is opt-in.
"""
import json
import os
import re
import tempfile
import time
from collections import deque
from contextlib import contextmanager
from pathlib import Path

RULES = {
    'reverse_shell': ['new_port', 'reverse_shell'],
    'persistence': ['reverse_shell', 'file_write_tmp', 'cron_change'],
    'privilege_escalation': ['reverse_shell', 'new_suid'],
    'credential_access': ['honeypot_access', 'outbound_c2'],
    'ransomware': ['mass_file_write', 'outbound_c2'],
    'cryptominer': ['outbound_c2', 'high_cpu_alien'],
    'bruteforce': ['ssh_failure', 'new_port'],
}
STAGE = {'reverse_shell': 'Command & Control', 'persistence': 'Persistence', 'privilege_escalation': 'Privilege Escalation',
         'credential_access': 'Credential Access', 'ransomware': 'Impact', 'cryptominer': 'Execution', 'bruteforce': 'Initial Access'}
WEIGHT = {'new_port': .30, 'reverse_shell': .90, 'file_write_tmp': .40, 'cron_change': .60, 'new_suid': .80, 'honeypot_access': .99,
          'outbound_c2': .70, 'mass_file_write': .85, 'high_cpu_alien': .50, 'ssh_failure': .30,
          'web_canary_hit': .90, 'web_injection_attempt': .60, 'web_path_traversal': .60,
          'web_auth_failures': .50, 'web_probe': .25, 'web_file_changed': .60}
CRITICAL_TYPES = ('reverse_shell', 'new_suid', 'honeypot_access', 'mass_file_write', 'web_canary_hit')

SIGNAL_TYPE_RE = re.compile(r'^[a-z0-9_]{1,64}$')
MAX_DETAIL_CHARS = 512
MAX_EVENTS = 500
MAX_STATE_BYTES = 4 * 1024 * 1024
ENCRYPTED_MAGIC = b'SWE1'
_CONTROL_RE = re.compile(r'[\x00-\x1f\x7f-\x9f  ]')


def normalize_signal_type(value):
    if not isinstance(value, str):
        raise ValueError('signal type must be a string')
    value = value.strip().lower().replace('-', '_')
    if not SIGNAL_TYPE_RE.fullmatch(value):
        raise ValueError('signal type must match [a-z0-9_]{1,64}')
    return value


def sanitize_detail(value):
    text = '' if value is None else str(value)
    text = _CONTROL_RE.sub(' ', text)
    return text[:MAX_DETAIL_CHARS]


def _bounded_int(value, low, high):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0
    return number if low <= number <= high else 0


def _valid_event(event):
    return (isinstance(event, dict) and isinstance(event.get('ts'), (int, float))
            and isinstance(event.get('type'), str) and SIGNAL_TYPE_RE.fullmatch(event['type']) is not None)


@contextmanager
def _file_lock(path):
    """Exclusive inter-process lock on a sidecar file (best effort per OS)."""
    lock_path = Path(str(path) + '.lock')
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        try:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
            unlock = lambda: fcntl.flock(fd, fcntl.LOCK_UN)
        except ImportError:  # Windows
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            for _ in range(200):
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.01)
            else:
                raise TimeoutError('could not lock agent state')
            unlock = lambda: (os.lseek(fd, 0, os.SEEK_SET), msvcrt.locking(fd, msvcrt.LK_UNLCK, 1))
        try:
            yield
        finally:
            unlock()
    finally:
        os.close(fd)


def _default_codec():
    """Return an encryption codec when SYSWATCH_STATE_ENCRYPTION is enabled.

    Fails closed: if encryption is requested but unavailable, raise rather
    than silently persisting plaintext.
    """
    mode = os.environ.get('SYSWATCH_STATE_ENCRYPTION', '').strip().lower()
    if mode in ('', '0', 'off', 'none', 'false'):
        return None
    import sys
    root = Path(__file__).resolve().parents[2]
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from syswatch.security.state_codec import codec_from_environment
    return codec_from_environment(context=b'syswatch/agent-state/v1')


class StateDecryptionError(RuntimeError):
    """Encrypted state exists but cannot be authenticated/decrypted."""


def _ephemeral_requested(explicit):
    if explicit is not None:
        return bool(explicit)
    return os.environ.get('SYSWATCH_STATE_EPHEMERAL', '').strip().lower() in ('1', 'on', 'true', 'yes')


class Engine:
    def __init__(self, state=None, window=120, codec=None, ephemeral=None):
        default_state = Path(os.environ.get('SYSWATCH_STATE_DIR', Path(__file__).resolve().parents[2] / 'runtime')) / 'agent_state.json'
        self.window = window
        self.state = Path(state or default_state)
        # Ephemeral mode (SYSWATCH_STATE_EPHEMERAL=1): keep events in memory only and
        # never read, create, or write any file on disk. Evidence does not survive a
        # restart, but nothing is persisted. See docs/security/PRIVACY.md.
        self.ephemeral = _ephemeral_requested(ephemeral)
        self.events = deque(maxlen=MAX_EVENTS)
        self.chains = {}
        self.recovered = None
        self._seen = None
        if self.ephemeral:
            self.codec = None
            self.evaluate()
            return
        self.state.parent.mkdir(parents=True, exist_ok=True)
        self.codec = codec if codec is not None else _default_codec()
        with _file_lock(self.state):
            self._load_locked()
        self.evaluate()

    # -- persistence -------------------------------------------------
    def _fingerprint(self):
        try:
            st = self.state.stat()
        except FileNotFoundError:
            return None
        return (st.st_ino, st.st_size, st.st_mtime_ns)

    def _quarantine(self, reason):
        target = self.state.with_name(f'{self.state.name}.corrupt-{int(time.time())}')
        try:
            os.replace(self.state, target)
        except OSError:
            target = None
        self.recovered = {'reason': reason, 'quarantined_to': str(target) if target else None, 'ts': time.time()}

    def _load_locked(self):
        fp = self._fingerprint()
        if fp is None:
            self._seen = None
            return
        if self.state.is_symlink():
            raise ValueError('agent state path must not be a symlink')
        if fp[1] > MAX_STATE_BYTES:
            self._quarantine('state file exceeds bounded size')
            self._seen = None
            return
        raw = self.state.read_bytes()
        if raw.startswith(ENCRYPTED_MAGIC):
            if self.codec is None:
                raise StateDecryptionError('agent state is encrypted but no encryption codec is configured')
            try:
                raw = self.codec.decode(raw)
            except Exception as exc:  # authentication failure: fail closed, never overwrite
                raise StateDecryptionError(f'agent state failed authenticated decryption: {type(exc).__name__}') from None
        try:
            data = json.loads(raw.decode('utf-8'))
            if not isinstance(data, dict):
                raise ValueError('state root must be an object')
        except (ValueError, UnicodeDecodeError) as exc:
            self._quarantine(f'unparseable state: {type(exc).__name__}')
            self._seen = None
            return
        events = [e for e in data.get('events', []) if _valid_event(e)]
        self.events = deque(events[-MAX_EVENTS:], maxlen=MAX_EVENTS)
        self._seen = self._fingerprint()

    def load(self):
        if self.ephemeral:
            return
        with _file_lock(self.state):
            self._load_locked()

    def _refresh_if_changed(self):
        """Pick up state written by another process (e.g. the CLI)."""
        if self.ephemeral:
            return
        if self._fingerprint() != self._seen:
            with _file_lock(self.state):
                if self._fingerprint() != self._seen:
                    self._load_locked()

    def _save_locked(self):
        payload = json.dumps({'events': list(self.events), 'chains': self.chains}, indent=2).encode('utf-8')
        if self.codec is not None:
            payload = self.codec.encode(payload)
        fd, tmp = tempfile.mkstemp(prefix='.agent_state-', dir=str(self.state.parent))
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, self.state)
        except BaseException:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise
        self._seen = self._fingerprint()

    def save(self):
        if self.ephemeral:
            return
        with _file_lock(self.state):
            self._save_locked()

    # -- correlation ---------------------------------------------------
    def ingest(self, t, detail='', pid=0, port=0):
        signal_type = normalize_signal_type(t)
        e = {'ts': time.time(), 'type': signal_type, 'detail': sanitize_detail(detail),
             'pid': _bounded_int(pid, 0, 2**31 - 1), 'port': _bounded_int(port, 0, 65535),
             'severity': 'CRITICAL' if signal_type in CRITICAL_TYPES else 'HIGH',
             'confidence': WEIGHT.get(signal_type, .3)}
        if self.ephemeral:
            self.events.append(e)
            self.evaluate()
            return e
        with _file_lock(self.state):
            if self._fingerprint() != self._seen:
                self._load_locked()  # merge with events written by other processes
            self.events.append(e)
            self.evaluate()
            self._save_locked()
        return e

    def evaluate(self):
        now = time.time()
        recent = [e for e in self.events if e['ts'] >= now - self.window]
        present = {e['type'] for e in recent}
        active = {}
        for name, req in RULES.items():
            if set(req) <= present:
                matched = [e for e in recent if e['type'] in req]
                conf = min(.99, sum(WEIGHT.get(e['type'], .3) for e in matched) / len(matched) + .2)
                active[name] = {'name': name.replace('_', ' ').title(), 'stage': STAGE[name], 'confidence': round(conf, 3),
                                'tactic': 'MITRE ATT&CK mapped behavioral chain', 'signals': matched,
                                'last_seen': max(e['ts'] for e in matched)}
        self.chains = active

    def summary(self):
        self._refresh_if_changed()
        self.evaluate()
        active = list(self.chains.values())
        conf = max([c['confidence'] for c in active], default=0)
        score = min(100, int(conf * 100))
        level = 'CRITICAL' if score >= 85 else 'HIGH' if score >= 65 else 'MEDIUM' if score >= 30 else 'LOW'
        result = {'score': score, 'confidence': conf, 'level': level, 'chains': active, 'events': list(self.events)[-100:]}
        if self.recovered:
            result['state_recovery'] = self.recovered
        return result


engine = Engine()


def feed_signal(signal_type, detail='', pid=0, port=0):
    return engine.ingest(signal_type, detail, pid, port)


def summary():
    return engine.summary()


if __name__ == '__main__':
    print(json.dumps(engine.summary(), indent=2))
