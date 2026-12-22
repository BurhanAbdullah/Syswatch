#!/usr/bin/env python3
import json, os, shutil, subprocess, time, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / 'web'


def app_version():
    """Resolve the running build's version from the bundled VERSION file.

    Installed builds ship a VERSION file written at build time; a source
    checkout has none, so it reports a development build. Read-only.
    """
    candidates = []
    env_file = os.environ.get('SYSWATCH_VERSION_FILE')
    if env_file:
        candidates.append(Path(env_file))
    meipass = getattr(sys, '_MEIPASS', None)
    if meipass:
        candidates.append(Path(meipass) / 'VERSION')
    candidates.append(ROOT / 'VERSION')
    for path in candidates:
        try:
            text = path.read_text(encoding='utf-8').strip()
            if text:
                return text
        except OSError:
            continue
    env_version = os.environ.get('SYSWATCH_VERSION')
    return env_version.strip() if env_version else 'development build'
sys.path.insert(0, str(ROOT / 'syswatch'))
try:
    import cleanup as temp_cleanup
except Exception:
    temp_cleanup = None
AGENT = ROOT / 'syswatch' / 'agent'
sys.path.insert(0, str(AGENT))
try:
    from causal_engine import summary as agent_summary
except Exception as _agent_exc:
    # Fail closed and visibly (e.g. encrypted state without a working key): never
    # fall back to an empty plaintext state that would overwrite evidence.
    _agent_error = f'agent state unavailable: {type(_agent_exc).__name__}'
    agent_summary = lambda: {'score': 0, 'confidence': 0, 'level': 'UNKNOWN', 'chains': [], 'events': [],
                             'error': _agent_error}
try:
    from behavioral_baseline import observe as baseline_observe
except Exception:
    baseline_observe = lambda m: {'ready': False, 'samples': 0, 'status': 'UNAVAILABLE'}
try:
    from network_intelligence import collect as network_intelligence
except Exception:
    network_intelligence = lambda: {'source': 'unavailable', 'reputation_provider': 'none', 'dns': {'nameservers': []}, 'connections': [], 'summary': {'connections': 0, 'public_unassessed': 0, 'local_or_special': 0}}
try:
    from filesystem_behavior import collect as filesystem_collect
except Exception:
    filesystem_collect = lambda **kwargs: {'status': 'UNAVAILABLE', 'files_observed': 0, 'events': {'created': [], 'deleted': [], 'modified': [], 'created_count': 0, 'deleted_count': 0, 'modified_count': 0}}
try:
    from prediction_engine import predict as prediction_predict
except Exception:
    prediction_predict = lambda: {'status': 'UNAVAILABLE', 'source': 'local_behavior_baseline', 'samples': 0, 'horizon_steps': 0, 'forecasts': {}, 'actions_taken': False, 'security_verdict': 'NONE'}
try:
    from anomaly_model import analyze as anomaly_analyze
except Exception:
    anomaly_analyze = None
try:
    from policy_engine import evaluate as policy_evaluate
except Exception:
    policy_evaluate = None

sys.path.insert(0, str(ROOT / 'syswatch' / 'integrity'))
sys.path.insert(0, str(ROOT / 'syswatch' / 'licensing'))
try:
    import verify as integrity_verify
except Exception:
    integrity_verify = None
try:
    import license as license_mod
except Exception:
    license_mod = None

HOST = os.environ.get('SYSWATCH_HOST', '127.0.0.1')
try:
    PORT = int(os.environ.get('SYSWATCH_PORT', '8080'))
except ValueError:
    PORT = -1
LOOPBACK_HOSTS = {'127.0.0.1', 'localhost', '[::1]'}
MAX_POST_BODY_BYTES = 64 * 1024  # POST endpoints take no body; refuse larger uploads (defence-in-depth)


def validate_bind(host, port):
    """Refuse any non-loopback listener (audit finding SW-2026-002).

    The management API has no authentication and no TLS. Binding it to a
    routable address would expose process, network and evidence data and
    the scan endpoint to the network: the Host-header check is not an
    access control against a remote client, which controls that header.
    Remote management is therefore unsupported and fails closed.
    """
    import ipaddress
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise SystemExit('SYSWATCH: SYSWATCH_PORT must be an integer between 1 and 65535')
    value = (host or '').strip().strip('[]').lower()
    if value == 'localhost':
        return
    try:
        if ipaddress.ip_address(value).is_loopback:
            return
    except ValueError:
        pass
    raise SystemExit(
        f'SYSWATCH: refusing to bind the unauthenticated management API to non-loopback address {host!r}. '
        'Remote access is not supported; use an authenticated, encrypted tunnel (for example SSH port forwarding).'
    )


def host_is_local(value):
    if not value:
        return False
    value = value.strip().lower()
    host = value.split(']')[0] + ']' if value.startswith('[') else value.split(':', 1)[0]
    return host in LOOPBACK_HOSTS


def origin_is_local(value):
    if not value:
        return True
    try:
        u = urlparse(value)
        return u.scheme in ('http', 'https') and (u.hostname or '').lower() in ('127.0.0.1', 'localhost', '::1')
    except Exception:
        return False


def cmd(args, timeout=2):
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL, timeout=timeout).strip()
    except Exception:
        return ''


def cpu_percent():
    def read():
        with open('/proc/stat') as f:
            v = list(map(int, f.readline().split()[1:8]))
            return sum(v), v[3]
    a = read()
    time.sleep(0.08)
    b = read()
    total = b[0] - a[0]
    idle = b[1] - a[1]
    return round((1 - idle / total) * 100, 1) if total else 0


def memory_percent():
    total = available = 0
    with open('/proc/meminfo') as f:
        for line in f:
            k, v, *_ = line.split()
            if k == 'MemTotal:':
                total = int(v)
            elif k == 'MemAvailable:':
                available = int(v)
    return round((1 - available / total) * 100, 1) if total else 0


def ports():
    try:
        return subprocess.check_output(['ss', '-H', '-lntup'], text=True, stderr=subprocess.DEVNULL, timeout=2).splitlines()[:100]
    except Exception:
        return []


def network_interfaces():
    result = []
    base = Path('/sys/class/net')
    for p in sorted(base.iterdir() if base.exists() else []):
        name = p.name
        state = (p / 'operstate').read_text().strip() if (p / 'operstate').exists() else 'unknown'
        mac = (p / 'address').read_text().strip() if (p / 'address').exists() else ''
        rx = tx = 0
        try:
            rx = int((p / 'statistics/rx_bytes').read_text())
            tx = int((p / 'statistics/tx_bytes').read_text())
        except Exception:
            pass
        result.append({'name': name, 'state': state, 'mac': mac, 'rx_bytes': rx, 'tx_bytes': tx, 'wireless': (p / 'wireless').exists()})
    return result


def wifi_security():
    wireless = [x for x in network_interfaces() if x['wireless']]
    if not wireless:
        return {'available': False, 'status': 'NOT_PRESENT'}
    iface = wireless[0]['name']
    link = cmd(['iw', 'dev', iface, 'link'])
    ssid = signal = security = ''
    for line in link.splitlines():
        s = line.strip()
        if s.startswith('SSID:'):
            ssid = s.split(':', 1)[1].strip()
        elif 'signal:' in s:
            signal = s.split('signal:', 1)[1].strip().split()[0]
    nm = cmd(['nmcli', '-t', '-f', 'IN-USE,SSID,SECURITY,SIGNAL', 'dev', 'wifi'])
    for row in nm.splitlines():
        if row.startswith('*:'):
            parts = row.split(':')
            if len(parts) >= 4:
                ssid = ssid or parts[1]
                security = parts[2]
                signal = signal or parts[3]
                break
    if not security:
        security = 'UNKNOWN'
    status = 'GOOD' if security not in ('', '--', 'NONE', 'OPEN', 'UNKNOWN') else ('OPEN' if security in ('NONE', 'OPEN') else 'UNKNOWN')
    return {'available': True, 'interface': iface, 'ssid': ssid or 'unknown', 'signal': signal, 'security': security, 'status': status}


def firewall_health():
    ufw = cmd(['ufw', 'status'])
    if ufw:
        active = 'Status: active' in ufw
        return {'backend': 'ufw', 'status': 'ACTIVE' if active else 'INACTIVE', 'detail': ufw.splitlines()[0] if ufw.splitlines() else ''}
    fw = cmd(['firewall-cmd', '--state'])
    if fw:
        return {'backend': 'firewalld', 'status': 'ACTIVE' if fw == 'running' else 'INACTIVE', 'detail': fw}
    nft = cmd(['nft', 'list', 'ruleset'])
    if nft:
        return {'backend': 'nftables', 'status': 'CONFIGURED', 'detail': 'ruleset present'}
    return {'backend': 'unknown', 'status': 'NOT_DETECTED', 'detail': 'No supported firewall command reported an active ruleset'}


def ssh_health():
    path = Path('/etc/ssh/sshd_config')
    if not path.exists():
        return {'available': False, 'status': 'NOT_PRESENT'}
    values = {}
    try:
        for line in path.read_text(errors='ignore').splitlines():
            line = line.strip()
            if line and not line.startswith('#'):
                parts = line.split(None, 1)
                if len(parts) == 2:
                    values[parts[0].lower()] = parts[1]
    except OSError:
        return {'available': True, 'status': 'UNKNOWN'}
    root = values.get('permitrootlogin', 'default')
    password = values.get('passwordauthentication', 'default')
    risk = root.lower() in ('yes', 'without-password', 'prohibit-password') and password.lower() == 'yes'
    return {'available': True, 'status': 'REVIEW' if risk else 'OK', 'permit_root_login': root, 'password_authentication': password}


def load_metrics():
    try:
        one, five, fifteen = os.getloadavg()
        return {'1m': round(one, 2), '5m': round(five, 2), '15m': round(fifteen, 2)}
    except OSError:
        return {'1m': 0, '5m': 0, '15m': 0}


def _proc_status(pid):
    values = {}
    try:
        for line in (Path('/proc') / str(pid) / 'status').read_text(errors='ignore').splitlines():
            if ':' in line:
                k, v = line.split(':', 1)
                values[k] = v.strip()
    except OSError:
        return values
    return values


def process_lineage(limit=250):
    """Return a bounded, read-only process tree without exposing command lines."""
    result = []
    proc = Path('/proc')
    for p in proc.iterdir() if proc.exists() else []:
        if not p.name.isdigit():
            continue
        pid = int(p.name)
        status = _proc_status(pid)
        if not status:
            continue
        try:
            stat = (p / 'stat').read_text(errors='ignore')
            close = stat.rfind(')')
            fields = stat[close + 2:].split() if close >= 0 else []
            ppid = int(fields[1]) if len(fields) > 1 else 0
            state = fields[0] if fields else '?'
        except (OSError, ValueError):
            continue
        try:
            exe = os.readlink(p / 'exe')
        except OSError:
            exe = status.get('Name', 'unknown')
        uid = status.get('Uid', '0').split()[0]
        user = cmd(['getent', 'passwd', uid], timeout=0.5).split(':', 1)[0] or uid
        try:
            start_ticks = int(fields[19]) if len(fields) > 19 else 0
            hz = os.sysconf(os.sysconf_names['SC_CLK_TCK'])
            stat_text = Path('/proc/stat').read_text(errors='ignore')
            boot = float(stat_text.split('btime ', 1)[1].splitlines()[0]) if 'btime ' in stat_text else time.time()
            start_time = round(boot + start_ticks / hz, 3)
        except Exception:
            start_time = 0
        result.append({'pid': pid, 'ppid': ppid, 'state': state, 'name': status.get('Name', 'unknown'), 'exe': exe, 'user': user, 'start_time': start_time})
        if len(result) >= limit:
            break
    result.sort(key=lambda x: (x['ppid'], x['pid']))
    return result


def filesystem_behavior():
    roots_env = os.environ.get('SYSWATCH_FS_ROOTS', '')
    roots = tuple(x for x in (v.strip() for v in roots_env.split(',')) if x) or ('/tmp', '/var/tmp')  # nosec B108
    state_dir = Path(os.environ.get('SYSWATCH_STATE_DIR', str(Path.home() / '.local' / 'state' / 'syswatch')))
    state_path = state_dir / 'filesystem-baseline.json'
    try:
        max_files = min(max(int(os.environ.get('SYSWATCH_FS_MAX_FILES', '1000')), 1), 5000)
        max_depth = min(max(int(os.environ.get('SYSWATCH_FS_MAX_DEPTH', '2')), 0), 8)
    except ValueError:
        max_files, max_depth = 1000, 2
    return filesystem_collect(roots=roots, state_path=state_path, max_files=max_files, max_depth=max_depth)


def metrics():
    d = shutil.disk_usage('/')
    interfaces = network_interfaces()
    return {
        'cpu': cpu_percent(),
        'memory': memory_percent(),
        'disk': round(d.used / d.total * 100, 1),
        'disk_free_gb': round(d.free / 1024**3, 2),
        'processes': sum(1 for p in Path('/proc').iterdir() if p.name.isdigit()),
        'ports': ports(),
        'hostname': os.uname().nodename,
        'platform': os.uname().sysname + ' ' + os.uname().release,
        'kernel': os.uname().release,
        'uptime_seconds': round(float(Path('/proc/uptime').read_text().split()[0])) if Path('/proc/uptime').exists() else 0,
        'load': load_metrics(),
        'interfaces': interfaces,
        'wifi': wifi_security(),
        'firewall': firewall_health(),
        'ssh': ssh_health(),
        'timestamp': int(time.time()),
    }


def policy_evidence():
    """Evaluate bounded local evidence without triggering stateful collectors."""
    if policy_evaluate is None:
        return {'status': 'UNAVAILABLE', 'source': 'local_evidence', 'evidence_count': 0, 'decisions': [], 'actions_taken': False, 'security_verdict': 'NONE'}
    evidence = []
    summary = agent_summary()
    try:
        from causal_engine import WEIGHT as causal_signal_weights
    except Exception:
        causal_signal_weights = {}
    for event in (summary.get('events') or [])[-256:]:
        if not isinstance(event, dict):
            continue
        signal_type = event.get('type')
        confidence = event.get('confidence')
        if not isinstance(confidence, (int, float)):
            confidence = causal_signal_weights.get(signal_type, 0.3)
        evidence.append({
            'type': signal_type,
            'severity': event.get('severity', 'INFO'),
            'confidence': max(0.0, min(1.0, float(confidence))),
            'source': 'causal_engine',
        })
    network = network_intelligence()
    for connection in (network.get('connections') or [])[:128]:
        if isinstance(connection, dict):
            evidence.append({'type': 'network_connection_observed', 'severity': 'INFO', 'confidence': 1.0, 'source': 'network_intelligence'})
    return policy_evaluate(evidence[:256])


API_TOKEN_MIN_CHARS = 32
_api_token_cache = {}


def load_api_token(path):
    """Read an API bearer token file. Fails closed on weak, unsafe or unreadable files."""
    import stat as _stat
    token_path = Path(path)
    if token_path.is_symlink():
        raise ValueError('API token file must not be a symlink')
    st = token_path.stat()
    if os.name != 'nt' and st.st_mode & 0o037:
        raise ValueError('API token file must not be writable by group or accessible to other users')
    if not _stat.S_ISREG(st.st_mode) or st.st_size > 4096:
        raise ValueError('API token file must be a small regular file')
    token = token_path.read_text(encoding='utf-8').strip()
    if len(token) < API_TOKEN_MIN_CHARS or any(c.isspace() for c in token):
        raise ValueError(f'API token must be at least {API_TOKEN_MIN_CHARS} non-whitespace characters')
    return token


def api_token():
    """Configured token, None when authentication is off. Raises if configured but invalid."""
    path = os.environ.get('SYSWATCH_API_TOKEN_FILE', '').strip()
    if not path:
        return None
    if path not in _api_token_cache:
        _api_token_cache[path] = load_api_token(path)
    return _api_token_cache[path]


def validate_auth():
    """Startup check: a configured but broken token file stops the service (fail closed)."""
    try:
        token = api_token()
    except (OSError, ValueError) as exc:
        raise SystemExit(f'SYSWATCH: SYSWATCH_API_TOKEN_FILE is unusable: {exc}')
    if token:
        print('[SYSWATCH] API token authentication enabled for /api/* (health check excluded)')


def crypto_status():
    """Read-only cryptography status: provider, algorithms, key ids. Never key material."""
    try:
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        from syswatch.security import provider_status
    except Exception:
        return {'provider': {'available': False}, 'state_encryption': 'UNAVAILABLE'}
    ephemeral = os.environ.get('SYSWATCH_STATE_EPHEMERAL', '').strip().lower() in ('1', 'on', 'true', 'yes')
    result = {'provider': provider_status(),
              'state_encryption': os.environ.get('SYSWATCH_STATE_ENCRYPTION') or 'disabled',
              'state_persistence': 'ephemeral (memory only)' if ephemeral else 'persistent (local disk)',
              'network_egress': 'none (loopback-only; agent makes no outbound connections)'}
    if result['provider'].get('available'):
        try:
            from syswatch.security.keystore import KeyRing
            ring = KeyRing()
            if ring.exists():
                result['key_ring'] = {'backend': ring.backend.name,
                                      'active': {i.kind: i.kid for i in ring.list() if i.status == 'active'},
                                      'rotation_due': ring.rotation_due()}
            else:
                result['key_ring'] = {'backend': ring.backend.name, 'initialized': False}
        except Exception as exc:
            result['key_ring'] = {'error': type(exc).__name__}
    return result


def run_scan():
    engine = ROOT / 'core' / 'engine.sh'
    if not engine.exists():
        return {'ok': False, 'error': 'Security engine not found; dashboard telemetry still available'}
    try:
        p = subprocess.run(['bash', str(engine)], cwd=str(ROOT), text=True, capture_output=True, timeout=60)
        return {'ok': p.returncode == 0, 'exit_code': p.returncode, 'output': (p.stdout + p.stderr)[-12000:]}
    except subprocess.TimeoutExpired:
        return {'ok': False, 'error': 'Scan timed out after 60 seconds'}


class Handler(BaseHTTPRequestHandler):
    def security_headers(self):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
        self.send_header('Content-Security-Policy', "default-src 'self'; connect-src 'self' https://api.github.com; img-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.send_header('Cross-Origin-Opener-Policy', 'same-origin')
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')

    def trusted(self):
        return host_is_local(self.headers.get('Host')) and origin_is_local(self.headers.get('Origin'))

    def authorized(self, path):
        """Opt-in bearer-token check for API routes (SYSWATCH_API_TOKEN_FILE)."""
        if path == '/api/health' or not path.startswith('/api/'):
            return True
        try:
            token = api_token()
        except (OSError, ValueError):
            return False  # configured but unusable: fail closed
        if token is None:
            return True
        import hmac
        header = self.headers.get('Authorization', '')
        supplied = header[7:].strip() if header[:7].lower() == 'bearer ' else ''
        return hmac.compare_digest(supplied.encode(), token.encode())

    def deny_unauthorized(self):
        body = json.dumps({'ok': False, 'error': 'authentication required'}).encode()
        self.send_response(401)
        self.send_header('Content-Type', 'application/json')
        self.send_header('WWW-Authenticate', 'Bearer realm="syswatch"')
        self.send_header('Cache-Control', 'no-store')
        self.security_headers()
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, payload, status=200):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.security_headers()
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def serve(self, path, ctype):
        try:
            body = path.read_bytes()
        except FileNotFoundError:
            return self.send_error(404)
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.security_headers()
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        try:
            return self._do_get()
        except Exception as exc:  # never drop the connection silently; log and fail closed
            return self._internal_error(exc)

    def _internal_error(self, exc):
        import traceback
        self.log_message('handler error on %s: %s', self.path, traceback.format_exc().replace('\n', ' | '))
        try:
            return self.send_json({'ok': False, 'error': f'internal error: {type(exc).__name__}'}, 500)
        except Exception:
            return None

    def _do_get(self):
        if not self.trusted():
            return self.send_json({'ok': False, 'error': 'untrusted host or origin'}, 403)
        path = urlparse(self.path).path
        if not self.authorized(path):
            return self.deny_unauthorized()
        if path == '/api/health':
            return self.send_json({'ok': True, 'service': 'syswatch', 'agent': 'online'})
        if path == '/api/version':
            return self.send_json({'version': app_version(), 'repo': 'BurhanAbdullah/Syswatch',
                                   'releases_url': 'https://github.com/BurhanAbdullah/Syswatch/releases'})
        if path == '/api/metrics':
            return self.send_json(metrics())
        if path == '/api/network-intelligence':
            data = network_intelligence()
            try:
                import geoip
                for conn in data.get('connections', []):
                    addr = (conn.get('peer') or {}).get('address')
                    located = geoip.resolve(addr) if addr else None
                    if located:
                        conn['geo'] = located
                data['geo_status'] = geoip.status()
            except Exception:
                data['geo_status'] = {'available': False}
            return self.send_json(data)
        if path == '/api/filesystem-behavior':
            return self.send_json(filesystem_behavior())
        if path == '/api/prediction':
            return self.send_json(prediction_predict())
        if path == '/api/policy-evidence':
            return self.send_json(policy_evidence())
        if path == '/api/processes':
            return self.send_json({'timestamp': int(time.time()), 'processes': process_lineage()})
        if path == '/api/baseline':
            return self.send_json(baseline_observe(metrics()))
        if path == '/api/anomaly':
            if anomaly_analyze is None:
                return self.send_json({'status': 'UNAVAILABLE'})
            try:
                from behavioral_baseline import Baseline
                keys = ('cpu', 'memory', 'disk', 'processes', 'load1')
                history = [{k: s[k] for k in keys if k in s} for s in Baseline().samples]
                m = metrics()
                current = {
                    'cpu': float(m.get('cpu', 0)),
                    'memory': float(m.get('memory', 0)),
                    'disk': float(m.get('disk', 0)),
                    'processes': float(m.get('processes', 0)),
                    'load1': float(m.get('load', {}).get('1m', 0)),
                }
                return self.send_json(anomaly_analyze(history, current))
            except Exception as exc:
                return self.send_json({'status': 'UNAVAILABLE', 'error': str(exc)})
        if path == '/api/agent':
            try:
                return self.send_json(agent_summary())
            except Exception as exc:  # e.g. encrypted state that fails authentication: report, never overwrite
                self.log_message('agent state unavailable: %s: %s', type(exc).__name__, exc)
                return self.send_json({'score': 0, 'confidence': 0, 'level': 'UNKNOWN', 'chains': [], 'events': [],
                                       'error': f'agent state unavailable: {type(exc).__name__}: {exc}'})
        if path == '/api/integrity':
            if integrity_verify is None:
                return self.send_json({'status': 'unavailable'})
            return self.send_json(integrity_verify.verify(ROOT).to_dict())
        if path == '/api/crypto':
            return self.send_json(crypto_status())
        if path == '/api/license':
            if license_mod is None:
                return self.send_json({'edition': 'unknown'})
            return self.send_json(license_mod.current_license().summary())
        if path == '/api/scan':
            self.send_response(405)
            self.send_header('Allow', 'POST')
            self.security_headers()
            self.end_headers()
            return
        if path == '/api/cleanup/scan':
            if temp_cleanup is None:
                return self.send_json({'ok': False, 'error': 'cleanup unavailable'}, 503)
            return self.send_json(temp_cleanup.scan())
        if path in ('/', '/index.html'):
            return self.serve(WEB / 'index.html', 'text/html; charset=utf-8')
        if path == '/manifest.webmanifest':
            return self.serve(WEB / 'manifest.webmanifest', 'application/manifest+json')
        # Fixed allowlist of static assets for the installable dashboard (PWA). The
        # names are hardcoded here, so there is no path-traversal surface.
        static_assets = {
            '/sw.js': ('sw.js', 'text/javascript; charset=utf-8'),
            '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
            '/theme-init.js': ('theme-init.js', 'text/javascript; charset=utf-8'),
            '/icon-192.png': ('icon-192.png', 'image/png'),
            '/icon-512.png': ('icon-512.png', 'image/png'),
            '/icon-maskable-512.png': ('icon-maskable-512.png', 'image/png'),
            '/apple-touch-icon.png': ('apple-touch-icon.png', 'image/png'),
            '/icon.svg': ('icon.svg', 'image/svg+xml'),
        }
        if path in static_assets:
            name, ctype = static_assets[path]
            return self.serve(WEB / name, ctype)
        self.send_error(404)

    def do_POST(self):
        try:
            return self._do_post()
        except Exception as exc:
            return self._internal_error(exc)

    def _do_post(self):
        if not self.trusted():
            return self.send_json({'ok': False, 'error': 'untrusted host or origin'}, 403)
        if not self.authorized(urlparse(self.path).path):
            return self.deny_unauthorized()
        # Defence-in-depth: the POST endpoints take no request body, so refuse any
        # declared body above a small bound instead of letting a client tie up the
        # connection with a large or unbounded upload.
        try:
            declared = int(self.headers.get('Content-Length', '0') or '0')
        except ValueError:
            return self.send_json({'ok': False, 'error': 'invalid Content-Length'}, 400)
        if declared > MAX_POST_BODY_BYTES:
            return self.send_json({'ok': False, 'error': 'request body too large'}, 413)
        route = urlparse(self.path).path
        if route == '/api/scan':
            return self.send_json(run_scan())
        if route == '/api/cleanup/run':
            if temp_cleanup is None:
                return self.send_json({'ok': False, 'error': 'cleanup unavailable'}, 503)
            raw = self.rfile.read(declared) if declared > 0 else b''
            try:
                data = json.loads(raw or b'{}')
            except (ValueError, UnicodeDecodeError):
                return self.send_json({'ok': False, 'error': 'invalid JSON body'}, 400)
            # Deletion is gated on an explicit confirmation the dashboard only
            # sends after the user approves it in a dialog.
            if not isinstance(data, dict) or data.get('confirm') is not True:
                return self.send_json({'ok': False, 'error': 'confirmation required'}, 400)
            return self.send_json(temp_cleanup.clean(confirm=True))
        self.send_error(404)

    def log_message(self, fmt, *args):
        print('[SYSWATCH] ' + fmt % args)


if __name__ == '__main__':
    try:
        sys.path.insert(0, str(ROOT / 'syswatch' / 'integrity'))
        import startup as _startup
        _startup.run_startup_checks(ROOT)
    except SystemExit:
        raise
    except Exception as exc:
        print(f'[SYSWATCH] startup checks unavailable: {exc}')
    validate_bind(HOST, PORT)
    validate_auth()
    print(f'SYSWATCH PRO dashboard: http://{HOST}:{PORT}')
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
