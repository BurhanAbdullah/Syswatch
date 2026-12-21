from syswatch.agent import web_access_logs as wal

NGINX = '203.0.113.9 - - [21/Dec/2026:10:00:00 +0000] "GET /wp-admin/setup.php HTTP/1.1" 404 153 "-" "curl/8"'
APACHE = '198.51.100.7 - frank [21/Dec/2026:10:00:01 +0000] "GET /../../etc/passwd HTTP/1.0" 400 0'
BAD = 'not a log line at all'


def test_parses_nginx_and_apache_lines():
    a = wal.parse_line(NGINX)
    assert a == {'ip': '203.0.113.9', 'method': 'GET', 'path': '/wp-admin/setup.php', 'status': 404}
    b = wal.parse_line(APACHE)
    assert b['ip'] == '198.51.100.7' and b['status'] == 400


def test_rejects_malformed_and_bad_ip():
    assert wal.parse_line(BAD) is None
    assert wal.parse_line(NGINX.replace('203.0.113.9', '999.1.1.1')) is None


def test_classifies_probe_traversal_and_injection():
    probe = wal.classify(wal.parse_line(NGINX))
    assert ('web_probe', 'probe for a sensitive or default path') in probe
    trav = wal.classify(wal.parse_line(APACHE))
    assert any(t == 'web_path_traversal' for t, _ in trav)
    inj = wal.classify({'path': '/item?id=1%20UNION%20SELECT%20password', 'ip': '1.2.3.4', 'status': 200, 'method': 'GET'})
    assert any(t == 'web_injection_attempt' for t, _ in inj)


def test_ordinary_request_is_not_flagged():
    ok = wal.parse_line('192.0.2.1 - - [21/Dec/2026:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla"')
    assert wal.classify(ok) == []


def test_scan_counts_per_ip_and_flags_auth_bursts(tmp_path):
    log = tmp_path / 'access.log'
    lines = [NGINX] * 3 + [APACHE]
    lines += ['203.0.113.50 - - [21/Dec/2026:10:00:02 +0000] "POST /login HTTP/1.1" 403 0 "-" "bot"'] * (wal.AUTH_FAIL_THRESHOLD)
    log.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    sigs = wal.scan(str(log))
    probe = [s for s in sigs if s['type'] == 'web_probe'][0]
    assert probe['ip'] == '203.0.113.9' and probe['count'] == 3
    auth = [s for s in sigs if s['type'] == 'web_auth_failures']
    assert len(auth) == 1 and auth[0]['ip'] == '203.0.113.50'
    assert wal.describe(probe).startswith('probe for a sensitive or default path from 203.0.113.9')


def test_missing_file_returns_nothing(tmp_path):
    assert wal.scan(str(tmp_path / 'nope.log')) == []
    assert wal.scan(None) == []


def test_below_threshold_auth_failures_not_flagged(tmp_path):
    log = tmp_path / 'a.log'
    log.write_text('\n'.join(['198.51.100.2 - - [x] "GET /a HTTP/1.1" 401 0 "-" "-"'] * 3) + '\n', encoding='utf-8')
    assert [s for s in wal.scan(str(log)) if s['type'] == 'web_auth_failures'] == []
