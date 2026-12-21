from syswatch.agent import web_access_logs as wal


class FakeEngine:
    def __init__(self):
        self.events = []

    def ingest(self, t, detail=''):
        self.events.append((t, detail))


def _log(tmp_path):
    p = tmp_path / 'access.log'
    p.write_text('203.0.113.9 - - [21/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "x"\n', encoding='utf-8')
    return str(p)


def test_ingests_once_and_names_the_ip(tmp_path):
    eng, seen = FakeEngine(), set()
    path = _log(tmp_path)
    assert wal.ingest_scan(eng, [path], seen) == 1
    assert wal.ingest_scan(eng, [path], seen) == 0      # second run: no duplicate
    assert len(eng.events) == 1
    kind, detail = eng.events[0]
    assert kind == 'web_probe' and '203.0.113.9' in detail and '/.env' in detail


def test_missing_paths_are_ignored(tmp_path):
    eng = FakeEngine()
    assert wal.ingest_scan(eng, [str(tmp_path / 'none.log')], set()) == 0
    assert eng.events == []


def test_seen_keys_persist_between_runs(tmp_path):
    state = tmp_path / 'engine.json.webseen'
    path = _log(tmp_path)
    eng1 = FakeEngine()
    seen = wal.load_seen(str(state))
    assert wal.ingest_scan(eng1, [path], seen) == 1
    wal.save_seen(str(state), seen)
    eng2 = FakeEngine()
    seen2 = wal.load_seen(str(state))
    assert wal.ingest_scan(eng2, [path], seen2) == 0
    assert eng2.events == []


def test_decoy_file_request_is_a_canary_hit(tmp_path):
    p = tmp_path / 'a.log'
    p.write_text('203.0.113.77 - - [21/Dec/2026:10:00:00 +0000] "GET /backup.sql HTTP/1.1" 404 0 "-" "x"\n', encoding='utf-8')
    sigs = wal.scan(str(p))
    assert [s['type'] for s in sigs] == ['web_canary_hit']
    assert sigs[0]['ip'] == '203.0.113.77'


def test_alerts_only_for_high_value_findings():
    sent = []

    def notifier(title, body):
        sent.append((title, body))
        return True

    fresh = [
        {'type': 'web_probe', 'ip': '1.1.1.1', 'path': '/wp-admin', 'status': 404, 'count': 3, 'reason': 'probe'},
        {'type': 'web_canary_hit', 'ip': '2.2.2.2', 'path': '/backup.sql', 'status': 404, 'count': 1, 'reason': 'decoy'},
        {'type': 'web_injection_attempt', 'ip': '3.3.3.3', 'path': '/x?id=1 UNION SELECT', 'status': 200, 'count': 1, 'reason': 'inj'},
    ]
    assert wal.alert_fresh(fresh, notifier=notifier) == 2
    titles = [t for t, _ in sent]
    assert 'decoy file requested' in titles and 'injection attempt on the website' in titles
    assert all('1.1.1.1' not in b for _, b in sent)


def test_notify_server_writes_journal_priority_line(capsys):
    assert wal.notify_server('decoy file requested', 'from 2.2.2.2') is True
    out = capsys.readouterr().out
    assert out.startswith('<4>SYSWATCH decoy file requested: from 2.2.2.2')
