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
