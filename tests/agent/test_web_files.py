import json

from syswatch.agent import web_files as wf


def _site(tmp_path):
    root = tmp_path / 'www'
    root.mkdir()
    (root / 'index.html').write_text('<h1>hello</h1>', encoding='utf-8')
    (root / 'style.css').write_text('body{}', encoding='utf-8')
    return root


def test_snapshot_fingerprints_files_and_skips_symlinks(tmp_path):
    root = _site(tmp_path)
    (root / 'link.html').symlink_to(root / 'index.html')
    files, truncated = wf.snapshot([str(root)])
    assert truncated is False
    assert str(root / 'index.html') in files and str(root / 'link.html') not in files
    assert len(files[str(root / 'index.html')]['sha256']) == 64


def test_diff_reports_added_changed_and_deleted(tmp_path):
    root = _site(tmp_path)
    before, _ = wf.snapshot([str(root)])
    (root / 'index.html').write_text('<h1>defaced</h1>', encoding='utf-8')
    (root / 'style.css').unlink()
    (root / 'shell.php').write_text('<?php system($_GET["c"]);', encoding='utf-8')
    after, _ = wf.snapshot([str(root)])
    kinds = {c['path'].rsplit('/', 1)[-1]: c['change'] for c in wf.diff(before, after)}
    assert kinds == {'index.html': 'changed', 'style.css': 'deleted', 'shell.php': 'added'}


def test_describe_flags_server_scripts_as_possible_web_shell(tmp_path):
    sh = {'change': 'added', 'path': '/var/www/uploads/x.php', 'now': {}}
    assert 'possible web shell' in wf.describe(sh)
    html = {'change': 'changed', 'path': '/var/www/index.html', 'was': {}, 'now': {}}
    assert 'possible web shell' not in wf.describe(html)


def test_cli_init_then_check_reports_each_change_once(tmp_path):
    root = _site(tmp_path)
    state = tmp_path / 'state'
    state.mkdir()
    assert wf.run_cli(['init', str(root)], state_dir=str(state)) == 0
    (root / 'shell.php').write_text('<?php eval($_POST["x"]);', encoding='utf-8')
    sent = []
    notifier = lambda title, body: sent.append((title, body)) or True
    wf.run_cli([str(root)], state_dir=str(state), notifier=notifier)
    assert len(sent) == 1 and 'shell.php' in sent[0][1]
    sent.clear()
    wf.run_cli([str(root)], state_dir=str(state), notifier=notifier)
    assert sent == []   # already reported; the baseline moved on
    saved = json.loads((state / 'webfiles-baseline.json').read_text(encoding='utf-8'))
    assert str(root / 'shell.php') in saved['files']


def test_missing_root_is_empty_not_an_error(tmp_path):
    files, truncated = wf.snapshot([str(tmp_path / 'nope')])
    assert files == {} and truncated is False
