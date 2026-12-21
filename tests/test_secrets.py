import logging

import pytest

from winsentinel import emailer, jobs, rules, secrets, security, settings
from winsentinel.report import Context, save_report

# Built at run time so no real-looking key sits in the repository.
OPENAI = "sk-" + "Q7xZ2mN8pL4vR1tY6wK3bH9cJ5"
GITHUB = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
AWS = "AKIA" + "IOSFODNN7EXAMPLQ"
PASSWORD = "Tr0ub4dor&3-horse"


@pytest.mark.parametrize(
    "line, name, kind",
    [
        (f'client = OpenAI(api_key="{OPENAI}")', "job.py", "API key (sk-)"),
        (f"GITHUB_TOKEN={GITHUB}", "run.cmd", "GitHub token (ghp_)"),
        ("token = github_pat_" + "x" * 30, "a.py", "GitHub token (github_pat_)"),
        (f"aws_access_key_id = {AWS}", "credentials", "AWS access key (AKIA)"),
        ("SLACK = 'xoxb-" + "1234567890-abcdef'", "bot.py", "Slack token (xox)"),
        (f'DB_PASSWORD = "{PASSWORD}"', "settings.py", "password assignment"),
        (f"password: '{PASSWORD}'", "config.yaml", "password assignment"),
        (f"api_key={PASSWORD}", "app.ini", "api_key assignment"),
        (f"export MY_SECRET={PASSWORD}", "vars.env", "secret assignment"),
    ],
)
def test_scan_text_finds_each_kind(line, name, kind):
    found = secrets.scan_text(f"# header\n{line}\n", name)
    assert found[kind] == [2]


@pytest.mark.parametrize(
    "line, name",
    [
        ('api_key = os.environ["OPENAI_API_KEY"]', "job.py"),
        ("password = input()", "job.py"),
        (f"password={PASSWORD}", "job.py"),  # bare assignment only counts in config files
        ('token = "${TOKEN}"', "app.yaml"),
        ("password=changeme", "app.ini"),
        ('password = "short"', "job.py"),
        ("passwords are hashed with bcrypt", "notes.txt"),
    ],
)
def test_scan_text_ignores_non_secrets(line, name):
    assert secrets.scan_text(line, name) == {}


def test_env_file_is_flagged_with_its_assignments():
    text = "# comment\nOPENAI_API_KEY=abc12345678\nEMPTY=\nDEBUG=1\n"
    found = secrets.scan_text(text, ".env")
    assert found[secrets.ENV_FILE] == [2, 4]
    assert found["api_key assignment"] == [2]
    assert secrets.scan_text("# nothing yet\n", ".env.local") == {}


def test_walk_skips_vcs_venv_node_modules_binary_and_big_files(tmp_path):
    root = tmp_path / "scripts"
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "config").write_text(f"token = {GITHUB}")
    (root / "node_modules" / "pkg").mkdir(parents=True)
    (root / "node_modules" / "pkg" / "x.js").write_text(f"key='{OPENAI}'")
    (root / "custom-env").mkdir()
    (root / "custom-env" / "pyvenv.cfg").write_text("home = C:\\Python312")
    (root / "custom-env" / "lib.py").write_text(f"key='{OPENAI}'")
    (root / "blob.bin").write_bytes(b"\x00\x01" + OPENAI.encode())
    (root / "big.txt").write_text(f"key='{OPENAI}'" + " " * 2048)
    (root / "job.py").write_text(f'client = OpenAI(api_key="{OPENAI}")\n')
    hits, errors = secrets.scan_folders([str(root)], max_bytes=1024)
    assert errors == []
    assert [(h.path, h.kind, h.lines) for h in hits] == [
        (str(root / "job.py"), "API key (sk-)", [1]),
        (str(root / "job.py"), "api_key assignment", [1]),
    ]


def test_file_cap_and_missing_folder(tmp_path):
    for i in range(5):
        (tmp_path / f"f{i}.env").write_text(f"TOKEN={PASSWORD}\n")
    hits, errors = secrets.scan_folders([str(tmp_path), str(tmp_path / "gone")], max_files=3)
    assert len({h.path for h in hits}) == 3
    assert errors == [f"secret scan: folder not found: {tmp_path / 'gone'}"]
    assert secrets.scan_folders([]) == ([], [])


def test_secret_value_never_reaches_findings_report_email_or_log(tmp_path, monkeypatch, caplog):
    folder = tmp_path / "scripts"
    folder.mkdir()
    (folder / ".env").write_text(f"OPENAI_API_KEY={OPENAI}\nDB_PASSWORD={PASSWORD}\n")
    (folder / "sync.py").write_text(f'TOKEN = "{GITHUB}"\nAWS = "{AWS}"\n')
    values = (OPENAI, GITHUB, AWS, PASSWORD, OPENAI[3:], GITHUB[4:], AWS[4:])

    monkeypatch.setattr(security.winapi, "WINDOWS", False)
    monkeypatch.setattr(security, "sample_processes", lambda ctx: [])
    monkeypatch.setattr(security, "network_connections", lambda procs: ([], []))
    settings.save_settings(
        {"secret_scan_folders": [str(folder)], "security_capture": False, "lan_sweep": False}
    )
    sent = []
    monkeypatch.setattr(emailer, "send", lambda subject, body: sent.append((subject, body)))
    caplog.set_level(logging.DEBUG)

    s = settings.load_settings()
    report = jobs.run_security(Context(), s)
    jobs.deliver(report, {**s, "email_when": "always"})

    findings = report.data.findings
    assert {f.key.rsplit(":", 1)[1] for f in findings} == {
        "env-file",
        "api-key-sk",
        "api-key-assignment",
        "password-assignment",
        "token-assignment",
        "github-token-ghp",
        "aws-access-key-akia",
    }
    assert all(f.severity == "warning" and f.category == "Secrets" for f in findings)
    assert any("line(s) 1" in f.detail and f.path.endswith("sync.py") for f in findings)
    saved = save_report(report).read_text(encoding="utf-8")
    [(subject, body)] = sent
    texts = [repr(f) for f in findings]
    texts += [report.text(), saved, subject, body, caplog.text, repr(report.data.info.secrets)]
    for value in values:
        for text in texts:
            assert value not in text


def test_rule_without_secrets_has_no_findings():
    assert rules.plaintext_secrets(security.SystemInfo()) == []
