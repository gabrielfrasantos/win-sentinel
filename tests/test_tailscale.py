import json
import ntpath
import subprocess

import pytest

from winsentinel import tailscale

# Shape of `tailscale status --json` (1.106), trimmed to the fields the app reads.
STATUS = {
    "Version": "1.106.6",
    "BackendState": "Running",
    "TailscaleIPs": ["100.101.1.1", "fd7a:115c:a1e0::1"],
    "Self": {"ID": "nSelf", "HostName": "host-pc", "DNSName": "host-pc.tail1.ts.net."},
    "Peer": {
        "nodekey:bb": {
            "ID": "nLaptop",
            "PublicKey": "nodekey:bb",
            "HostName": "laptop",
            "DNSName": "laptop.tail1.ts.net.",
            "OS": "windows",
            "TailscaleIPs": ["100.101.1.2"],
            "Online": True,
        },
        "nodekey:aa": {
            "ID": "nPhone",
            "HostName": "Phone",
            "DNSName": "phone.tail1.ts.net.",
            "OS": "iOS",
            "TailscaleIPs": None,
            "Online": False,
        },
    },
}


def test_parse_status():
    status = tailscale.parse_status(json.dumps(STATUS))
    assert status["installed"] and status["backend"] == "Running"
    assert status["self"] == "host-pc.tail1.ts.net"
    assert [p["id"] for p in status["peers"]] == ["nLaptop", "nPhone"]
    laptop = status["peers"][0]
    assert laptop == {
        "id": "nLaptop",
        "name": "laptop",
        "dns": "laptop.tail1.ts.net",
        "os": "windows",
        "ips": ["100.101.1.2"],
        "online": True,
    }
    assert status["peers"][1]["ips"] == []


def test_parse_status_logged_out_has_no_peers():
    text = json.dumps({"BackendState": "NeedsLogin", "Self": {"HostName": "vm"}, "Peer": None})
    status = tailscale.parse_status(text)
    assert status["backend"] == "NeedsLogin" and status["peers"] == []


def test_parse_lock():
    assert tailscale.parse_lock('{"SchemaVersion": "1", "Enabled": false}') is False
    assert tailscale.parse_lock('{"Enabled": true}') is True
    with pytest.raises(ValueError):
        tailscale.parse_lock("[]")


def _fake_run(monkeypatch, code, out):
    calls = []

    def run(args, timeout):
        calls.append(args)
        return subprocess.CompletedProcess(args, code, out, "")

    monkeypatch.setattr(tailscale.winapi, "run_hidden", run)
    return calls


def test_status_without_cli(monkeypatch):
    monkeypatch.setattr(tailscale, "find_cli", lambda: None)
    assert tailscale.status() == {"installed": False, "backend": "", "peers": []}
    assert tailscale.lock_enabled() is None


def test_status_with_service_stopped(monkeypatch):
    _fake_run(monkeypatch, 1, "failed to connect to local Tailscale service\n")
    assert tailscale.status("ts.exe")["backend"] == tailscale.NOT_RUNNING
    assert tailscale.lock_enabled("ts.exe") is None


def test_status_and_lock_run_the_cli(monkeypatch):
    calls = _fake_run(monkeypatch, 0, json.dumps(STATUS))
    assert tailscale.status("ts.exe")["backend"] == "Running"
    _fake_run(monkeypatch, 0, '{"SchemaVersion":"1","Enabled":false}')
    assert tailscale.lock_enabled("ts.exe") is False
    assert calls == [["ts.exe", "status", "--json"]]


def test_find_cli_prefers_program_files(monkeypatch):
    monkeypatch.setenv("ProgramFiles", r"C:\Users\me\fake")
    installed = ntpath.join(r"C:\Program Files", "Tailscale", "tailscale.exe")

    def never(*args):
        raise AssertionError("PATH must not be consulted")

    found = tailscale.find_cli(
        which=never,
        verify=never,
        is_file=lambda p: p == installed,
        program_files=lambda: r"C:\Program Files",
    )
    assert found == installed


def test_find_cli_program_files_is_the_known_folder(monkeypatch):
    """%ProgramFiles% is user-settable; the known-folder API is not."""
    monkeypatch.setenv("ProgramFiles", r"C:\Users\me\fake")
    monkeypatch.setattr(tailscale.winapi, "known_folder", lambda name: f"KNOWN:{name}")
    assert tailscale._program_files() == "KNOWN:ProgramFiles"


@pytest.mark.parametrize(
    "signature, expected",
    [
        (("signed", "Tailscale Inc."), r"C:\Users\me\bin\tailscale.exe"),
        (("unsigned", ""), None),
        (("signed", "Someone Else"), None),
    ],
)
def test_find_cli_on_path_needs_tailscale_signature(monkeypatch, signature, expected):
    found = tailscale.find_cli(
        which=lambda name: r"C:\Users\me\bin\tailscale.exe",
        verify=lambda path: signature,
        is_file=lambda p: False,
        program_files=lambda: r"C:\Program Files",
    )
    assert found == expected


def test_find_cli_missing():
    found = tailscale.find_cli(
        which=lambda n: None, is_file=lambda p: False, program_files=lambda: r"C:\Program Files"
    )
    assert found is None
