import datetime as dt
import ipaddress

import pytest

from winsentinel import security, settings
from winsentinel.report import Context
from winsentinel.security import Conn, Finding, Proc, SecurityScan, SystemInfo


@pytest.mark.parametrize(
    "command, expected",
    [
        (r'"C:\Program Files\App\app.exe" --tray', r"C:\Program Files\App\app.exe"),
        (r"C:\Program Files\App\app.exe --tray", r"C:\Program Files\App\app.exe"),
        (r"C:\Windows\system32\svchost.exe -k netsvcs -p", r"C:\Windows\system32\svchost.exe"),
        (r"\SystemRoot\System32\drivers\x.sys", r"C:\Windows\System32\drivers\x.sys"),
        ("rundll32.exe shell32.dll,Control_RunDLL", r"C:\Windows\System32\rundll32.exe"),
    ],
)
def test_command_path(command, expected, monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    assert security.command_path(command) == expected


def test_parse_gpu_takes_the_busiest_engine():
    rows = [
        {"name": "pid_100_luid_0x0_0xD1_phys_0_eng_0_engtype_3D", "percent": "12"},
        {"name": "pid_100_luid_0x0_0xD1_phys_0_eng_3_engtype_Compute_0", "percent": "97"},
        {"name": "pid_7_luid_0x0_0xD1_phys_0_eng_0_engtype_3D", "percent": 3},
        {"name": "garbage", "percent": 50},
    ]
    assert security.parse_gpu(rows) == {100: 97.0, 7: 3.0}


def test_hosts_file(tmp_path):
    hosts = tmp_path / "hosts"
    hosts.write_text(
        "# comment\n127.0.0.1 localhost\n::1 localhost\n"
        "0.0.0.0 ads.example.com tracker.example.com\n"
        "203.0.113.5 bank.example.com  # redirect\n"
    )
    redirects, blocks = security.read_hosts_file(hosts)
    assert redirects == [("bank.example.com", "203.0.113.5")]
    assert blocks == 2


def test_lan_devices_baseline_then_new():
    info = SystemInfo(
        route={"interface": 7, "gateway": "192.168.1.1"},
        neighbors=[
            {"ip": "192.168.1.1", "mac": "aa-bb-cc-00-11-22", "interface": 7},
            {"ip": "192.168.1.37", "mac": "DA-11-22-33-44-55", "interface": 7},
            {"ip": "192.168.1.255", "mac": "FF-FF-FF-FF-FF-FF", "interface": 7},
            {"ip": "224.0.0.22", "mac": "01-00-5E-00-00-16", "interface": 7},
            {"ip": "10.9.9.9", "mac": "11-22-33-44-55-66", "interface": 9},
        ],
    )
    network = ("192.168.1.10", ipaddress.IPv4Network("192.168.1.0/24"))
    now = dt.datetime(2026, 10, 24, 12, 0)
    devices, known = security.lan_devices(info, network, None, now, resolve=False)
    assert [d.ip for d in devices] == ["192.168.1.1", "192.168.1.37"]
    assert not any(d.new for d in devices)
    assert devices[0].router and devices[1].random_mac

    info.neighbors.append({"ip": "192.168.1.50", "mac": "00-1A-2B-3C-4D-5E", "interface": 7})
    devices, known = security.lan_devices(info, network, known, now, resolve=False)
    assert [d.ip for d in devices if d.new] == ["192.168.1.50"]
    assert set(known) == {"AA-BB-CC-00-11-22", "DA-11-22-33-44-55", "00-1A-2B-3C-4D-5E"}


def test_names_for_uses_dns_cache():
    info = SystemInfo(dns=[{"entry": "Pool.Example.", "name": "edge.example", "data": "1.2.3.4"}])
    assert info.names_for("1.2.3.4") == ("edge.example", "pool.example")
    assert info.names_for("9.9.9.9") == ()


def test_autostarts_from_collected_info(monkeypatch):
    monkeypatch.setattr(security, "services", lambda: [])
    monkeypatch.setenv("TEMP", r"C:\Users\me\AppData\Local\Temp")
    info = SystemInfo(
        registry={"run": [(r"HKCU\Run", "Updater", r"%TEMP%\upd.exe /silent")]},
        startup=[{"file": r"C:\S\app.lnk", "target": r"C:\Apps\app.exe", "arguments": "-m"}],
        tasks=[{"name": r"\T", "state": "Disabled", "execute": "cmd.exe", "arguments": "/c x"}],
        wmi=[
            {"kind": "NTEventLogEventConsumer", "name": "SCM Event Log Consumer"},
            {"kind": "CommandLineEventConsumer", "name": "evil", "command": "calc.exe"},
        ],
    )
    items = security.autostarts(info)
    assert [(a.source, a.name) for a in items] == [
        (r"HKCU\Run", "Updater"),
        ("Startup folder", "app.lnk"),
        ("Scheduled task", r"\T"),
        ("WMI CommandLineEventConsumer", "evil"),
    ]
    assert items[0].command.startswith(r"C:\Users\me\AppData\Local\Temp\upd.exe")
    assert not items[2].enabled


def test_report_counts_and_ignored():
    scan = SecurityScan(
        findings=[
            Finding("critical", "Crypto-miner", "Miner", key="miner:x"),
            Finding("warning", "Remote access", "AnyDesk", key="remote:anydesk"),
        ],
        connections=[Conn(1, "a.exe", "10.0.0.2", 5, "8.8.8.8", 443, "ESTABLISHED")],
    )
    report = security.report(scan)
    assert report.severity == "alert" and "[ALERT]" in report.subject
    assert "8.8.8.8:443" in report.body
    quiet = security.report(scan, ignored=["miner:x", "remote:anydesk"])
    assert quiet.severity == "ok" and quiet.subject == "Security scan: nothing suspicious"
    assert security.report(scan, ignored=["miner:x"]).severity == "notice"


def test_full_scan_off_windows(monkeypatch):
    monkeypatch.setattr(security.winapi, "WINDOWS", False)
    monkeypatch.setattr(
        security,
        "sample_processes",
        lambda ctx: [Proc(4242, "xmrig.exe", "/opt/xmrig", cpu=95)],
    )
    monkeypatch.setattr(security, "network_connections", lambda procs: ([], []))
    result = security.scan(Context(), lan_sweep=False)
    assert {f.key for f in result.findings} == {"miner:/opt/xmrig", "busy:/opt/xmrig"}
    assert "known_devices" not in settings.load_state()


def test_scan_records_devices_only_when_it_sees_some(monkeypatch):
    monkeypatch.setattr(security.winapi, "WINDOWS", False)
    monkeypatch.setattr(security, "sample_processes", lambda ctx: [])
    monkeypatch.setattr(security, "network_connections", lambda procs: ([], []))
    monkeypatch.setattr(security, "sweep_lan", lambda ctx: None)
    devices = []
    monkeypatch.setattr(
        security, "lan_devices", lambda info, net, known, now: (list(devices), {"M": {}})
    )
    assert not security.scan(Context()).devices_baselined
    assert "known_devices" not in settings.load_state()
    devices.append(security.Device("192.168.1.1", "M"))
    assert security.scan(Context()).devices_baselined
    assert settings.load_state()["known_devices"] == {"M": {}}


def test_collectors_failures_become_errors(monkeypatch):
    def broken():
        raise RuntimeError("namespace missing")

    monkeypatch.setattr(
        security,
        "COLLECTORS",
        (("defender", broken), ("firewall", lambda: [{"name": "Public", "enabled": False}])),
    )
    info, errors = security.collect_system(Context())
    assert errors == ["defender: namespace missing"]
    assert info.firewall == [{"name": "Public", "enabled": False}]
    assert info.defender is None


# --- Remote Desktop and Tailscale collectors ----------------------------------------


def test_rdp_firewall_collector_joins_address_filters(monkeypatch):
    queries = []

    def query(wql, namespace):
        queries.append(wql)
        if "MSFT_NetFirewallRule" in wql:
            return [
                {
                    "InstanceID": "RemoteDesktop-UserMode-In-TCP",
                    "Name": "RemoteDesktop-UserMode-In-TCP",
                    "DisplayName": "Remote Desktop - User Mode (TCP-In)",
                    "Enabled": 1,
                    "Direction": 1,
                    "Action": 2,
                },
                {"InstanceID": "x'y", "Name": "x'y", "Enabled": 2, "Direction": 1, "Action": 2},
            ]
        if "RemoteDesktop" in wql:
            return [{"RemoteAddress": ["100.64.0.0/255.192.0.0"]}]
        return [{"RemoteAddress": "Any"}]

    monkeypatch.setattr(security.wmi, "query", query)
    rules_ = security._rdp_firewall()
    assert "RuleGroup = '@FirewallAPI.dll,-28752'" in queries[0]
    assert "InstanceID = 'x\\'y'" in queries[2]
    assert rules_[0] == {
        "name": "RemoteDesktop-UserMode-In-TCP",
        "display": "Remote Desktop - User Mode (TCP-In)",
        "enabled": True,
        "inbound": True,
        "allow": True,
        "remote": ["100.64.0.0/255.192.0.0"],
    }
    assert rules_[1]["remote"] == ["Any"] and not rules_[1]["enabled"]


class FakeNat:
    def __init__(self, mappings):
        self.StaticPortMappingCollection = mappings


class FakeMapping:
    Protocol, ExternalPort, InternalPort = "tcp", 13389, 3389
    InternalClient, Enabled, Description = "192.168.1.10", True, "rdp"


def test_upnp_collector(monkeypatch):
    monkeypatch.setattr(security.wmi, "dispatch", lambda progid: FakeNat([FakeMapping()]))
    assert security._upnp() == [
        {
            "protocol": "TCP",
            "external_port": 13389,
            "internal_port": 3389,
            "client": "192.168.1.10",
            "enabled": True,
            "description": "rdp",
        }
    ]


def test_upnp_off_is_no_data(monkeypatch):
    monkeypatch.setattr(security.wmi, "dispatch", lambda progid: FakeNat(None))
    assert security._upnp() == []


LOGON_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><EventID>4624</EventID><TimeCreated SystemTime="2026-12-20T09:15:02.1234567Z"/></System>
<EventData>
<Data Name="TargetUserName">gabriel</Data><Data Name="TargetDomainName">HOST</Data>
<Data Name="LogonType">10</Data><Data Name="IpAddress">100.101.1.2</Data>
<Data Name="WorkstationName">LAPTOP</Data><Data Name="TargetLogonId">0x1234</Data>
</EventData></Event>"""


def test_parse_logon_event():
    assert security.parse_logon_event(LOGON_XML) == {
        "id": 4624,
        "time": "2026-12-20T09:15:02",
        "account": "gabriel",
        "domain": "HOST",
        "type": 10,
        "ip": "100.101.1.2",
        "workstation": "LAPTOP",
    }


def test_logons_collector_reads_both_queries(monkeypatch):
    import sys
    import types

    pages = {
        security.LOGON_QUERIES[0]: [["e1", "e2"], []],
        security.LOGON_QUERIES[1]: [["e3"], []],
    }
    fake = types.SimpleNamespace(
        EvtQueryChannelPath=1,
        EvtQueryReverseDirection=0x200,
        EvtRenderEventXml=1,
        EvtQuery=lambda channel, flags, xpath: iter(pages[xpath]),
        EvtNext=lambda handle, count: next(handle),
        EvtRender=lambda event, flags: LOGON_XML.replace("gabriel", event),
    )
    monkeypatch.setitem(sys.modules, "win32evtlog", fake)
    assert [e["account"] for e in security._logons()] == ["e1", "e2", "e3"]


def test_lockout_collector(monkeypatch):
    import sys
    import types

    fake = types.SimpleNamespace(
        NetUserModalsGet=lambda server, level: {"lockout_threshold": 0, "lockout_duration": 600}
    )
    monkeypatch.setitem(sys.modules, "win32net", fake)
    assert security._lockout() == [{"threshold": 0, "duration": 600}]


def test_missing_sources_are_no_data(monkeypatch):
    monkeypatch.setattr(security.tailscale, "find_cli", lambda: None)
    monkeypatch.setattr(security.wmi, "dispatch", lambda progid: FakeNat(None))
    monkeypatch.setattr(
        security,
        "COLLECTORS",
        (
            ("upnp", security._upnp),
            ("tailscale", security._tailscale),
            ("tailnet_lock", security._tailnet_lock),
        ),
    )
    info, errors = security.collect_system(Context())
    assert errors == []
    assert info.upnp == [] and info.tailnet_lock is None
    assert info.tailscale == {"installed": False, "backend": "", "peers": []}
    assert info.rdp_firewall is None and info.lockout is None


def ts_info(*peers, backend="Running"):
    return SystemInfo(
        tailscale={
            "installed": True,
            "backend": backend,
            "peers": [{"id": p, "name": p.lower(), "ips": ["100.101.1.2"]} for p in peers],
        }
    )


def test_tailnet_peers_baseline_then_new():
    now = dt.datetime(2026, 12, 21, 8, 0)
    peers, known = security.tailnet_peers(ts_info("nLaptop"), None, now)
    assert [(p.id, p.new) for p in peers] == [("nLaptop", False)]
    peers, known = security.tailnet_peers(ts_info("nLaptop", "nNew"), known, now)
    assert [p.id for p in peers if p.new] == ["nNew"]
    assert set(known) == {"nLaptop", "nNew"}
    assert security.tailnet_peers(ts_info("nX", backend="NeedsLogin"), known, now) is None
    assert security.tailnet_peers(SystemInfo(), known, now) is None


def test_scan_records_tailnet_peers_when_running(monkeypatch):
    monkeypatch.setattr(security.winapi, "WINDOWS", True)
    monkeypatch.setattr(security, "sample_processes", lambda ctx: [])
    monkeypatch.setattr(security, "network_connections", lambda procs: ([], []))
    monkeypatch.setattr(security, "read_registry", lambda: {})
    monkeypatch.setattr(security, "read_hosts_file", lambda: ([], 0))
    monkeypatch.setattr(security, "services", lambda: [])
    state = {"info": ts_info("nLaptop", backend="NeedsLogin")}
    monkeypatch.setattr(security, "collect_system", lambda ctx: (state["info"], []))

    security.scan(Context(), lan_sweep=False)
    assert "known_tailnet_peers" not in settings.load_state()

    state["info"] = ts_info("nLaptop")
    first = security.scan(Context(), lan_sweep=False)
    assert first.peers_baselined and not first.findings
    assert set(settings.load_state()["known_tailnet_peers"]) == {"nLaptop"}
    assert "Tailnet devices:" in security.report(first).body

    state["info"] = ts_info("nLaptop", "nNew")
    second = security.scan(Context(), lan_sweep=False)
    assert [f.key for f in second.findings] == ["tailnet-peer:nNew"]
    assert not second.peers_baselined
