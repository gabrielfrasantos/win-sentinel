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
    monkeypatch.setattr(
        security, "trusted_vars", lambda: {"TEMP": r"C:\Users\me\AppData\Local\Temp"}
    )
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
    # settings.json is user-writable: a trusted finding is hidden, never silently gone
    assert "Trusted findings, hidden (2" in quiet.body and "miner:x" in quiet.body
    assert "Trusted findings" not in report.body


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
                    "ElementName": "RemoteDesktop-UserMode-In-TCP",
                    "DisplayName": "Remote Desktop - User Mode (TCP-In)",
                    "Enabled": 1,
                    "Direction": 1,
                    "Action": 2,
                },
                {"InstanceID": "x'y", "Enabled": 2, "Direction": 1, "Action": 2},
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


# --- Scheduled-task privilege audit --------------------------------------------------


@pytest.mark.parametrize(
    "task, expected",
    [
        (
            {"execute": r"C:\Python312\python.exe", "arguments": r"-u C:\Scripts\sync.py --x"},
            [r"C:\Python312\python.exe", r"C:\Scripts\sync.py"],
        ),
        (
            {"execute": "pythonw.exe", "arguments": "-X utf8 job.py", "workdir": r"D:\jobs"},
            [r"C:\Windows\System32\pythonw.exe", r"D:\jobs\job.py"],
        ),
        ({"execute": "python", "arguments": "-m mypkg.run"}, [r"C:\Windows\System32\python"]),
        ({"execute": "py.exe", "arguments": "rel.py"}, [r"C:\Windows\System32\py.exe"]),
        (
            {
                "execute": "powershell.exe",
                "arguments": r'-NoProfile -ExecutionPolicy Bypass -File "C:\My Scripts\b.ps1"',
            },
            [r"C:\Windows\System32\powershell.exe", r"C:\My Scripts\b.ps1"],
        ),
        (
            {"execute": "pwsh.exe", "arguments": r"-Command & 'C:\Tools\run.ps1' -Fast"},
            [r"C:\Windows\System32\pwsh.exe", r"C:\Tools\run.ps1"],
        ),
        (
            {"execute": "cmd.exe", "arguments": r'/c "C:\Scripts\nightly.bat" arg'},
            [r"C:\Windows\System32\cmd.exe", r"C:\Scripts\nightly.bat"],
        ),
        (
            {
                "execute": "%SystemRoot%\\System32\\cmd.exe",
                "arguments": r"/c C:\Python312\python.exe C:\Scripts\a.py",
            },
            [r"C:\Windows\System32\cmd.exe", r"C:\Python312\python.exe", r"C:\Scripts\a.py"],
        ),
        (
            {"execute": "wscript.exe", "arguments": r"//B //Nologo C:\Scripts\x.vbs"},
            [r"C:\Windows\System32\wscript.exe", r"C:\Scripts\x.vbs"],
        ),
        (
            {"execute": r"C:\Program Files\App\app.exe", "arguments": "--tray"},
            [r"C:\Program Files\App\app.exe"],
        ),
        ({"execute": "", "arguments": "x"}, []),
    ],
)
def test_task_targets(task, expected, monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    assert security.task_targets(task) == expected


def test_task_acls_checks_each_file_and_folder_once(monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setattr(security.Path, "exists", lambda self: True)
    asked = []

    def write_access(path):
        asked.append(path)
        if path.endswith("broken.py"):
            raise OSError("access denied")
        return [{"sid": "S-1-5-32-545", "name": "BUILTIN\\Users", "mask": 0x2}]

    monkeypatch.setattr(security, "write_access", write_access)
    tasks = [
        {"execute": r"C:\Py\python.exe", "arguments": r"C:\S\a.py"},
        {"execute": r"C:\Py\python.exe", "arguments": r"C:\S\broken.py"},
    ]
    acls = security.task_acls(tasks)
    assert asked == [r"C:\Py\python.exe", r"C:\Py", r"C:\S\a.py", r"C:\S", r"C:\S\broken.py"]
    assert set(acls) == {r"c:\py\python.exe", r"c:\py", r"c:\s\a.py", r"c:\s"}


class FakeSD:
    def __init__(self, owner, aces):
        self.owner, self.aces = owner, aces

    def GetSecurityDescriptorOwner(self):
        return self.owner

    def GetSecurityDescriptorDacl(self):
        if self.aces is None:
            return None
        aces = self.aces
        return type(
            "Dacl", (), {"GetAceCount": lambda s: len(aces), "GetAce": lambda s, i: aces[i]}
        )()


def fake_win32security(sd):
    import types

    names = {
        "S-1-5-32-544": ("Administrators", "BUILTIN"),
        "S-1-5-32-545": ("Users", "BUILTIN"),
        "S-1-5-18": ("SYSTEM", "NT AUTHORITY"),
    }

    def lookup(server, sid):
        if sid not in names:
            raise OSError("none mapped")
        return (*names[sid], 1)

    return types.SimpleNamespace(
        SE_FILE_OBJECT=1,
        DACL_SECURITY_INFORMATION=4,
        OWNER_SECURITY_INFORMATION=1,
        GetNamedSecurityInfo=lambda path, kind, info: sd,
        ConvertSidToStringSid=lambda sid: sid,
        ConvertStringSidToSid=lambda text: text,
        LookupAccountSid=lookup,
    )


def test_write_access_lists_writers_and_owner(monkeypatch):
    import sys

    read_execute = 0x1200A9
    aces = [
        ((0, 0), 0x1F01FF, "S-1-5-18"),
        ((0, 0), read_execute, "S-1-5-32-545"),
        ((0, 0), 0x1301BF, "S-1-5-11"),  # Modify
        ((0, 0x8), 0x10000000, "S-1-3-0"),  # inherit-only: not this object
        ((1, 0), 0x1F01FF, "S-1-1-0"),  # deny ACE
    ]
    monkeypatch.setitem(
        sys.modules, "win32security", fake_win32security(FakeSD("S-1-5-32-544", aces))
    )
    found = security.write_access(r"C:\S\a.py")
    assert [(e["sid"], e.get("owner", False)) for e in found] == [
        ("S-1-5-32-544", True),
        ("S-1-5-18", False),
        ("S-1-5-11", False),
    ]
    assert found[0]["name"] == "BUILTIN\\Administrators" and found[2]["name"] == "S-1-5-11"

    monkeypatch.setitem(sys.modules, "win32security", fake_win32security(FakeSD("S-1-5-18", None)))
    assert security.write_access(r"C:\S\a.py")[1]["sid"] == "S-1-1-0"


def test_admins_collector(monkeypatch):
    import sys
    import types

    pages = iter(
        [
            ([{"domainandname": "HOST\\Administrator", "sid": "S-1-5-21-1-2-3-500"}], 2, 7),
            ([{"domainandname": "HOST\\gabriel", "sid": "S-1-5-21-1-2-3-1001"}], 2, 0),
        ]
    )
    monkeypatch.setitem(
        sys.modules,
        "win32net",
        types.SimpleNamespace(NetLocalGroupGetMembers=lambda s, g, level, resume: next(pages)),
    )
    monkeypatch.setitem(sys.modules, "win32security", fake_win32security(None))
    assert security._admins() == [
        {"name": "HOST\\Administrator", "sid": "S-1-5-21-1-2-3-500"},
        {"name": "HOST\\gabriel", "sid": "S-1-5-21-1-2-3-1001"},
    ]


def test_tasks_collector_reads_the_principal(monkeypatch):
    import types

    action = types.SimpleNamespace(
        Type=0, Path=r"C:\Py\python.exe", Arguments="job.py", WorkingDirectory=r"C:\S"
    )
    principal = types.SimpleNamespace(UserId="HOST\\gabriel", GroupId=None, LogonType=3, RunLevel=1)
    task = types.SimpleNamespace(
        Path="\\Sync",
        Enabled=True,
        Definition=types.SimpleNamespace(Actions=[action], Principal=principal),
    )
    root = types.SimpleNamespace(GetTasks=lambda flags: [task], GetFolders=lambda flags: [])
    service = types.SimpleNamespace(Connect=lambda: None, GetFolder=lambda path: root)
    monkeypatch.setattr(security.wmi, "dispatch", lambda progid: service)
    assert security._tasks() == [
        {
            "name": "\\Sync",
            "state": "Ready",
            "execute": r"C:\Py\python.exe",
            "arguments": "job.py",
            "workdir": r"C:\S",
            "user_id": "HOST\\gabriel",
            "group_id": "",
            "logon_type": 3,
            "run_level": 1,
        }
    ]


def test_task_variables_come_from_trusted_sources(monkeypatch, tmp_path):
    monkeypatch.setattr(security.winapi, "WINDOWS", True)
    monkeypatch.setattr(security.winapi, "windows_dir", lambda: security.Path(r"C:\Windows"))
    monkeypatch.setattr(security.winapi, "known_folder", lambda name: security.Path(rf"C:\{name}"))
    monkeypatch.setattr(security.winapi, "user_profile", lambda: security.Path(r"C:\Users\me"))
    monkeypatch.setenv("ProgramData", r"C:\Users\me\fake")
    monkeypatch.setenv("APPDATA", r"C:\Users\me\fake")
    monkeypatch.setenv("WS_OTHER", "other")
    security.trusted_vars.cache_clear()
    try:
        assert security._expand_env(r"%programdata%\x %WS_OTHER% %NOPE%") == (
            r"C:\ProgramData\x other %NOPE%"
        )
        folders = [str(f) for f in security.startup_folders()]
        assert all("fake" not in f for f in folders) and len(folders) == 2
    finally:
        security.trusted_vars.cache_clear()


# --- Baseline hardening collectors -------------------------------------------------


FILETIME_2026_01_14 = format(
    int((dt.datetime(2026, 1, 14, 3, 0) - dt.datetime(1601, 1, 1)).total_seconds()) * 10_000_000,
    "x",
)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("12/10/2026", dt.datetime(2026, 12, 10, tzinfo=dt.UTC)),
        ("2026-12-10", dt.datetime(2026, 12, 10, tzinfo=dt.UTC)),
        (FILETIME_2026_01_14, dt.datetime(2026, 1, 14, 3, 0, tzinfo=dt.UTC)),
        ("", None),
        ("not a date", None),
    ],
)
def test_parse_hotfix_date(text, expected):
    assert security.parse_hotfix_date(text) == expected


def test_newest_update_prefers_successful_installs():
    now = dt.datetime(2026, 12, 21, tzinfo=dt.UTC)
    history = [
        {"date": dt.datetime(2026, 12, 18, tzinfo=dt.UTC), "operation": 1, "result": 4},
        {"date": dt.datetime(2026, 12, 19, tzinfo=dt.UTC), "operation": 2, "result": 2},
        {"date": dt.datetime(2026, 11, 1, tzinfo=dt.UTC), "operation": 1, "result": 2},
        {"date": dt.datetime(2026, 11, 3), "operation": 1, "result": 3},
    ]
    assert security.newest_update(history, [], now) == {
        "last": "2026-11-03",
        "days": 48,
        "source": "Windows Update history",
    }
    hotfixes = [{"installed": "10/1/2026"}, {"installed": ""}, {"installed": "9/1/2026"}]
    found = security.newest_update([], hotfixes, now)
    assert found == {"last": "2026-10-01", "days": 81, "source": "installed hotfixes"}
    assert security.newest_update([], [{"installed": ""}], now) is None


def test_hardening_collectors(monkeypatch):
    def query(wql, namespace=r"root\cimv2"):
        if "IsTamperProtected" in wql:
            return [{"IsTamperProtected": False}]
        if "MSFT_NetConnectionProfile" in wql:
            return [
                {
                    "Name": "HomeWiFi",
                    "InterfaceAlias": "Wi-Fi",
                    "InterfaceIndex": 7,
                    "NetworkCategory": 1,
                }
            ]
        if "Win32_EncryptableVolume" in wql:
            assert namespace == security.BITLOCKER_NS
            return [
                {"DriveLetter": "C:", "ProtectionStatus": 0},
                {"DriveLetter": "D:", "ProtectionStatus": 1},
            ]
        if "MSFT_SmbServerConfiguration" in wql:
            return [{"EnableSMB1Protocol": True}]
        raise AssertionError(wql)

    monkeypatch.setattr(security.wmi, "query", query)
    monkeypatch.setenv("SystemDrive", "D:")  # user-set; must not move the system drive
    monkeypatch.setattr(security.winapi, "windows_dir", lambda: security.Path(r"C:\Windows"))
    assert security._tamper() == [False]
    assert security._net_profiles() == [
        {"name": "HomeWiFi", "interface": 7, "alias": "Wi-Fi", "category": "Private"}
    ]
    assert security._bitlocker() == [
        {"drive": "C:", "protection": "off", "system": True},
        {"drive": "D:", "protection": "on", "system": False},
    ]
    assert security._smb1() == [True]


def test_guest_and_update_collectors(monkeypatch):
    import sys
    import types

    users = [
        {"name": "Administrator", "user_id": 500, "flags": 0x203},
        {"name": "Gast", "user_id": 501, "flags": 0x201},
    ]
    monkeypatch.setitem(
        sys.modules,
        "win32net",
        types.SimpleNamespace(NetUserEnum=lambda s, level, f, resume: (users, 2, 0)),
    )
    assert security._guest() == [{"name": "Gast", "enabled": True}]

    entry = types.SimpleNamespace(
        Date=dt.datetime.now(dt.UTC) - dt.timedelta(days=40), Operation=1, ResultCode=2
    )
    entries = types.SimpleNamespace(Count=1, Item=lambda i: entry)
    searcher = types.SimpleNamespace(
        GetTotalHistoryCount=lambda: 1, QueryHistory=lambda start, n: entries
    )
    session = types.SimpleNamespace(CreateUpdateSearcher=lambda: searcher)
    monkeypatch.setattr(security.wmi, "dispatch", lambda progid: session)
    [found] = security._updates()
    assert found["days"] == 40 and found["source"] == "Windows Update history"


def test_missing_wmi_classes_are_errors_not_findings(monkeypatch):
    def missing():
        raise security.wmi.WmiError(
            r"root\CIMV2\Security\MicrosoftVolumeEncryption: Invalid namespace"
        )

    monkeypatch.setattr(
        security,
        "COLLECTORS",
        tuple(
            (name, missing)
            for name in (
                "bitlocker",
                "smb1",
                "tamper",
                "net_profiles",
                "updates",
                "guest",
                "rdp_users",
            )
        ),
    )
    info, errors = security.collect_system(Context())
    assert len(errors) == 7 and errors[0].startswith("bitlocker: ")
    assert info.bitlocker == [] and info.smb1 is None and info.tamper_protected is None
    assert info.updates is None and info.guest is None and info.rdp_users is None
    scan = SecurityScan(info=info, devices=[security.Device("192.168.1.37", "DA-11-22-33-44-55")])
    from winsentinel import rules

    assert rules.evaluate(scan) == []


def test_group_changes_baseline_then_new():
    now = dt.datetime(2026, 12, 21, 9, 0)
    me = {"name": "HOST\\gabriel", "sid": "S-1-5-21-1-2-3-1001"}
    info = SystemInfo(admins=[me], rdp_users=[])
    new, known = security.group_changes(info, None, now)
    assert new == [] and set(known) == {"S-1-5-32-544", "S-1-5-32-555"}

    helper = {"name": "HOST\\helper", "sid": "S-1-5-21-1-2-3-1005"}
    info = SystemInfo(admins=[me, helper], rdp_users=[helper])
    new, known = security.group_changes(info, known, now)
    assert [(m["group"], m["sid"]) for m in new] == [
        ("S-1-5-32-544", helper["sid"]),
        ("S-1-5-32-555", helper["sid"]),
    ]
    new, again = security.group_changes(SystemInfo(admins=None, rdp_users=[helper]), known, now)
    assert new == [] and again["S-1-5-32-544"] == known["S-1-5-32-544"]


def test_scan_records_group_members(monkeypatch):
    monkeypatch.setattr(security.winapi, "WINDOWS", True)
    monkeypatch.setattr(security, "sample_processes", lambda ctx: [])
    monkeypatch.setattr(security, "network_connections", lambda procs: ([], []))
    monkeypatch.setattr(security, "read_registry", lambda: {})
    monkeypatch.setattr(security, "read_hosts_file", lambda: ([], 0))
    monkeypatch.setattr(security, "services", lambda: [])
    me = {"name": "HOST\\gabriel", "sid": "S-1-5-21-1-2-3-1001"}
    state = {"info": SystemInfo(admins=[me], rdp_users=[])}
    monkeypatch.setattr(security, "collect_system", lambda ctx: (state["info"], []))
    assert security.scan(Context(), lan_sweep=False).findings == []
    assert "S-1-5-32-544" in settings.load_state()["known_group_members"]
    state["info"] = SystemInfo(admins=[me, {"name": "HOST\\x", "sid": "S-1-5-21-9"}], rdp_users=[])
    found = security.scan(Context(), lan_sweep=False).findings
    assert [f.key for f in found] == ["group-member:S-1-5-32-544:S-1-5-21-9"]
