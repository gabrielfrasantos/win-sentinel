import pytest

from winsentinel import rules, security
from winsentinel.capture import CaptureSummary
from winsentinel.security import (
    Autostart,
    Conn,
    Device,
    Listener,
    Proc,
    SecurityScan,
    SystemInfo,
    TailnetPeer,
)

TEMP_EXE = r"C:\Users\me\AppData\Local\Temp\svc.exe"


def keys(findings):
    return {f.key.split(":")[0]: f.severity for f in findings}


def by_key(findings, prefix):
    return [f for f in findings if f.key.startswith(prefix)]


def test_clean_pc_has_no_findings():
    scan = SecurityScan(
        processes=[
            Proc(
                10,
                "chrome.exe",
                r"C:\Program Files\Google\Chrome\chrome.exe",
                cpu=12,
                signature="signed",
            ),
            Proc(11, "svchost.exe", r"C:\Windows\System32\svchost.exe", signature="signed"),
            Proc(12, "explorer.exe", r"C:\Windows\explorer.exe", signature="signed"),
        ],
        connections=[
            Conn(10, "chrome.exe", "192.168.1.10", 50000, "142.250.1.1", 443, "ESTABLISHED")
        ],
        info=SystemInfo(
            defender={"realtime": True, "antivirus": True, "signature_age": 1},
            firewall=[{"name": "Public", "enabled": True}],
            registry={
                "winlogon": {
                    "Shell": "explorer.exe",
                    "Userinit": r"C:\Windows\system32\userinit.exe,",
                }
            },
        ),
    )
    assert rules.evaluate(scan) == []


def test_miner_by_name_and_by_command_line():
    scan = SecurityScan(
        processes=[
            Proc(1, "xmrig.exe", r"C:\x\xmrig.exe", cpu=90),
            Proc(2, "notminer.exe", r"C:\x\n.exe", cmdline="n.exe -o stratum+tcp://p:3333"),
        ]
    )
    found = by_key(rules.evaluate(scan), "miner:")
    assert {f.pid for f in found} == {1, 2}
    assert all(f.severity == "critical" for f in found)


def test_pool_connection_beats_dns_only_lookup():
    scan = SecurityScan(
        processes=[Proc(5, "app.exe", r"C:\Program Files\App\app.exe", signature="signed")],
        connections=[
            Conn(
                5,
                "app.exe",
                "10.0.0.2",
                5000,
                "1.2.3.4",
                443,
                "ESTABLISHED",
                hosts=("gulf.moneroocean.stream",),
            )
        ],
        info=SystemInfo(
            dns=[
                {"entry": "gulf.moneroocean.stream", "data": "1.2.3.4"},
                {"entry": "xmr.2miners.com", "data": "5.6.7.8"},
            ]
        ),
    )
    pools = by_key(rules.evaluate(scan), "pool:")
    assert {(f.key, f.severity) for f in pools} == {
        ("pool:gulf.moneroocean.stream", "critical"),
        ("pool:xmr.2miners.com", "warning"),
    }


def test_suspicious_port_is_critical_for_untrusted_programs():
    procs = [
        Proc(1, "game.exe", r"C:\Games\game.exe", signature="signed"),
        Proc(2, "svc.exe", TEMP_EXE, signature="unsigned"),
    ]
    conns = [
        Conn(1, "game.exe", "10.0.0.2", 50000, "8.8.4.4", 4444, "ESTABLISHED"),
        Conn(2, "svc.exe", "10.0.0.2", 50001, "8.8.4.4", 14444, "ESTABLISHED"),
        Conn(2, "svc.exe", "10.0.0.2", 50002, "192.168.1.5", 14444, "ESTABLISHED"),
    ]
    found = {
        f.key: f.severity for f in rules.evaluate(SecurityScan(processes=procs, connections=conns))
    }
    assert found["port:game:4444"] == "warning"
    assert found["port:svc:14444"] == "critical"
    assert found[f"online:{TEMP_EXE.lower()}"] == "critical"


def test_fake_system_process():
    scan = SecurityScan(
        processes=[
            Proc(1, "svchost.exe", r"C:\Users\Public\svchost.exe"),
            Proc(2, "svchost.exe", r"C:\Windows\SysWOW64\svchost.exe"),
        ]
    )
    found = by_key(rules.evaluate(scan), "fake:")
    assert [f.pid for f in found] == [1]


def test_remote_tools_and_inbound_sessions():
    scan = SecurityScan(
        processes=[Proc(3, "AnyDesk.exe", r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe")],
        connections=[
            Conn(
                4,
                "svchost.exe",
                "192.168.1.10",
                3389,
                "203.0.113.9",
                51000,
                "ESTABLISHED",
                inbound=True,
            ),
            Conn(
                9,
                "web.exe",
                "192.168.1.10",
                8080,
                "45.33.32.156",
                51000,
                "ESTABLISHED",
                inbound=True,
            ),
            Conn(9, "web.exe", "127.0.0.1", 8080, "127.0.0.1", 51000, "ESTABLISHED", inbound=True),
        ],
    )
    found = {f.key: f for f in rules.evaluate(scan)}
    assert found["remote:anydesk"].severity == "warning"
    assert "Remote Desktop" in found["session:3389:203.0.113.9"].title
    assert "inbound:web:8080" in found


def test_busy_programs_only_when_not_signed():
    scan = SecurityScan(
        processes=[
            Proc(1, "render.exe", r"C:\Program Files\R\render.exe", cpu=95, signature="signed"),
            Proc(
                2,
                "helper.exe",
                r"C:\Users\me\AppData\Roaming\helper.exe",
                cpu=60,
                signature="unsigned",
            ),
            Proc(3, "tool.exe", r"C:\Tools\tool.exe", gpu=80, signature="unknown"),
            Proc(4, "idle.exe", r"C:\Tools\idle.exe", cpu=1, signature="unsigned"),
        ]
    )
    found = {f.pid: f.severity for f in by_key(rules.evaluate(scan), "busy:")}
    assert found == {2: "critical", 3: "warning"}


def test_listeners_flag_untrusted_programs_only():
    scan = SecurityScan(
        processes=[
            Proc(1, "svc.exe", TEMP_EXE),
            Proc(2, "server.exe", r"C:\Program Files\S\server.exe", signature="signed"),
        ],
        listeners=[
            Listener(1, "svc.exe", "0.0.0.0", 4444),
            Listener(1, "svc.exe", "::", 4445),
            Listener(2, "server.exe", "0.0.0.0", 80),
            Listener(1, "svc.exe", "127.0.0.1", 9),
        ],
    )
    found = by_key(rules.evaluate(scan), "listen:")
    assert len(found) == 1 and "4444, 4445" in found[0].detail


def test_autostart_rules():
    items = [
        Autostart(
            "Scheduled task",
            r"\Updater",
            "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
        ),
        Autostart("Scheduled task", r"\OEM", "powershell.exe -WindowStyle Hidden -File x.ps1"),
        Autostart(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "Helper",
            f'"{TEMP_EXE}"',
            TEMP_EXE,
            signature="unsigned",
        ),
        Autostart(
            "Service",
            "Thing (thing)",
            r"C:\Program Files\T\t.exe",
            r"C:\T\t.exe",
            signature="unsigned",
        ),
        Autostart("WMI CommandLineEventConsumer", "evil", "cmd /c calc"),
        Autostart("Scheduled task", r"\Old", f'"{TEMP_EXE}"', TEMP_EXE, enabled=False),
    ]
    found = {
        f.title.split(":")[0]: f.severity for f in rules.evaluate(SecurityScan(autostarts=items))
    }
    assert found == {
        "Encoded or downloading script starts automatically": "critical",
        "Hidden PowerShell window starts automatically": "warning",
        "Starts automatically from a temp folder": "critical",
        "Unsigned program starts automatically": "info",
        "WMI event consumer": "warning",
    }


def test_registry_rules():
    info = SystemInfo(
        registry={
            "winlogon": {"Shell": "explorer.exe, evil.exe", "Userinit": r"C:\x\userinit.exe"},
            "debuggers": [("sethc.exe", r"C:\Windows\System32\cmd.exe")],
            "appinit": {"AppInit_DLLs": "x.dll", "LoadAppInit_DLLs": 1},
            "proxy": {
                "ProxyEnable": 1,
                "ProxyServer": "127.0.0.1:8888",
                "AutoConfigURL": "http://x/pac",
            },
            "rdp": {"fDenyTSConnections": 0},
        }
    )
    found = keys(rules.evaluate(SecurityScan(info=info)))
    assert found == {
        "winlogon-shell": "critical",
        "winlogon-userinit": "critical",
        "ifeo": "warning",
        "appinit": "warning",
        "proxy": "warning",
        "pac": "warning",
        "rdp-enabled": "info",
    }


def test_defender_rules():
    info = SystemInfo(
        defender={"realtime": False, "antivirus": True, "signature_age": 12},
        exclusions=[r"C:\Users\me\AppData\Roaming\x"],
        threats=[
            {
                "name": "Trojan:Win32/CoinMiner",
                "time": "2026-10-20T10:00:00",
                "resources": "file:_C:\\x.exe",
                "removed": False,
            }
        ],
    )
    found = keys(rules.evaluate(SecurityScan(info=info)))
    assert found == {
        "defender-realtime-off": "warning",
        "defender-stale": "warning",
        "defender-exclusions": "warning",
        "threat": "critical",
    }
    other_av = SystemInfo(
        defender={"realtime": False, "antivirus": False, "signature_age": 0},
        antivirus=[{"name": "ESET", "state": 0x41000}],
    )
    assert rules.evaluate(SecurityScan(info=other_av)) == []
    none_on = SystemInfo(antivirus=[{"name": "Windows Defender", "state": 0x60100}])
    assert keys(rules.evaluate(SecurityScan(info=none_on))) == {"no-antivirus": "warning"}


def test_hosts_firewall_devices_and_capture():
    scan = SecurityScan(
        info=SystemInfo(
            firewall=[{"name": "Public", "enabled": False}, {"name": "Private", "enabled": True}],
            hosts_redirects=[("bank.com", "203.0.113.5")],
            hosts_blocks=120,
        ),
        devices=[
            Device("192.168.1.37", "DA-11-22-33-44-55", new=True),
            Device("192.168.1.1", "00-11-22-33-44-55"),
        ],
        capture=CaptureSummary(
            60,
            dns=[("pool.minexmr.com", 3)],
            destinations=[("8.8.8.8", 6667, 4), ("192.168.1.1", 6667, 1)],
        ),
    )
    found = {f.key: f for f in rules.evaluate(scan)}
    assert found["firewall:public"].severity == "warning"
    assert found["hosts-blocks"].severity == "info"
    assert [k for k in found if k.startswith("hosts:")]
    assert "randomized MAC" in found["device:DA-11-22-33-44-55"].detail
    assert found["pool:pool.minexmr.com"].severity == "critical"
    assert "capture-port:8.8.8.8:6667" in found and "capture-port:192.168.1.1:6667" not in found


def test_one_finding_per_key_most_severe_first():
    scan = SecurityScan(
        processes=[Proc(1, "xmrig.exe", r"C:\x\xmrig.exe", cpu=90)],
        connections=[
            Conn(
                1,
                "xmrig.exe",
                "10.0.0.2",
                5,
                "1.2.3.4",
                3333,
                "ESTABLISHED",
                hosts=("pool.supportxmr.com",),
            )
        ],
        info=SystemInfo(
            dns=[{"entry": "pool.supportxmr.com", "data": "1.2.3.4"}],
            registry={"rdp": {"fDenyTSConnections": 0}},
        ),
    )
    found = rules.evaluate(scan)
    assert len({f.key for f in found}) == len(found)
    ranks = [{"critical": 0, "warning": 1, "info": 2}[f.severity] for f in found]
    assert ranks == sorted(ranks)


def test_suspicious_location():
    assert rules.suspicious_location(r"C:\Users\me\Downloads\setup.exe") == "the Downloads folder"
    assert rules.suspicious_location(r"C:\ProgramData\x.exe") == "the top of ProgramData"
    assert rules.suspicious_location(r"C:\ProgramData\Vendor\x.exe") == ""
    assert rules.suspicious_location(r'"C:\Users\me\AppData\Roaming\upd.exe" -s') != ""
    assert rules.suspicious_location(r"C:\Users\me\AppData\Roaming\Zoom\bin\Zoom.exe") == ""


# --- Remote Desktop and Tailscale ---------------------------------------------------

RDP_ON = {"rdp": {"fDenyTSConnections": 0}}
TS_RUNNING = {"installed": True, "backend": "Running", "peers": []}


def rdp_conn(remote, port=3389):
    return Conn(4, "svchost.exe", "192.168.1.10", port, remote, 51000, "ESTABLISHED", inbound=True)


@pytest.mark.parametrize(
    "remote, tailscale_info, severity",
    [
        ("100.101.1.2", TS_RUNNING, "warning"),
        ("fd7a:115c:a1e0::2", TS_RUNNING, "warning"),
        ("8.8.4.4", None, "critical"),
        ("192.168.1.37", TS_RUNNING, "critical"),
        ("192.168.1.37", None, "warning"),
        ("192.168.1.37", {"installed": False, "backend": "", "peers": []}, "warning"),
    ],
)
def test_rdp_session_by_source(remote, tailscale_info, severity):
    scan = SecurityScan(
        connections=[rdp_conn(remote)], info=SystemInfo(registry=RDP_ON, tailscale=tailscale_info)
    )
    found = {f.key: f for f in rules.evaluate(scan)}
    session = found[f"session:3389:{remote}"]
    assert session.severity == severity
    assert ("outside Tailscale" in session.title) == (severity == "critical")


def test_rdp_session_on_a_moved_port():
    info = SystemInfo(registry={**RDP_ON, "rdp_tcp": {"PortNumber": 3390}})
    scan = SecurityScan(connections=[rdp_conn("8.8.4.4", 3390)], info=info)
    assert by_key(rules.evaluate(scan), "session:3390:8.8.4.4")[0].severity == "critical"


def test_is_tailscale():
    assert security.is_tailscale("100.64.0.1") and security.is_tailscale("100.127.255.254")
    assert security.is_tailscale("::ffff:100.100.1.1") and security.is_tailscale(
        "fd7a:115c:a1e0::9"
    )
    assert not security.is_tailscale("100.128.0.1") and not security.is_tailscale("192.168.1.2")
    assert not security.is_tailscale("not an ip")


@pytest.mark.parametrize(
    "registry, expected",
    [
        ({**RDP_ON, "rdp_tcp": {"UserAuthentication": 0}}, ["rdp-nla-off"]),
        ({**RDP_ON, "rdp_tcp": {"UserAuthentication": 1}}, []),
        ({"rdp": {"fDenyTSConnections": 1}, "rdp_tcp": {"UserAuthentication": 0}}, []),
        (RDP_ON, []),
        ({}, []),
    ],
)
def test_rdp_nla(registry, expected):
    assert [f.key for f in rules.rdp(SystemInfo(registry=registry))] == expected


def fw_rule(name, remote, enabled=True, inbound=True, allow=True):
    return {
        "name": name,
        "display": name,
        "enabled": enabled,
        "inbound": inbound,
        "allow": allow,
        "remote": remote,
    }


def test_rdp_firewall_scope():
    info = SystemInfo(
        rdp_firewall=[
            fw_rule("RemoteDesktop-UserMode-In-TCP", ["Any"]),
            fw_rule("RemoteDesktop-UserMode-In-UDP", ["100.64.0.0/255.192.0.0"]),
            fw_rule("RemoteDesktop-Shadow-In-TCP", [], enabled=False),
            fw_rule("Narrow", ["100.101.1.2", "100.64.0.0/10"]),
            fw_rule("Mixed", ["100.64.0.0/10", "LocalSubnet"]),
            fw_rule("Range", ["100.64.0.1-100.127.0.1"]),
            fw_rule("TooWide", ["100.0.0.0/8"]),
            fw_rule("Blocked", ["Any"], allow=False),
            fw_rule("Outbound", ["Any"], inbound=False),
        ]
    )
    assert sorted(f.key for f in rules.rdp_firewall(info)) == [
        "rdp-firewall-scope:mixed",
        "rdp-firewall-scope:remotedesktop-usermode-in-tcp",
        "rdp-firewall-scope:toowide",
    ]
    assert all(f.severity == "warning" for f in rules.rdp_firewall(info))
    assert rules.rdp_firewall(SystemInfo()) == []


def test_upnp_mappings():
    def mapping(ext, internal, client="192.168.1.10", proto="TCP", enabled=True):
        return {
            "protocol": proto,
            "external_port": ext,
            "internal_port": internal,
            "client": client,
            "enabled": enabled,
            "description": "x",
        }

    scan = SecurityScan(
        listeners=[
            Listener(7, "web.exe", "0.0.0.0", 8080),
            Listener(8, "db.exe", "127.0.0.1", 5432),
        ],
        info=SystemInfo(
            addresses=["127.0.0.1", "192.168.1.10"],
            upnp=[
                mapping(13389, 3389),
                mapping(80, 8080),
                mapping(51413, 51413),
                mapping(5432, 5432),
                mapping(51413, 51413, proto="UDP"),
                mapping(443, 443, client="192.168.1.37"),
                mapping(22, 22, enabled=False),
            ],
        ),
    )
    found = {f.key: f.severity for f in rules.upnp(scan)}
    info_keys = [k for k in found if k.startswith("upnp-mappings:")]
    assert found["upnp:tcp:13389:3389"] == "critical"
    assert found["upnp:tcp:80:8080"] == "critical"
    assert len(info_keys) == 1 and found[info_keys[0]] == "info"
    assert len(found) == 3
    assert rules.upnp(SecurityScan(info=SystemInfo(addresses=["192.168.1.10"]))) == []
    no_addresses = SecurityScan(info=SystemInfo(upnp=scan.info.upnp))
    assert rules.upnp(no_addresses) == []


def logon(event_id, ip, account="admin", logon_type=3, time="2026-12-20T10:00:00"):
    return {
        "id": event_id,
        "time": time,
        "account": account,
        "domain": "HOST",
        "type": logon_type,
        "ip": ip,
        "workstation": "",
    }


def test_logon_failures_and_rdp_summary():
    events = [logon(4625, "203.0.113.50", account=f"user{i % 3}") for i in range(12)]
    events += [logon(4625, "192.168.1.37") for _ in range(9)]
    events += [logon(4625, "-") for _ in range(30)]
    events += [logon(4624, "100.101.1.2", "gabriel", 10) for _ in range(2)]
    events.append(logon(4624, "192.168.1.37", "admin", 3))
    found = {f.key: f for f in rules.logons(SystemInfo(logons=events))}
    failures = found.pop("logon-failures:203.0.113.50")
    assert failures.severity == "warning" and "12 failed" in failures.title
    assert "user0, user1, user2" in failures.detail
    [(key, summary)] = found.items()
    assert key.startswith("rdp-logons:") and summary.severity == "info"
    assert "HOST\\gabriel from 100.101.1.2 (2x)" in summary.detail
    assert rules.logons(SystemInfo()) == []


def test_rdp_logon_key_changes_with_a_new_source():
    one = rules.logons(SystemInfo(logons=[logon(4624, "100.101.1.2", "me", 10)]))
    two = rules.logons(
        SystemInfo(
            logons=[logon(4624, "100.101.1.2", "me", 10), logon(4624, "100.101.1.3", "me", 10)]
        )
    )
    assert one[0].key != two[0].key


@pytest.mark.parametrize(
    "registry, lockout, expected",
    [
        (RDP_ON, {"threshold": 0}, ["lockout-off"]),
        (RDP_ON, {"threshold": 10}, []),
        ({"rdp": {"fDenyTSConnections": 1}}, {"threshold": 0}, []),
        (RDP_ON, None, []),
    ],
)
def test_lockout(registry, lockout, expected):
    assert [
        f.key for f in rules.lockout(SystemInfo(registry=registry, lockout=lockout))
    ] == expected


@pytest.mark.parametrize(
    "registry, state, lock, expected",
    [
        (RDP_ON, {"installed": False}, None, {"tailscale-down:missing": "warning"}),
        (
            RDP_ON,
            {"installed": True, "backend": "NotRunning"},
            None,
            {"tailscale-down:notrunning": "warning"},
        ),
        (
            RDP_ON,
            {"installed": True, "backend": "NeedsLogin"},
            False,
            {"tailscale-down:needslogin": "warning"},
        ),
        (RDP_ON, TS_RUNNING, True, {}),
        (RDP_ON, TS_RUNNING, False, {"tailnet-lock-off": "info"}),
        ({}, {"installed": False}, None, {}),
        ({}, TS_RUNNING, None, {}),
        (RDP_ON, None, None, {}),
    ],
)
def test_tailscale_health(registry, state, lock, expected):
    info = SystemInfo(registry=registry, tailscale=state, tailnet_lock=lock)
    assert {f.key: f.severity for f in rules.tailscale(info)} == expected


def test_new_tailnet_peers():
    scan = SecurityScan(
        peers=[
            TailnetPeer("nLaptop", "laptop", "laptop.tail1.ts.net", "windows", ("100.101.1.2",)),
            TailnetPeer("nNew", "kali", "kali.tail1.ts.net", "linux", ("100.101.1.9",), new=True),
        ]
    )
    found = rules.tailnet_peers(scan)
    assert [(f.key, f.severity) for f in found] == [("tailnet-peer:nNew", "warning")]
    assert rules.tailnet_peers(SecurityScan()) == []


def test_pc_without_rdp_or_tailscale_gets_no_new_findings():
    info = SystemInfo(
        registry={"rdp": {"fDenyTSConnections": 1}, "rdp_tcp": {"UserAuthentication": 1}},
        rdp_firewall=[fw_rule("RemoteDesktop-UserMode-In-TCP", ["Any"], enabled=False)],
        addresses=["192.168.1.10"],
        lockout={"threshold": 0},
        tailscale={"installed": False, "backend": "", "peers": []},
    )
    assert rules.evaluate(SecurityScan(info=info)) == []


# --- Scheduled-task privilege audit --------------------------------------------------

ADMINS = [
    {"name": "HOST\\Administrator", "sid": "S-1-5-21-1-2-3-500"},
    {"name": "HOST\\gabriel", "sid": "S-1-5-21-1-2-3-1001"},
]
STANDARD_USER = "S-1-5-21-1-2-3-1002"
LOCKED = [
    {"sid": "S-1-5-32-544", "name": "BUILTIN\\Administrators", "owner": True},
    {"sid": "S-1-5-18", "name": "NT AUTHORITY\\SYSTEM", "mask": 0x1F01FF},
    {"sid": "S-1-5-32-544", "name": "BUILTIN\\Administrators", "mask": 0x1F01FF},
]
USERS_CAN_WRITE = [*LOCKED, {"sid": "S-1-5-32-545", "name": "BUILTIN\\Users", "mask": 0x1301BF}]
SYNC = {
    "name": "\\Sync",
    "state": "Ready",
    "execute": r"C:\Python312\python.exe",
    "arguments": r"C:\Scripts\sync.py",
    "user_id": "SYSTEM",
    "run_level": 0,
}


def task_info(task=SYNC, script=LOCKED, folder=LOCKED, admins=ADMINS, python=LOCKED):
    return SystemInfo(
        tasks=[task],
        admins=admins,
        task_acls={
            r"c:\python312\python.exe": python,
            r"c:\python312": LOCKED,
            r"c:\scripts\sync.py": script,
            r"c:\scripts": folder,
        },
    )


def test_writable_script_under_elevated_task_is_critical():
    [f] = rules.task_privilege(task_info(script=USERS_CAN_WRITE))
    assert f.severity == "critical" and f.key == r"task-writable:\sync:c:\scripts\sync.py"
    assert "BUILTIN\\Users" in f.detail and "runs as SYSTEM" in f.detail
    assert f.path == r"C:\Scripts\sync.py"


def test_locked_down_task_has_no_finding():
    assert rules.task_privilege(task_info()) == []
    assert rules.evaluate(SecurityScan(info=task_info())) == []


def test_writable_folder_or_interpreter_counts_too():
    keys = {f.key for f in rules.task_privilege(task_info(folder=USERS_CAN_WRITE))}
    assert keys == {r"task-writable:\sync:c:\scripts"}
    owner = [{"sid": STANDARD_USER, "name": "HOST\\kid", "owner": True}]
    keys = {f.key for f in rules.task_privilege(task_info(python=owner))}
    assert keys == {r"task-writable:\sync:c:\python312\python.exe"}


@pytest.mark.parametrize(
    "principal, elevated",
    [
        ({"user_id": "NT AUTHORITY\\SYSTEM"}, True),
        ({"user_id": "S-1-5-18"}, True),
        ({"user_id": "HOST\\gabriel", "run_level": 0}, True),
        ({"user_id": "gabriel", "run_level": 0}, True),
        ({"user_id": "HOST\\kid", "run_level": 1}, True),
        ({"user_id": "", "group_id": "S-1-5-32-544"}, True),
        ({"user_id": "HOST\\kid", "run_level": 0}, False),
        ({"user_id": "LOCAL SERVICE", "run_level": 0}, False),
        ({"user_id": "", "group_id": "S-1-5-32-545", "run_level": 0}, False),
    ],
)
def test_task_elevated(principal, elevated):
    task = {**SYNC, "run_level": 0, **principal}
    assert bool(rules.task_elevated(task, ADMINS)) == elevated
    found = rules.task_privilege(task_info(task=task, script=USERS_CAN_WRITE))
    assert bool(found) == elevated


def test_task_privilege_skips_disabled_tasks_and_unknown_members():
    disabled = {**SYNC, "state": "Disabled"}
    assert rules.task_privilege(task_info(task=disabled, script=USERS_CAN_WRITE)) == []
    user_owned = [{"sid": STANDARD_USER, "name": "HOST\\kid", "owner": True}]
    assert rules.task_privilege(task_info(script=user_owned))
    assert rules.task_privilege(task_info(script=user_owned, admins=None)) == []
    assert rules.task_privilege(task_info(script=USERS_CAN_WRITE, admins=None))
    admin_owned = [{"sid": ADMINS[1]["sid"], "name": "HOST\\gabriel", "owner": True}]
    assert rules.task_privilege(task_info(script=admin_owned)) == []


def test_missing_acl_data_has_no_finding():
    assert rules.task_privilege(SystemInfo(tasks=[SYNC], admins=ADMINS)) == []
    assert rules.task_privilege(SystemInfo()) == []


HIGHEST = {**SYNC, "user_id": "HOST\\gabriel", "run_level": 1}


@pytest.mark.parametrize(
    "task, expected",
    [
        (HIGHEST, [r"task-highest:\sync"]),
        ({**HIGHEST, "name": "\\Microsoft\\Windows\\X"}, []),
        ({**HIGHEST, "run_level": 0}, []),
        ({**HIGHEST, "user_id": "SYSTEM"}, []),
        ({**HIGHEST, "state": "Disabled"}, []),
        (
            {
                **HIGHEST,
                "execute": r"C:\Program Files\win-sentinel\win-sentinel.exe",
                "arguments": "",
            },
            [],
        ),
        ({**HIGHEST, "execute": "cmd.exe", "arguments": "/c dir"}, []),
    ],
)
def test_task_runlevel(task, expected, monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    found = rules.task_runlevel(SystemInfo(tasks=[task]))
    assert [f.key for f in found] == expected
    assert all(f.severity == "warning" for f in found)


# --- Baseline hardening ---------------------------------------------------------------

DEFENDER_ON = {"realtime": True, "antivirus": True, "signature_age": 1}


def hard_keys(**fields):
    return {f.key: f.severity for f in rules.hardening(SystemInfo(**fields))}


def test_tamper_protection():
    assert hard_keys(defender=DEFENDER_ON, tamper_protected=False) == {
        "defender-tamper-off": "warning"
    }
    assert hard_keys(defender=DEFENDER_ON, tamper_protected=True) == {}
    assert hard_keys(defender=DEFENDER_ON, tamper_protected=None) == {}
    other_av = [{"name": "Other AV", "state": 0x1000}]
    assert hard_keys(defender=DEFENDER_ON, tamper_protected=False, antivirus=other_av) == {}


def test_bitlocker():
    volumes = [
        {"drive": "C:", "protection": "off", "system": True},
        {"drive": "D:", "protection": "off", "system": False},
    ]
    assert hard_keys(bitlocker=volumes) == {"bitlocker-off:c:": "warning"}
    assert hard_keys(bitlocker=[{"drive": "C:", "protection": "on", "system": True}]) == {}
    assert hard_keys(bitlocker=[{"drive": "C:", "protection": "unknown", "system": True}]) == {}
    assert hard_keys(bitlocker=[]) == {}


@pytest.mark.parametrize(
    "registry, expected",
    [
        ({"uac": {"EnableLUA": 0}}, {"uac-off": "critical"}),
        ({"uac": {"EnableLUA": 1}}, {}),
        ({"uac": {}}, {}),
        ({"lsa": {}}, {"lsa-protection-off": "info"}),
        ({"lsa": {"RunAsPPL": 0}}, {"lsa-protection-off": "info"}),
        ({"lsa": {"RunAsPPL": 1}}, {}),
        ({"lsa": {"RunAsPPL": 2}}, {}),
        ({}, {}),
    ],
)
def test_uac_and_lsa(registry, expected):
    assert hard_keys(registry=registry) == expected


def test_smb1_updates_and_guest():
    assert hard_keys(smb1=True) == {"smb1-on": "warning"}
    assert hard_keys(smb1=False) == hard_keys(smb1=None) == {}
    stale = {"last": "2026-10-01", "days": 81, "source": "Windows Update history"}
    found = rules.hardening(SystemInfo(updates=stale))
    assert [(f.key, f.severity) for f in found] == [("updates-stale", "warning")]
    assert "81 days" in found[0].title and "2026-10-01" in found[0].detail
    assert hard_keys(updates={"last": "2026-12-01", "days": 20}) == {}
    assert hard_keys(updates=None) == {}
    assert hard_keys(guest={"name": "Guest", "enabled": True}) == {"guest-enabled": "warning"}
    assert hard_keys(guest={"name": "Guest", "enabled": False}) == hard_keys(guest=None) == {}


def test_private_profile_on_a_shared_network():
    profiles = [
        {"name": "HomeWiFi", "interface": 7, "category": "Private"},
        {"name": "Tailscale", "interface": 12, "category": "Private"},
        {"name": "Office", "interface": 9, "category": "Public"},
    ]
    route = {"interface": 7, "gateway": "192.168.1.1"}
    router = Device("192.168.1.1", "AA-BB-CC-00-11-22", router=True)
    phone = Device("192.168.1.37", "DA-11-22-33-44-55")
    info = SystemInfo(net_profiles=profiles, route=route)
    found = rules.network_profile(SecurityScan(devices=[router, phone], info=info))
    assert [(f.key, f.severity) for f in found] == [("network-private:homewifi", "info")]
    assert rules.network_profile(SecurityScan(devices=[router], info=info)) == []
    assert rules.network_profile(SecurityScan(devices=[router, phone])) == []
    public = [{**profiles[0], "category": "Public"}]
    assert (
        rules.network_profile(SecurityScan(devices=[phone], info=SystemInfo(net_profiles=public)))
        == []
    )


def test_new_group_members():
    scan = SecurityScan(
        new_members=[
            {"group": "S-1-5-32-544", "sid": "S-1-5-21-1-2-3-1005", "name": "HOST\\helper"},
            {"group": "S-1-5-32-555", "sid": "S-1-5-21-1-2-3-1006", "name": ""},
        ]
    )
    found = rules.group_members(scan)
    assert [(f.key, f.severity) for f in found] == [
        ("group-member:S-1-5-32-544:S-1-5-21-1-2-3-1005", "warning"),
        ("group-member:S-1-5-32-555:S-1-5-21-1-2-3-1006", "warning"),
    ]
    assert "Administrators: HOST\\helper" in found[0].title
    assert "Remote Desktop Users: S-1-5-21-1-2-3-1006" in found[1].title
    assert rules.group_members(SecurityScan()) == []


RDP_OFF = {"rdp": {"fDenyTSConnections": 1}}
TS_STOPPED = {"installed": True, "backend": "Stopped", "peers": []}
TS_MISSING = {"installed": False, "backend": "", "peers": []}


def role_keys(role, registry, tailscale):
    info = SystemInfo(registry=registry, tailscale=tailscale)
    return {f.key: f.severity for f in rules.role_checks(info, role)}


@pytest.mark.parametrize(
    "role, registry, tailscale, expected",
    [
        # client: RDP on and Tailscale down are both warnings
        (
            "client",
            RDP_ON,
            TS_STOPPED,
            {"role-client:rdp-enabled": "warning", "role-client:tailscale:stopped": "warning"},
        ),
        ("client", RDP_OFF, TS_MISSING, {"role-client:tailscale:missing": "warning"}),
        ("client", RDP_OFF, TS_RUNNING, {}),
        # host: RDP off is worth knowing; RDP on is the point
        ("host", RDP_OFF, TS_RUNNING, {"role-host:rdp-off": "info"}),
        ("host", RDP_ON, TS_STOPPED, {}),
        # standalone adds nothing
        ("standalone", RDP_ON, TS_MISSING, {}),
        ("standalone", RDP_OFF, TS_STOPPED, {}),
        # missing data: no RDP registry value, no Tailscale data -> no role finding
        ("client", {}, None, {}),
        ("host", {}, None, {}),
    ],
)
def test_role_checks(role, registry, tailscale, expected):
    assert role_keys(role, registry, tailscale) == expected


def test_evaluate_selects_rules_by_role():
    scan = SecurityScan(info=SystemInfo(registry=RDP_ON, tailscale=TS_RUNNING))

    def found(role):
        return {f.key for f in rules.evaluate(scan, role=role)}

    roles = {r: {k for k in found(r) if k.startswith("role-")} for r in rules_roles()}
    assert roles == {"host": set(), "client": {"role-client:rdp-enabled"}, "standalone": set()}
    # the always-on checks are the same whatever the role
    base = found("standalone")
    for role in roles:
        assert found(role) - roles[role] == base


def rules_roles():
    from winsentinel.settings import ROLES

    return ROLES
