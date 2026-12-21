"""Security scan: gathers what is running, who it talks to, what starts with Windows,
how Defender is doing and which devices share the network, then hands it to
``rules.evaluate()`` for the findings.

Sources: psutil (processes, connections, services, addresses), WMI (Defender,
firewall profiles and Remote Desktop rules, network profiles, BitLocker, SMB server,
hotfixes, DNS cache, GPU engines, ARP table, WMI event consumers), the Task Scheduler,
UPnP NAT and Windows Update COM APIs, the Security event log, local accounts and groups
and the lockout policy (NetApi), the registry (winreg), the Tailscale CLI and
WinVerifyTrust for signatures. Nothing here changes the system (the LAN sweep only
sends one empty UDP packet per address so the ARP table fills up). Each source is
independent: one that fails is noted in ``SecurityScan.errors`` and the scan carries
on; a source that isn't there (Tailscale not installed, UPnP off) is no data, not an
error.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import functools
import ipaddress
import logging
import ntpath
import os
import re
import socket
import subprocess
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from winsentinel import capture, secrets, settings, tailscale, winapi, wmi
from winsentinel.report import ALERT, NOTICE, OK, Cancelled, Context, Report, table

logger = logging.getLogger(__name__)

CRITICAL, WARNING, INFO = "critical", "warning", "info"
SEVERITY_RANK = {CRITICAL: 0, WARNING: 1, INFO: 2}
CPU_SAMPLE_SECONDS = 3.0
MAX_SIGNATURE_CHECKS = 400
MAX_SWEEP_HOSTS = 1024


@dataclass(frozen=True)
class Finding:
    severity: str
    category: str
    title: str
    detail: str = ""
    key: str = ""
    pid: int | None = None
    path: str = ""


@dataclass
class Proc:
    pid: int
    name: str
    exe: str = ""
    cmdline: str = ""
    user: str = ""
    cpu: float = 0.0
    gpu: float = 0.0
    signature: str = ""
    signer: str = ""


@dataclass
class Conn:
    pid: int
    process: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    status: str
    inbound: bool = False
    hosts: tuple[str, ...] = ()

    @property
    def external(self) -> bool:
        return is_external(self.remote_ip)


@dataclass
class Listener:
    pid: int
    process: str
    ip: str
    port: int

    @property
    def exposed(self) -> bool:
        return self.ip in ("0.0.0.0", "::")


@dataclass
class Autostart:
    source: str
    name: str
    command: str
    path: str = ""
    enabled: bool = True
    signature: str = ""
    signer: str = ""


@dataclass
class Device:
    ip: str
    mac: str
    name: str = ""
    first_seen: str = ""
    new: bool = False
    router: bool = False

    @property
    def random_mac(self) -> bool:
        return len(self.mac) > 1 and int(self.mac[1], 16) & 0x2 == 0x2


@dataclass
class TailnetPeer:
    id: str
    name: str
    dns: str = ""
    os: str = ""
    ips: tuple[str, ...] = ()
    online: bool = False
    first_seen: str = ""
    new: bool = False


@dataclass
class SystemInfo:
    """What the system collectors returned, section by section."""

    dns: list[dict[str, Any]] = field(default_factory=list)
    tasks: list[dict[str, Any]] = field(default_factory=list)
    startup: list[dict[str, Any]] = field(default_factory=list)
    defender: dict[str, Any] | None = None
    exclusions: list[str] = field(default_factory=list)
    threats: list[dict[str, Any]] = field(default_factory=list)
    antivirus: list[dict[str, Any]] = field(default_factory=list)
    firewall: list[dict[str, Any]] = field(default_factory=list)
    wmi: list[dict[str, Any]] = field(default_factory=list)
    gpu: dict[int, float] = field(default_factory=dict)
    neighbors: list[dict[str, Any]] = field(default_factory=list)
    route: dict[str, Any] | None = None
    registry: dict[str, Any] = field(default_factory=dict)
    hosts_redirects: list[tuple[str, str]] = field(default_factory=list)
    hosts_blocks: int = 0
    addresses: list[str] = field(default_factory=list)
    rdp_firewall: list[dict[str, Any]] | None = None
    upnp: list[dict[str, Any]] = field(default_factory=list)
    logons: list[dict[str, Any]] = field(default_factory=list)
    lockout: dict[str, Any] | None = None
    tailscale: dict[str, Any] | None = None
    tailnet_lock: bool | None = None
    admins: list[dict[str, str]] | None = None
    rdp_users: list[dict[str, str]] | None = None
    tamper_protected: bool | None = None
    net_profiles: list[dict[str, Any]] = field(default_factory=list)
    bitlocker: list[dict[str, Any]] = field(default_factory=list)
    smb1: bool | None = None
    updates: dict[str, Any] | None = None
    guest: dict[str, Any] | None = None
    task_acls: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    secrets: list[secrets.SecretHit] = field(default_factory=list)

    def names_for(self, ip: str) -> tuple[str, ...]:
        names = {
            str(n).lower().rstrip(".")
            for d in self.dns
            if d.get("data") == ip
            for n in (d.get("entry"), d.get("name"))
            if n
        }
        return tuple(sorted(names))


@dataclass
class SecurityScan:
    findings: list[Finding] = field(default_factory=list)
    processes: list[Proc] = field(default_factory=list)
    connections: list[Conn] = field(default_factory=list)
    listeners: list[Listener] = field(default_factory=list)
    autostarts: list[Autostart] = field(default_factory=list)
    devices: list[Device] = field(default_factory=list)
    peers: list[TailnetPeer] = field(default_factory=list)
    new_members: list[dict[str, str]] = field(default_factory=list)
    info: SystemInfo = field(default_factory=SystemInfo)
    capture: capture.CaptureSummary | None = None
    errors: list[str] = field(default_factory=list)
    devices_baselined: bool = False
    peers_baselined: bool = False

    def active(self, ignored: Iterable[str]) -> list[Finding]:
        skip = set(ignored)
        return [f for f in self.findings if f.key not in skip]


def is_external(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    return addr.is_global and not addr.is_multicast


TAILSCALE_NETS = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fd7a:115c:a1e0::/48"),
)


def is_tailscale(ip: str) -> bool:
    """True for a Tailscale (CGNAT 100.64.0.0/10 or fd7a:115c:a1e0::/48) address."""
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr.version == net.version and addr in net for net in TAILSCALE_NETS)


STANDARD_CIMV2 = r"root\StandardCimv2"
DEFENDER_NS = r"root\Microsoft\Windows\Defender"
GPU_QUERY = (
    "SELECT Name, UtilizationPercentage FROM "
    "Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine"
)
THREAT_WINDOW = dt.timedelta(days=30)
TASK_ENUM_HIDDEN = 1
TASK_ACTION_EXEC = 0
NEIGHBOR_GONE = (0, 1)

_GPU_NAME = re.compile(r"pid_(\d+)_", re.IGNORECASE)


def parse_gpu(rows: Iterable[dict[str, Any]]) -> dict[int, float]:
    """Busiest GPU engine per process, as Task Manager shows it."""
    usage: dict[int, float] = {}
    for row in rows:
        m = _GPU_NAME.search(str(row.get("name", "")))
        if not m:
            continue
        pid = int(m.group(1))
        usage[pid] = max(usage.get(pid, 0.0), float(row.get("percent") or 0))
    return usage


def _route() -> list[dict[str, Any]]:
    rows = wmi.query(
        "SELECT InterfaceIndex, NextHop, RouteMetric FROM MSFT_NetRoute "
        "WHERE DestinationPrefix = '0.0.0.0/0'",
        STANDARD_CIMV2,
    )
    if not rows:
        return []
    best = min(rows, key=lambda r: int(r.get("RouteMetric") or 0))
    return [{"interface": int(best["InterfaceIndex"]), "gateway": str(best.get("NextHop") or "")}]


def _gpu() -> list[dict[str, Any]]:
    rows = wmi.sample(GPU_QUERY, gap=1.2)
    return [{"name": r.get("Name"), "percent": r.get("UtilizationPercentage")} for r in rows]


def _dns() -> list[dict[str, Any]]:
    rows = wmi.query("SELECT Entry, Name, Type, Data FROM MSFT_DNSClientCache", STANDARD_CIMV2)
    return [
        {"entry": r.get("Entry"), "name": r.get("Name"), "data": r.get("Data")}
        for r in rows
        if int(r.get("Type") or 0) in (1, 28)
    ]


def _tasks() -> list[dict[str, Any]]:
    service = wmi.dispatch("Schedule.Service")
    service.Connect()
    out: list[dict[str, Any]] = []
    folders = [service.GetFolder("\\")]
    while folders:
        folder = folders.pop()
        for task in folder.GetTasks(TASK_ENUM_HIDDEN):
            try:
                enabled = bool(task.Enabled)
                definition = task.Definition
                principal = definition.Principal
                for action in definition.Actions:
                    if int(action.Type) == TASK_ACTION_EXEC:
                        out.append(
                            {
                                "name": str(task.Path),
                                "state": "Ready" if enabled else "Disabled",
                                "execute": str(action.Path or ""),
                                "arguments": str(action.Arguments or ""),
                                "workdir": str(action.WorkingDirectory or ""),
                                "user_id": str(principal.UserId or ""),
                                "group_id": str(principal.GroupId or ""),
                                "logon_type": int(principal.LogonType or 0),
                                "run_level": int(principal.RunLevel or 0),
                            }
                        )
            except Exception as e:
                logger.debug("Task %s unreadable: %s", getattr(task, "Path", "?"), e)
        folders.extend(folder.GetFolders(0))
    return out


ADMINISTRATORS_SID = "S-1-5-32-544"
RDP_USERS_SID = "S-1-5-32-555"
GROUP_NAMES = {ADMINISTRATORS_SID: "Administrators", RDP_USERS_SID: "Remote Desktop Users"}


def _admins() -> list[dict[str, str]]:
    return group_members(ADMINISTRATORS_SID)


def _rdp_users() -> list[dict[str, str]]:
    return group_members(RDP_USERS_SID)


def group_members(group_sid: str) -> list[dict[str, str]]:
    """Members of a local group (name and SID), found by its well-known SID so a
    translated group name doesn't matter."""
    import win32net
    import win32security

    group = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid(group_sid))[0]
    members: list[dict[str, str]] = []
    resume = 0
    while True:
        rows, _, resume = win32net.NetLocalGroupGetMembers(None, group, 2, resume)
        for m in rows:
            members.append(
                {
                    "name": str(m.get("domainandname") or ""),
                    "sid": win32security.ConvertSidToStringSid(m["sid"]),
                }
            )
        if not resume:
            return members


FILE_WRITE_DATA = 0x2  # also FILE_ADD_FILE on a folder
FILE_APPEND_DATA = 0x4  # also FILE_ADD_SUBDIRECTORY
FILE_WRITE_EA = 0x10
FILE_DELETE_CHILD = 0x40
DELETE = 0x10000
WRITE_DAC = 0x40000
WRITE_OWNER = 0x80000
GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000
WRITE_MASK = (
    FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_ALL
    | GENERIC_WRITE
)
ACCESS_ALLOWED_ACE_TYPE = 0
INHERIT_ONLY_ACE = 0x8


def _sid_name(sid: Any) -> str:
    import win32security

    try:
        name, domain, _ = win32security.LookupAccountSid(None, sid)
    except Exception:
        return str(win32security.ConvertSidToStringSid(sid))
    return f"{domain}\\{name}" if domain else str(name)


def write_access(path: str) -> list[dict[str, Any]]:
    """Who can change ``path``: every allow ACE with a write, delete or permission-change
    right, plus the owner (who can always rewrite the permissions)."""
    import win32security

    sd = win32security.GetNamedSecurityInfo(
        path,
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.OWNER_SECURITY_INFORMATION,
    )
    owner = sd.GetSecurityDescriptorOwner()
    out: list[dict[str, Any]] = [
        {
            "sid": win32security.ConvertSidToStringSid(owner),
            "name": _sid_name(owner),
            "owner": True,
        }
    ]
    dacl = sd.GetSecurityDescriptorDacl()
    if dacl is None:
        return [*out, {"sid": "S-1-1-0", "name": "Everyone (no DACL)", "mask": GENERIC_ALL}]
    for i in range(dacl.GetAceCount()):
        (ace_type, flags), mask, sid = dacl.GetAce(i)[:3]
        if ace_type != ACCESS_ALLOWED_ACE_TYPE or flags & INHERIT_ONLY_ACE:
            continue
        if int(mask) & WRITE_MASK:
            out.append(
                {
                    "sid": win32security.ConvertSidToStringSid(sid),
                    "name": _sid_name(sid),
                    "mask": int(mask) & 0xFFFFFFFF,
                }
            )
    return out


_INTERPRETERS = {
    "python": "python",
    "pythonw": "python",
    "py": "python",
    "pyw": "python",
    "powershell": "powershell",
    "pwsh": "powershell",
    "cmd": "cmd",
    "wscript": "wscript",
    "cscript": "wscript",
}
_PYTHON_VALUE_OPTIONS = {"-W", "-X", "-Q"}


def split_args(text: str) -> list[str]:
    """Windows-style argument split: spaces separate, double quotes group."""
    args: list[str] = []
    current: list[str] = []
    quoted = in_token = False
    for ch in text:
        if ch == '"':
            quoted = not quoted
            in_token = True
        elif ch in " \t" and not quoted:
            if in_token:
                args.append("".join(current))
                current, in_token = [], False
        else:
            current.append(ch)
            in_token = True
    if in_token:
        args.append("".join(current))
    return args


def _script_of(kind: str, args: list[str]) -> str:
    if kind == "python":
        i = 0
        while i < len(args):
            a = args[i]
            if a[:2] in ("-m", "-c"):
                return ""
            if a in _PYTHON_VALUE_OPTIONS:
                i += 2
                continue
            if a.startswith("-") and a != "-":
                i += 1
                continue
            return a
        return ""
    if kind == "powershell":
        for i, a in enumerate(args):
            if a.lower() in ("-file", "-f") and i + 1 < len(args):
                return args[i + 1]
            if a.lower() in ("-command", "-c"):
                m = re.search(r"[A-Za-z]:\\[^\"'&;|]+?\.ps1", " ".join(args[i + 1 :]))
                return m.group(0) if m else ""
            if not a.startswith("-") and a.lower().endswith(".ps1"):
                return a
        return ""
    if kind == "wscript":
        return next((a for a in args if not a.startswith("//")), "")
    return ""


def task_targets(task: dict[str, Any]) -> list[str]:
    """Files a scheduled task runs: the program, plus the script it hands to python,
    powershell, pwsh, cmd /c, wscript or cscript (relative to the working folder)."""
    execute = _expand_env(str(task.get("execute") or "")).strip()
    if not execute:
        return []
    program = command_path(f'"{execute}"' if " " in execute and '"' not in execute else execute)
    targets = [program]
    args = split_args(_expand_env(str(task.get("arguments") or "")))
    workdir = _expand_env(str(task.get("workdir") or ""))
    for _ in range(2):
        stem = ntpath.splitext(ntpath.basename(program))[0].lower()
        kind = _INTERPRETERS.get(stem)
        if kind is None:
            break
        if kind == "cmd":
            switch = next((i for i, a in enumerate(args) if a.lower() in ("/c", "/k")), None)
            if switch is None or switch + 1 >= len(args):
                break
            inner = args[switch + 1 :]
            program = command_path(f'"{inner[0]}"')
            if not ntpath.isabs(program) and workdir:
                program = ntpath.join(workdir, inner[0])
            targets.append(program)
            args = inner[1:]
            continue
        script = _script_of(kind, args)
        if script:
            if not ntpath.isabs(script):
                if not workdir:
                    break
                script = ntpath.join(workdir, script)
            targets.append(ntpath.normpath(script))
        break
    seen: dict[str, str] = {}
    for t in targets:
        seen.setdefault(t.lower(), t)
    return list(seen.values())


def task_acls(tasks: Iterable[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Write access to each file the tasks run and to its folder, by lower-case path."""
    acls: dict[str, list[dict[str, Any]]] = {}
    for task in tasks:
        for target in task_targets(task):
            for path in (target, ntpath.dirname(target)):
                key = path.lower()
                if not path or key in acls or not Path(path).exists():
                    continue
                try:
                    acls[key] = write_access(path)
                except Exception as e:
                    logger.debug("Permissions of %s unreadable: %s", path, e)
    return acls


def startup_folders() -> list[Path]:
    """The user's and the machine's Startup folders, from trusted sources (a program
    running as the user could set %APPDATA% to hide its own Startup entry)."""
    known = trusted_vars()
    return [
        Path(known[var]) / "Microsoft/Windows/Start Menu/Programs" / name
        for var, name in (("APPDATA", "Startup"), ("PROGRAMDATA", "StartUp"))
        if var in known
    ]


def _startup() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    shell = None
    for folder in startup_folders():
        if not folder.is_dir():
            continue
        for item in folder.iterdir():
            if not item.is_file() or item.name.lower() == "desktop.ini":
                continue
            target, arguments = str(item), ""
            if item.suffix.lower() == ".lnk":
                shell = shell or wmi.dispatch("WScript.Shell")
                link = shell.CreateShortcut(str(item))
                target, arguments = str(link.TargetPath or ""), str(link.Arguments or "")
            out.append({"file": str(item), "target": target, "arguments": arguments})
    return out


def _defender() -> list[dict[str, Any]]:
    rows = wmi.query(
        "SELECT AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, "
        "AntivirusSignatureAge FROM MSFT_MpComputerStatus",
        DEFENDER_NS,
    )
    return [
        {
            "service": bool(r.get("AMServiceEnabled")),
            "antivirus": bool(r.get("AntivirusEnabled")),
            "realtime": bool(r.get("RealTimeProtectionEnabled")),
            "signature_age": int(r.get("AntivirusSignatureAge") or 0),
        }
        for r in rows[:1]
    ]


def _exclusions() -> list[str]:
    rows = wmi.query(
        "SELECT ExclusionPath, ExclusionProcess, ExclusionExtension FROM MSFT_MpPreference",
        DEFENDER_NS,
    )
    values: list[str] = []
    for r in rows[:1]:
        for key in ("ExclusionPath", "ExclusionProcess", "ExclusionExtension"):
            values.extend(str(v) for v in (r.get(key) or []) if v)
    return [v for v in values if not v.startswith("N/A")]


def _threats() -> list[dict[str, Any]]:
    names = {
        str(r.get("ThreatID")): str(r.get("ThreatName") or "")
        for r in wmi.query("SELECT ThreatID, ThreatName FROM MSFT_MpThreat", DEFENDER_NS)
    }
    cutoff = dt.datetime.now() - THREAT_WINDOW
    found = []
    for r in wmi.query(
        "SELECT ThreatID, InitialDetectionTime, Resources, ActionSuccess "
        "FROM MSFT_MpThreatDetection",
        DEFENDER_NS,
    ):
        when = wmi.cim_datetime(r.get("InitialDetectionTime"))
        if when is None or when < cutoff:
            continue
        found.append(
            {
                "name": names.get(str(r.get("ThreatID")), ""),
                "time": when.isoformat(timespec="seconds"),
                "resources": "; ".join(str(x) for x in (r.get("Resources") or [])),
                "removed": bool(r.get("ActionSuccess")),
            }
        )
    return sorted(found, key=lambda t: str(t["time"]), reverse=True)[:25]


def _antivirus() -> list[dict[str, Any]]:
    rows = wmi.query(
        "SELECT displayName, productState FROM AntiVirusProduct", r"root\SecurityCenter2"
    )
    return [{"name": r.get("displayName"), "state": int(r.get("productState") or 0)} for r in rows]


def _firewall() -> list[dict[str, Any]]:
    rows = wmi.query("SELECT Name, Enabled FROM MSFT_NetFirewallProfile", STANDARD_CIMV2)
    return [{"name": r.get("Name"), "enabled": int(r.get("Enabled") or 0) != 0} for r in rows]


def _wmi_consumers() -> list[dict[str, Any]]:
    rows = wmi.query("SELECT * FROM __EventConsumer", r"root\subscription")
    return [
        {
            "kind": r.get("__CLASS"),
            "name": r.get("Name"),
            "command": r.get("CommandLineTemplate") or r.get("ExecutablePath") or "",
            "script": r.get("ScriptText") or "",
        }
        for r in rows
    ]


def _neighbors() -> list[dict[str, Any]]:
    rows = wmi.query(
        "SELECT IPAddress, LinkLayerAddress, State, InterfaceIndex FROM MSFT_NetNeighbor "
        "WHERE AddressFamily = 2",
        STANDARD_CIMV2,
    )
    return [
        {
            "ip": r.get("IPAddress"),
            "mac": r.get("LinkLayerAddress"),
            "interface": r.get("InterfaceIndex"),
        }
        for r in rows
        if r.get("LinkLayerAddress") and int(r.get("State") or 0) not in NEIGHBOR_GONE
    ]


RDP_RULE_GROUP = "@FirewallAPI.dll,-28752"
FW_ENABLED, FW_INBOUND, FW_ALLOW = 1, 1, 2


def _wql_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _rdp_firewall() -> list[dict[str, Any]]:
    """Windows Firewall rules of the Remote Desktop group (language-independent name)
    with the remote addresses they allow."""
    rules = wmi.query(
        "SELECT InstanceID, ElementName, DisplayName, Enabled, Direction, Action "
        f"FROM MSFT_NetFirewallRule WHERE RuleGroup = '{_wql_string(RDP_RULE_GROUP)}'",
        STANDARD_CIMV2,
    )
    out = []
    for r in rules:
        instance = str(r.get("InstanceID") or "")
        filters = wmi.query(
            "SELECT RemoteAddress FROM MSFT_NetAddressFilter "
            f"WHERE InstanceID = '{_wql_string(instance)}'",
            STANDARD_CIMV2,
        )
        remote: list[str] = []
        for f in filters:
            value = f.get("RemoteAddress")
            if isinstance(value, list):
                remote.extend(str(v) for v in value if v)
            elif value:
                remote.append(str(value))
        out.append(
            {
                "name": str(r.get("ElementName") or instance),
                "display": str(r.get("DisplayName") or ""),
                "enabled": int(r.get("Enabled") or 0) == FW_ENABLED,
                "inbound": int(r.get("Direction") or 0) == FW_INBOUND,
                "allow": int(r.get("Action") or 0) == FW_ALLOW,
                "remote": remote,
            }
        )
    return out


def _upnp() -> list[dict[str, Any]]:
    """Port mappings the router reports over UPnP; empty when UPnP is off or absent."""
    nat = wmi.dispatch("HNetCfg.NATUPnP")
    mappings = nat.StaticPortMappingCollection
    if mappings is None:
        return []
    out = []
    for m in mappings:
        out.append(
            {
                "protocol": str(m.Protocol or "").upper(),
                "external_port": int(m.ExternalPort or 0),
                "internal_port": int(m.InternalPort or 0),
                "client": str(m.InternalClient or ""),
                "enabled": bool(m.Enabled),
                "description": str(m.Description or ""),
            }
        )
    return out


LOGON_WINDOW_MS = 24 * 3600 * 1000
MAX_LOGON_EVENTS = 5000
LOGON_QUERIES = (
    f"*[System[EventID=4625 and TimeCreated[timediff(@SystemTime) <= {LOGON_WINDOW_MS}]]]",
    f"*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= {LOGON_WINDOW_MS}]]"
    " and EventData[Data[@Name='LogonType']='10']]",
)
_EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
LOGON_FIELDS = ("TargetUserName", "TargetDomainName", "LogonType", "IpAddress", "WorkstationName")


def parse_logon_event(xml_text: str) -> dict[str, Any]:
    """The fields of a 4624 / 4625 event's XML the logon rules use."""
    import xml.etree.ElementTree as ET

    root = ET.fromstring(xml_text)
    system = root.find(f"{_EVENT_NS}System")
    event_id = system.findtext(f"{_EVENT_NS}EventID", "") if system is not None else ""
    created = system.find(f"{_EVENT_NS}TimeCreated") if system is not None else None
    data = {
        str(d.get("Name")): (d.text or "").strip()
        for d in root.iter(f"{_EVENT_NS}Data")
        if d.get("Name") in LOGON_FIELDS
    }
    return {
        "id": int(event_id or 0),
        "time": str(created.get("SystemTime") or "")[:19] if created is not None else "",
        "account": data.get("TargetUserName", ""),
        "domain": data.get("TargetDomainName", ""),
        "type": int(data.get("LogonType") or 0) if data.get("LogonType", "").isdigit() else 0,
        "ip": data.get("IpAddress", ""),
        "workstation": data.get("WorkstationName", ""),
    }


def _logons() -> list[dict[str, Any]]:
    """Failed logons (4625) and Remote Desktop logons (4624, type 10) of the last 24 h."""
    import win32evtlog

    out: list[dict[str, Any]] = []
    for xpath in LOGON_QUERIES:
        flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
        handle = win32evtlog.EvtQuery("Security", flags, xpath)
        read = 0
        while read < MAX_LOGON_EVENTS:
            events = win32evtlog.EvtNext(handle, 100)
            if not events:
                break
            for event in events:
                xml_text = win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
                out.append(parse_logon_event(xml_text))
            read += len(events)
    return out


def _lockout() -> list[dict[str, Any]]:
    import win32net

    modals = win32net.NetUserModalsGet(None, 3)
    return [
        {
            "threshold": int(modals.get("lockout_threshold") or 0),
            "duration": int(modals.get("lockout_duration") or 0),
        }
    ]


def _addresses() -> list[str]:
    import psutil

    return sorted(
        {
            a.address.split("%")[0]
            for addrs in psutil.net_if_addrs().values()
            for a in addrs
            if a.family in (socket.AF_INET, socket.AF_INET6)
        }
    )


def _tailscale() -> list[dict[str, Any]]:
    return [tailscale.status()]


def _tailnet_lock() -> list[bool | None]:
    return [tailscale.lock_enabled()]


def _tamper() -> list[bool]:
    rows = wmi.query("SELECT IsTamperProtected FROM MSFT_MpComputerStatus", DEFENDER_NS)
    return [bool(r.get("IsTamperProtected")) for r in rows[:1]]


NETWORK_CATEGORIES = {0: "Public", 1: "Private", 2: "Domain"}


def _net_profiles() -> list[dict[str, Any]]:
    rows = wmi.query(
        "SELECT Name, InterfaceAlias, InterfaceIndex, NetworkCategory "
        "FROM MSFT_NetConnectionProfile",
        STANDARD_CIMV2,
    )
    return [
        {
            "name": str(r.get("Name") or ""),
            "interface": r.get("InterfaceIndex"),
            "alias": str(r.get("InterfaceAlias") or ""),
            "category": NETWORK_CATEGORIES.get(int(r.get("NetworkCategory") or 0), "Public"),
        }
        for r in rows
    ]


BITLOCKER_NS = r"root\CIMV2\Security\MicrosoftVolumeEncryption"
PROTECTION = {0: "off", 1: "on", 2: "unknown"}


def _bitlocker() -> list[dict[str, Any]]:
    """Encryptable volumes; the namespace is missing on editions without BitLocker."""
    system_drive = str(winapi.windows_dir())[:2].upper()  # not %SystemDrive%: user-settable
    rows = wmi.query(
        "SELECT DriveLetter, ProtectionStatus FROM Win32_EncryptableVolume", BITLOCKER_NS
    )
    return [
        {
            "drive": str(r.get("DriveLetter") or "").upper(),
            "protection": PROTECTION.get(int(r.get("ProtectionStatus") or 0), "unknown"),
            "system": str(r.get("DriveLetter") or "").upper() == system_drive,
        }
        for r in rows
    ]


SMB_NS = r"root\Microsoft\Windows\SMB"


def _smb1() -> list[bool]:
    rows = wmi.query("SELECT EnableSMB1Protocol FROM MSFT_SmbServerConfiguration", SMB_NS)
    return [bool(r.get("EnableSMB1Protocol")) for r in rows[:1]]


UPDATE_HISTORY = 50
WU_INSTALL = 1
WU_SUCCEEDED = (2, 3)


def _as_utc(value: Any) -> dt.datetime | None:
    if not isinstance(value, dt.datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=dt.UTC)
    return value.astimezone(dt.UTC)


def parse_hotfix_date(text: str) -> dt.datetime | None:
    """Win32_QuickFixEngineering.InstalledOn: usually M/D/YYYY, sometimes a hex FILETIME."""
    text = text.strip()
    if not text:
        return None
    if re.fullmatch(r"[0-9a-fA-F]{15,16}", text):
        ticks = int(text, 16)
        return dt.datetime(1601, 1, 1, tzinfo=dt.UTC) + dt.timedelta(microseconds=ticks // 10)
    for fmt in ("%m/%d/%Y", "%Y-%m-%d", "%Y%m%d"):
        try:
            return dt.datetime.strptime(text, fmt).replace(tzinfo=dt.UTC)
        except ValueError:
            continue
    return None


def newest_update(
    history: Iterable[dict[str, Any]], hotfixes: Iterable[dict[str, Any]], now: dt.datetime
) -> dict[str, Any] | None:
    """The newest successful install (Windows Update history first, hotfixes otherwise)
    and how many days ago it was; None when neither source has a date."""
    found = [
        d
        for h in history
        if h.get("operation") == WU_INSTALL and h.get("result") in WU_SUCCEEDED
        for d in [_as_utc(h.get("date"))]
        if d is not None
    ]
    source = "Windows Update history"
    if not found:
        found = [
            d for h in hotfixes for d in [parse_hotfix_date(str(h.get("installed") or ""))] if d
        ]
        source = "installed hotfixes"
    if not found:
        return None
    last = max(found)
    return {
        "last": last.date().isoformat(),
        "days": max(0, ((_as_utc(now) or now) - last).days),
        "source": source,
    }


def _updates() -> list[dict[str, Any]]:
    session = wmi.dispatch("Microsoft.Update.Session")
    searcher = session.CreateUpdateSearcher()
    history: list[dict[str, Any]] = []
    count = int(searcher.GetTotalHistoryCount() or 0)
    if count:
        entries = searcher.QueryHistory(0, min(count, UPDATE_HISTORY))
        for i in range(entries.Count):
            e = entries.Item(i)
            history.append(
                {"date": e.Date, "operation": int(e.Operation), "result": int(e.ResultCode)}
            )
    hotfixes: list[dict[str, Any]] = []
    if not history:
        hotfixes = [
            {"installed": r.get("InstalledOn")}
            for r in wmi.query("SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering")
        ]
    found = newest_update(history, hotfixes, dt.datetime.now(dt.UTC))
    return [found] if found else []


GUEST_RID = 501
UF_ACCOUNTDISABLE = 0x2


def _guest() -> list[dict[str, Any]]:
    """The built-in Guest account (RID 501, whatever it is called)."""
    import win32net

    resume = 0
    while True:
        users, _, resume = win32net.NetUserEnum(None, 3, 0, resume)
        for u in users:
            if int(u.get("user_id") or 0) == GUEST_RID:
                flags = int(u.get("flags") or 0)
                return [
                    {"name": str(u.get("name") or ""), "enabled": not flags & UF_ACCOUNTDISABLE}
                ]
        if not resume:
            return []


COLLECTORS: tuple[tuple[str, Callable[[], Any]], ...] = (
    ("route", _route),
    ("gpu", _gpu),
    ("dns", _dns),
    ("tasks", _tasks),
    ("startup", _startup),
    ("defender", _defender),
    ("exclusions", _exclusions),
    ("threats", _threats),
    ("antivirus", _antivirus),
    ("firewall", _firewall),
    ("wmi", _wmi_consumers),
    ("neighbors", _neighbors),
    ("addresses", _addresses),
    ("rdp_firewall", _rdp_firewall),
    ("upnp", _upnp),
    ("logons", _logons),
    ("lockout", _lockout),
    ("tailscale", _tailscale),
    ("tailnet_lock", _tailnet_lock),
    ("admins", _admins),
    ("rdp_users", _rdp_users),
    ("tamper", _tamper),
    ("net_profiles", _net_profiles),
    ("bitlocker", _bitlocker),
    ("smb1", _smb1),
    ("updates", _updates),
    ("guest", _guest),
)


def _first(rows: list[Any] | None) -> Any:
    return rows[0] if rows else None


def collect_system(ctx: Context) -> tuple[SystemInfo, list[str]]:
    """Run every collector; one that fails becomes an error line, not a failed scan."""
    ctx.progress(
        "Reading Defender, firewall, scheduled tasks, DNS cache, GPU use, Remote Desktop "
        "and Tailscale..."
    )
    data: dict[str, Any] = {}
    errors: list[str] = []
    for name, collect in COLLECTORS:
        ctx.check()
        try:
            data[name] = collect()
        except Exception as e:
            errors.append(f"{name}: {wmi.com_message(e)}")
    defender = data.get("defender") or []
    route = data.get("route") or []
    lockout = data.get("lockout") or []
    tail = data.get("tailscale") or []
    lock = data.get("tailnet_lock") or []
    info = SystemInfo(
        dns=data.get("dns", []),
        tasks=data.get("tasks", []),
        startup=data.get("startup", []),
        defender=defender[0] if defender else None,
        exclusions=data.get("exclusions", []),
        threats=data.get("threats", []),
        antivirus=data.get("antivirus", []),
        firewall=data.get("firewall", []),
        wmi=data.get("wmi", []),
        gpu=parse_gpu(data.get("gpu", [])),
        neighbors=data.get("neighbors", []),
        route=route[0] if route else None,
        addresses=data.get("addresses", []),
        rdp_firewall=data.get("rdp_firewall"),
        upnp=data.get("upnp", []),
        logons=data.get("logons", []),
        lockout=lockout[0] if lockout else None,
        tailscale=tail[0] if tail else None,
        tailnet_lock=lock[0] if lock else None,
        admins=data.get("admins"),
        rdp_users=data.get("rdp_users"),
        tamper_protected=_first(data.get("tamper")),
        net_profiles=data.get("net_profiles", []),
        bitlocker=data.get("bitlocker", []),
        smb1=_first(data.get("smb1")),
        updates=_first(data.get("updates")),
        guest=_first(data.get("guest")),
    )
    try:
        info.task_acls = task_acls(info.tasks)
    except Exception as e:
        errors.append(f"task permissions: {wmi.com_message(e)}")
    return info, errors


def sample_processes(ctx: Context, seconds: float = CPU_SAMPLE_SECONDS) -> list[Proc]:
    """Every process with its CPU use over ``seconds`` (percent of the whole CPU)."""
    import psutil

    ctx.progress("Sampling running programs...")
    seen: list[tuple[Any, dict[str, Any]]] = []
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "username"]):
        try:
            p.cpu_percent(None)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        seen.append((p, p.info))
    ctx.wait(seconds)
    cores = psutil.cpu_count() or 1
    procs: list[Proc] = []
    for p, info in seen:
        try:
            cpu = p.cpu_percent(None) / cores
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            cpu = 0.0
        cmdline = info.get("cmdline") or []
        procs.append(
            Proc(
                pid=int(info["pid"]),
                name=str(info.get("name") or ""),
                exe=str(info.get("exe") or ""),
                cmdline=" ".join(str(c) for c in cmdline),
                user=str(info.get("username") or ""),
                cpu=round(cpu, 1),
            )
        )
    return procs


def network_connections(procs: list[Proc]) -> tuple[list[Conn], list[Listener]]:
    import psutil

    names = {p.pid: p.name for p in procs}
    conns: list[Conn] = []
    listeners: list[Listener] = []
    for c in psutil.net_connections(kind="inet"):
        pid = int(c.pid or 0)
        name = names.get(pid, "")
        if c.status == psutil.CONN_LISTEN and c.laddr:
            listeners.append(Listener(pid, name, c.laddr.ip, c.laddr.port))
        elif c.raddr:
            conns.append(
                Conn(
                    pid,
                    name,
                    c.laddr.ip if c.laddr else "",
                    c.laddr.port if c.laddr else 0,
                    c.raddr.ip,
                    c.raddr.port,
                    str(c.status),
                )
            )
    listening = {(lst.pid, lst.port) for lst in listeners}
    for conn in conns:
        conn.inbound = (conn.pid, conn.local_port) in listening
    return conns, listeners


@functools.cache
def trusted_vars() -> dict[str, str]:
    """Values for the common %VARS% of task and autostart commands, read from sources a
    standard user can't redirect (upper-case names). Anything else comes from the
    environment, which only affects how a path is displayed and checked."""
    out: dict[str, str] = {}
    if not winapi.WINDOWS:
        return out
    windows = winapi.windows_dir()
    out["SYSTEMROOT"] = out["WINDIR"] = str(windows)
    out["SYSTEMDRIVE"] = str(windows)[:2]
    try:
        out["PROGRAMFILES"] = out["PROGRAMW6432"] = str(winapi.known_folder("ProgramFiles"))
        out["PROGRAMDATA"] = out["ALLUSERSPROFILE"] = str(winapi.known_folder("ProgramData"))
    except OSError as e:
        logger.debug("Known folders unreadable: %s", e)
    try:
        profile = winapi.user_profile()
    except OSError as e:
        logger.debug("Profile folder unreadable: %s", e)
    else:
        local = profile / "AppData" / "Local"
        out["USERPROFILE"] = str(profile)
        out["APPDATA"] = str(profile / "AppData" / "Roaming")
        out["LOCALAPPDATA"] = str(local)
        out["TEMP"] = out["TMP"] = str(local / "Temp")
    return out


def _expand_env(text: str) -> str:
    known = trusted_vars()

    def value(m: re.Match[str]) -> str:
        name = m.group(1)
        return known.get(name.upper()) or os.environ.get(name, m.group(0))

    return re.sub(r"%([^%]+)%", value, text)


_EXECUTABLE = re.compile(
    r"\.(exe|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|scr|dll|cpl|msi|lnk)$", re.I
)


def command_path(command: str) -> str:
    """The program a command line starts: quoted path, or the shortest prefix ending in
    an executable extension; bare names resolve to System32 (where Windows finds them)."""
    cmd = _expand_env(command.strip())
    if cmd.startswith("\\SystemRoot\\") or cmd.lower().startswith("\\systemroot\\"):
        cmd = str(winapi.system_root()) + cmd[len("\\SystemRoot") :]
    if cmd.startswith("\\??\\"):
        cmd = cmd[4:]
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        path = cmd[1:end] if end > 0 else cmd[1:]
    else:
        tokens = cmd.split(" ")
        path = tokens[0]
        for i in range(1, len(tokens) + 1):
            candidate = " ".join(tokens[:i]).rstrip(",")
            if _EXECUTABLE.search(candidate):
                path = candidate
                break
    if path and "\\" not in path and "/" not in path:
        path = ntpath.join(str(winapi.system_root()), "System32", path)
    return path


_HKCU, _HKLM = "HKCU", "HKLM"
RUN_KEYS = (
    (_HKCU, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (_HKCU, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (_HKCU, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
    (_HKLM, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (_HKLM, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (_HKLM, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
    (_HKLM, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    (_HKLM, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
)
WINLOGON = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
IFEO = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
APPINIT = r"Software\Microsoft\Windows NT\CurrentVersion\Windows"
INTERNET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
TERMINAL_SERVER = r"System\CurrentControlSet\Control\Terminal Server"
RDP_TCP = TERMINAL_SERVER + r"\WinStations\RDP-Tcp"
UAC_POLICY = r"Software\Microsoft\Windows\CurrentVersion\Policies\System"
LSA = r"System\CurrentControlSet\Control\Lsa"


def _reg_values(hive: str, key: str) -> dict[str, Any]:
    import winreg

    root = winreg.HKEY_CURRENT_USER if hive == _HKCU else winreg.HKEY_LOCAL_MACHINE
    values: dict[str, Any] = {}
    try:
        with winreg.OpenKey(root, key) as k:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(k, i)
                except OSError:
                    break
                values[name] = value
                i += 1
    except OSError:
        pass
    return values


def _reg_subkeys(hive: str, key: str) -> list[str]:
    import winreg

    root = winreg.HKEY_CURRENT_USER if hive == _HKCU else winreg.HKEY_LOCAL_MACHINE
    names: list[str] = []
    try:
        with winreg.OpenKey(root, key) as k:
            i = 0
            while True:
                try:
                    names.append(winreg.EnumKey(k, i))
                except OSError:
                    break
                i += 1
    except OSError:
        pass
    return names


def read_registry() -> dict[str, Any]:
    """Autostart keys and the settings spyware likes to change."""
    if not winapi.WINDOWS:
        return {}
    run = [
        (f"{hive}\\{key}", name, str(value))
        for hive, key in RUN_KEYS
        for name, value in _reg_values(hive, key).items()
        if value
    ]
    debuggers = []
    for sub in _reg_subkeys(_HKLM, IFEO):
        debugger = _reg_values(_HKLM, f"{IFEO}\\{sub}").get("Debugger")
        if debugger:
            debuggers.append((sub, str(debugger)))
    return {
        "run": run,
        "winlogon": _reg_values(_HKLM, WINLOGON),
        "debuggers": debuggers,
        "appinit": _reg_values(_HKLM, APPINIT),
        "proxy": _reg_values(_HKCU, INTERNET_SETTINGS),
        "rdp": _reg_values(_HKLM, TERMINAL_SERVER),
        "rdp_tcp": {
            k: v
            for k, v in _reg_values(_HKLM, RDP_TCP).items()
            if k in ("UserAuthentication", "PortNumber", "SecurityLayer")
        },
        "uac": {k: v for k, v in _reg_values(_HKLM, UAC_POLICY).items() if k == "EnableLUA"},
        "lsa": {k: v for k, v in _reg_values(_HKLM, LSA).items() if k == "RunAsPPL"},
    }


def read_hosts_file(path: Path | None = None) -> tuple[list[tuple[str, str]], int]:
    """(redirects, blocked count) from the hosts file. A redirect sends a name to a real
    address (the classic hijack); a block maps it to 0.0.0.0 / loopback (ad blockers)."""
    path = path or winapi.system_root() / "System32" / "drivers" / "etc" / "hosts"
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [], 0
    redirects: list[tuple[str, str]] = []
    blocks = 0
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) < 2:
            continue
        address, names = parts[0], parts[1:]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        for name in names:
            if name.lower() in ("localhost", "localhost.localdomain", "broadcasthost"):
                continue
            if ip.is_loopback or ip.is_unspecified:
                blocks += 1
            else:
                redirects.append((name, address))
    return redirects, blocks


def autostarts(info: SystemInfo) -> list[Autostart]:
    """Programs that start by themselves: Run keys, Startup folders, scheduled tasks,
    automatic services and WMI event consumers."""
    items: list[Autostart] = []
    for key, name, value in info.registry.get("run", []):
        items.append(Autostart(key, name, _expand_env(value), command_path(value)))
    for s in info.startup:
        command = f'"{s.get("target") or s.get("file")}" {s.get("arguments") or ""}'.strip()
        items.append(
            Autostart(
                "Startup folder",
                ntpath.basename(str(s.get("file") or "")),
                command,
                str(s.get("target") or s.get("file") or ""),
            )
        )
    for t in info.tasks:
        execute = str(t.get("execute") or "")
        command = f'"{_expand_env(execute)}" {t.get("arguments") or ""}'.strip()
        items.append(
            Autostart(
                "Scheduled task",
                str(t.get("name") or ""),
                command,
                command_path(execute),
                enabled=str(t.get("state")) != "Disabled",
            )
        )
    for consumer in info.wmi:
        if consumer.get("name") == "SCM Event Log Consumer":
            continue
        command = str(consumer.get("command") or consumer.get("script") or "")
        items.append(
            Autostart(
                f"WMI {consumer.get('kind') or 'consumer'}",
                str(consumer.get("name") or ""),
                command,
                command_path(command) if consumer.get("command") else "",
            )
        )
    items.extend(services())
    return items


def services() -> list[Autostart]:
    if not winapi.WINDOWS:
        return []
    import psutil

    items: list[Autostart] = []
    for service in psutil.win_service_iter():
        try:
            s = service.as_dict()
        except Exception as e:
            logger.debug("Service %s unreadable: %s", service.name(), e)
            continue
        if s.get("start_type") != "automatic" or not s.get("binpath"):
            continue
        binpath = str(s["binpath"])
        items.append(
            Autostart(
                "Service",
                f"{s.get('display_name') or s.get('name')} ({s.get('name')})",
                binpath,
                command_path(binpath),
            )
        )
    return items


def check_signatures(file_paths: Iterable[str], ctx: Context) -> dict[str, tuple[str, str]]:
    """{lower-case path: (signed | unsigned | invalid | unknown, signer)}."""
    unique = sorted({p.lower(): p for p in file_paths if p}.values(), key=str.lower)
    unique = [p for p in unique if Path(p).is_file()][:MAX_SIGNATURE_CHECKS]
    if not unique or not winapi.WINDOWS:
        return {}
    from winsentinel import authenticode

    ctx.progress(f"Checking digital signatures of {len(unique)} programs...")
    result: dict[str, tuple[str, str]] = {}
    for i, path in enumerate(unique):
        if i % 20 == 0:
            ctx.check()
        result[path.lower()] = authenticode.verify(path)
    return result


def local_network() -> tuple[str, ipaddress.IPv4Network] | None:
    """(this PC's IPv4, its subnet) on the interface that carries the default route."""
    import psutil

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            ip = str(s.getsockname()[0])
    except OSError:
        return None
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family == socket.AF_INET and a.address == ip and a.netmask:
                net = ipaddress.ip_network(f"{ip}/{a.netmask}", strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    return ip, net
    return None


def sweep_lan(ctx: Context) -> tuple[str, ipaddress.IPv4Network] | None:
    """Send one empty UDP packet (discard port) to each address so the ARP table lists
    every device that is up. Subnets bigger than /22 are limited to this PC's /24."""
    found = local_network()
    if found is None:
        return None
    ip, net = found
    if net.num_addresses > MAX_SWEEP_HOSTS:
        net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
    ctx.progress(f"Looking for devices on {net}...")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        for host in net.hosts():
            try:
                s.sendto(b"", (str(host), 9))
            except OSError:
                continue
    return ip, net


def _reverse_names(ips: list[str], timeout: float = 3.0) -> dict[str, str]:
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=32)
    futures = {pool.submit(socket.gethostbyaddr, ip): ip for ip in ips}
    names: dict[str, str] = {}
    try:
        for fut in concurrent.futures.as_completed(futures, timeout=timeout):
            try:
                names[futures[fut]] = fut.result()[0]
            except OSError:
                continue
    except concurrent.futures.TimeoutError:
        pass
    pool.shutdown(wait=False, cancel_futures=True)
    return names


def normalize_mac(mac: str) -> str:
    return mac.strip().upper().replace(":", "-")


def lan_devices(
    info: SystemInfo,
    network: tuple[str, ipaddress.IPv4Network] | None,
    known: dict[str, Any] | None,
    now: dt.datetime,
    resolve: bool = True,
) -> tuple[list[Device], dict[str, Any]]:
    """Devices from the ARP table on the default-route network, marked new when their MAC
    wasn't seen before. Returns the devices and the updated known-devices table; with no
    table yet (first scan) everything is recorded as known."""
    own_ip, net = network if network else ("", None)
    interface = info.route.get("interface") if info.route else None
    gateway = str(info.route.get("gateway") or "") if info.route else ""
    devices: dict[str, Device] = {}
    for n in info.neighbors:
        ip, mac = str(n.get("ip") or ""), normalize_mac(str(n.get("mac") or ""))
        if not ip or not mac or mac in ("FF-FF-FF-FF-FF-FF", "00-00-00-00-00-00") or ip == own_ip:
            continue
        if interface is not None and n.get("interface") not in (None, interface):
            continue
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if addr.is_multicast or (
            net is not None and (addr not in net or addr == net.broadcast_address)
        ):
            continue
        devices[mac] = Device(ip, mac, router=ip == gateway)
    names = _reverse_names([d.ip for d in devices.values()]) if resolve and devices else {}
    first_scan = known is None
    table_ = dict(known or {})
    stamp = now.isoformat(timespec="seconds")
    for mac, device in devices.items():
        device.name = names.get(device.ip, "")
        entry = table_.get(mac)
        if isinstance(entry, dict):
            device.first_seen = str(entry.get("first_seen") or "")
        else:
            device.first_seen = stamp
            device.new = not first_scan
            entry = {"first_seen": stamp}
        entry.update(ip=device.ip, name=device.name or entry.get("name", ""), last_seen=stamp)
        table_[mac] = entry
    ordered = sorted(devices.values(), key=lambda d: ipaddress.IPv4Address(d.ip))
    return ordered, table_


def tailnet_peers(
    info: SystemInfo, known: dict[str, Any] | None, now: dt.datetime
) -> tuple[list[TailnetPeer], dict[str, Any]] | None:
    """Tailnet peers marked new when their node ID wasn't seen before, and the updated
    known-peers table; None unless Tailscale is running (no peer list to trust). With no
    table yet (first scan) every peer is recorded as known."""
    ts = info.tailscale
    if not ts or ts.get("backend") != tailscale.RUNNING:
        return None
    first_scan = known is None
    table_ = dict(known or {})
    stamp = now.isoformat(timespec="seconds")
    peers: list[TailnetPeer] = []
    for raw in ts.get("peers") or []:
        node = str(raw.get("id") or "")
        if not node:
            continue
        peer = TailnetPeer(
            node,
            str(raw.get("name") or ""),
            str(raw.get("dns") or ""),
            str(raw.get("os") or ""),
            tuple(str(ip) for ip in raw.get("ips") or []),
            bool(raw.get("online")),
        )
        entry = table_.get(node)
        if isinstance(entry, dict):
            peer.first_seen = str(entry.get("first_seen") or "")
        else:
            peer.first_seen = stamp
            peer.new = not first_scan
            entry = {"first_seen": stamp}
        entry.update(name=peer.name, dns=peer.dns, os=peer.os, last_seen=stamp)
        table_[node] = entry
        peers.append(peer)
    return peers, table_


def group_changes(
    info: SystemInfo, known: dict[str, Any] | None, now: dt.datetime
) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """Members of Administrators and Remote Desktop Users not seen before, and the updated
    known-members table. A group seen for the first time is recorded, not reported; a
    group whose members couldn't be read keeps its old entry."""
    table_ = {g: dict(m) for g, m in (known or {}).items() if isinstance(m, dict)}
    stamp = now.isoformat(timespec="seconds")
    new: list[dict[str, str]] = []
    for group_sid, members in ((ADMINISTRATORS_SID, info.admins), (RDP_USERS_SID, info.rdp_users)):
        if members is None:
            continue
        first = group_sid not in table_
        seen = table_.setdefault(group_sid, {})
        for m in members:
            sid = str(m.get("sid") or "")
            if not sid:
                continue
            if sid not in seen:
                seen[sid] = {"name": str(m.get("name") or ""), "first_seen": stamp}
                if not first:
                    new.append({"group": group_sid, "sid": sid, "name": str(m.get("name") or "")})
    return new, table_


def _apply_signatures(scan: SecurityScan, sigs: dict[str, tuple[str, str]]) -> None:
    for p in scan.processes:
        if p.exe and p.exe.lower() in sigs:
            p.signature, p.signer = sigs[p.exe.lower()]
    for a in scan.autostarts:
        if a.path and a.path.lower() in sigs:
            a.signature, a.signer = sigs[a.path.lower()]


def _interesting_paths(scan: SecurityScan) -> list[str]:
    from winsentinel import rules

    paths_: list[str] = []
    talking = {c.pid for c in scan.connections if c.external or c.inbound}
    exposed = {lst.pid for lst in scan.listeners if lst.exposed}
    for p in scan.processes:
        if p.exe and (p.pid in talking or p.pid in exposed or p.cpu >= 10 or p.gpu >= 10):
            paths_.append(p.exe)
    for a in scan.autostarts:
        if a.path and (a.source != "Service" or not rules.in_windows_dir(a.path)):
            paths_.append(a.path)
    return paths_


def scan(
    ctx: Context,
    *,
    capture_seconds: int | None = None,
    lan_sweep: bool = True,
    secret_folders: Iterable[str] = (),
    role: str = "standalone",
) -> SecurityScan:
    """Run every check and evaluate the findings. Known network devices are updated in
    state.json; ``capture_seconds`` adds a packet capture (needs administrator);
    ``secret_folders`` are searched for plaintext secrets; ``role`` (host / client /
    standalone) adds that role's checks."""
    from winsentinel import rules

    result = SecurityScan()
    try:
        result.processes = sample_processes(ctx)
    except ImportError as e:
        result.errors.append(f"process list unavailable: {e}")
    try:
        result.connections, result.listeners = network_connections(result.processes)
    except Exception as e:
        result.errors.append(f"connections unavailable: {e}")
    network = None
    if lan_sweep:
        try:
            network = sweep_lan(ctx)
        except OSError as e:
            result.errors.append(f"network sweep failed: {e}")
    if winapi.WINDOWS:
        result.info, errors = collect_system(ctx)
        result.errors.extend(errors)
        result.info.registry = read_registry()
        result.info.hosts_redirects, result.info.hosts_blocks = read_hosts_file()
    folders = [f for f in secret_folders if f]
    if folders:
        try:
            result.info.secrets, errors = secrets.scan_folders(folders, ctx)
            result.errors.extend(errors)
        except Cancelled:
            raise
        except Exception as e:
            result.errors.append(f"secret scan failed: {type(e).__name__}")
    ctx.check()
    for p in result.processes:
        p.gpu = result.info.gpu.get(p.pid, 0.0)
    for c in result.connections:
        c.hosts = result.info.names_for(c.remote_ip)
    try:
        result.autostarts = autostarts(result.info)
    except Exception as e:
        result.errors.append(f"autostart list incomplete: {e}")
    try:
        _apply_signatures(result, check_signatures(_interesting_paths(result), ctx))
    except Exception as e:
        result.errors.append(f"signature check failed: {e}")

    if lan_sweep:
        known = settings.load_state().get("known_devices")
        table_known = known if isinstance(known, dict) else None
        result.devices, table_ = lan_devices(result.info, network, table_known, dt.datetime.now())
        if result.devices:
            result.devices_baselined = table_known is None
            settings.save_state(known_devices=table_)

    if result.info.admins is not None or result.info.rdp_users is not None:
        known_groups = settings.load_state().get("known_group_members")
        result.new_members, group_table = group_changes(
            result.info,
            known_groups if isinstance(known_groups, dict) else None,
            dt.datetime.now(),
        )
        settings.save_state(known_group_members=group_table)

    known_peers = settings.load_state().get("known_tailnet_peers")
    peers_known = known_peers if isinstance(known_peers, dict) else None
    tailnet = tailnet_peers(result.info, peers_known, dt.datetime.now())
    if tailnet is not None:
        result.peers, peer_table = tailnet
        result.peers_baselined = peers_known is None
        settings.save_state(known_tailnet_peers=peer_table)

    if capture_seconds:
        found = network or local_network()
        if found is None:
            result.errors.append("packet capture: no network connection")
        else:
            result.capture = capture.capture(capture_seconds, found[0], ctx)
            if result.capture.error:
                result.errors.append(result.capture.error)

    result.findings = rules.evaluate(result, own_pid=os.getpid(), role=role)
    for f in result.findings:
        ctx.item(f)
    logger.info(
        "Security scan: %d finding(s), %d connection(s), %d device(s)",
        len(result.findings),
        len(result.connections),
        len(result.devices),
    )
    return result


def report(result: SecurityScan, ignored: Iterable[str] = ()) -> Report:
    findings = sorted(result.active(ignored), key=lambda f: SEVERITY_RANK[f.severity])
    critical = sum(f.severity == CRITICAL for f in findings)
    warnings = sum(f.severity == WARNING for f in findings)
    parts: list[str] = []
    rows: list[tuple[str, ...]]
    if findings:
        rows = [(f.severity.upper(), f.category, f.title, f.detail) for f in findings]
        parts.append("Findings:\n" + table(rows, ("Level", "Area", "Finding", "Details")))
    else:
        parts.append("No findings.")
    skip = set(ignored)
    hidden = [f for f in result.findings if f.key in skip]
    if hidden:
        rows = [(f.severity.upper(), f.title, f.key) for f in hidden]
        parts.append(
            f"Trusted findings, hidden ({len(hidden)}; the Trust list is kept in settings.json, "
            "which this Windows account can change):\n" + table(rows, ("Level", "Finding", "Key"))
        )
    top = sorted(result.processes, key=lambda p: p.cpu + p.gpu, reverse=True)[:10]
    if top:
        rows = [
            (p.name, str(p.pid), f"{p.cpu:.0f}%", f"{p.gpu:.0f}%", p.signature, p.exe) for p in top
        ]
        parts.append(
            "Busiest programs:\n" + table(rows, ("Program", "PID", "CPU", "GPU", "Signed", "Path"))
        )
    external = [c for c in result.connections if c.external]
    if external:
        rows = [
            (
                c.process,
                str(c.pid),
                f"{c.remote_ip}:{c.remote_port}",
                ", ".join(c.hosts[:2]),
                "in" if c.inbound else "out",
            )
            for c in external[:60]
        ]
        parts.append(
            f"Internet connections ({len(external)}):\n"
            + table(rows, ("Program", "PID", "Remote", "Name", "Dir"))
        )
    exposed = [lst for lst in result.listeners if lst.exposed]
    if exposed:
        rows = [(lst.process, str(lst.pid), str(lst.port)) for lst in exposed]
        parts.append("Open ports (all interfaces):\n" + table(rows, ("Program", "PID", "Port")))
    if result.devices:
        rows = [
            (d.ip, d.mac, d.name, "NEW" if d.new else "", "router" if d.router else "")
            for d in result.devices
        ]
        parts.append("Network devices:\n" + table(rows, ("IP", "MAC", "Name", "", "")))
        if result.devices_baselined:
            parts.append(
                f"First scan: {len(result.devices)} device(s) recorded as known; "
                "new ones will be reported from now on."
            )
    if result.peers:
        rows = [
            (p.name, p.dns, ", ".join(p.ips[:2]), p.os, "online" if p.online else "", "NEW" * p.new)
            for p in result.peers
        ]
        parts.append(
            "Tailnet devices:\n" + table(rows, ("Name", "DNS name", "Address", "OS", "", ""))
        )
        if result.peers_baselined:
            parts.append(
                f"First scan: {len(result.peers)} tailnet device(s) recorded as known; "
                "new ones will be reported from now on."
            )
    if result.capture and not result.capture.error:
        cap = result.capture
        rows = [(f"{ip}:{port}", str(n)) for ip, port, n in cap.destinations[:20]]
        parts.append(
            f"Packet capture ({cap.seconds} s, {cap.file}):\n"
            + table(rows, ("Destination", "Packets"))
        )
        rows = [(name, str(n)) for name, n in cap.dns[:20]]
        parts.append("Names looked up:\n" + table(rows, ("Name", "Queries")))
    if result.errors:
        parts.append("Checks that could not run:\n" + "\n".join(f"- {e}" for e in result.errors))
    if critical:
        severity, subject = (
            ALERT,
            f"[ALERT] Security scan: {critical} critical, {warnings} warning(s)",
        )
    elif warnings:
        severity, subject = NOTICE, f"Security scan: {warnings} warning(s)"
    else:
        severity, subject = OK, "Security scan: nothing suspicious"
    return Report("security", subject, "\n\n".join(parts), severity, result)


def end_process(pid: int) -> str:
    """Terminate a process (and wait briefly). Returns an error message or ''."""
    import psutil

    try:
        proc = psutil.Process(pid)
        proc.terminate()
        proc.wait(5)
    except psutil.NoSuchProcess:
        return ""
    except (psutil.AccessDenied, psutil.TimeoutExpired) as e:
        return str(e) or type(e).__name__
    return ""


def mpcmdrun() -> Path:
    return winapi.known_folder("ProgramFiles") / "Windows Defender" / "MpCmdRun.exe"


def defender_quick_scan(ctx: Context) -> Report:
    """Run a Microsoft Defender quick scan (MpCmdRun) and report what it found."""
    exe = mpcmdrun()
    if not winapi.WINDOWS or not exe.exists():
        return Report("defender", "Defender scan: Microsoft Defender not found", "", NOTICE)
    ctx.progress("Microsoft Defender quick scan running (a few minutes)...")
    started = dt.datetime.now()
    proc = subprocess.Popen(
        [str(exe), "-Scan", "-ScanType", "1"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        **winapi.no_window(),
    )
    while proc.poll() is None:
        if ctx.stopped:
            proc.kill()
            ctx.check()
        time.sleep(0.5)
    try:
        found = [t for t in _threats() if t["time"] >= started.isoformat(timespec="seconds")]
    except Exception as e:
        logger.debug("Could not read Defender detections: %s", e)
        found = []
    if proc.returncode not in (0, 2):
        return Report(
            "defender", "Defender scan FAILED", f"MpCmdRun exit code {proc.returncode}", ALERT
        )
    if found or proc.returncode == 2:
        lines = [f"- {t['name'] or 'threat'}: {t['resources']}" for t in found]
        return Report(
            "defender",
            f"[ALERT] Defender found {len(found) or 'some'} threat(s)",
            "\n".join(
                lines
                + ["", "See Windows Security > Virus & threat protection > Protection history."]
            ),
            ALERT,
        )
    return Report("defender", "Defender quick scan: no threats", "", OK)
