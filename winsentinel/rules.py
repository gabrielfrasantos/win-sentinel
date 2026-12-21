"""Turn a security scan's raw data into findings. Pure functions, no system calls, so
every rule is testable with hand-made data.

Severity: critical = very likely malicious (miner running, fake system program,
encoded script at startup); warning = needs a look (remote-access tool, program
online from a temp folder, Defender exclusions); info = worth knowing.
"""

from __future__ import annotations

import hashlib
import ipaddress
import ntpath
import re
from collections import Counter, defaultdict
from collections.abc import Iterable

from winsentinel import indicators as ind
from winsentinel import tailscale as ts
from winsentinel import winapi
from winsentinel.security import (
    ADMINISTRATORS_SID,
    CRITICAL,
    GROUP_NAMES,
    INFO,
    SEVERITY_RANK,
    WARNING,
    Autostart,
    Conn,
    Finding,
    Proc,
    SecurityScan,
    SystemInfo,
    is_external,
    is_tailscale,
    task_targets,
)

BUSY_CPU = 30.0
BUSY_GPU = 50.0
STALE_SIGNATURE_DAYS = 7
STALE_UPDATES_DAYS = 30
UNTRUSTED = ("unsigned", "invalid")
IDLE_PROCESSES = {"system idle process", "idle", "system", "registry", "memory compression"}
RDP_PORT = 3389
LOGON_FAILURES = 10
NO_SOURCE = ("", "-", "127.0.0.1", "::1")

_LOCATIONS = (
    (re.compile(r"\\appdata\\local\\temp\\", re.I), "a temp folder"),
    (re.compile(r"\\windows\\temp\\", re.I), "the Windows temp folder"),
    (re.compile(r"\\downloads\\", re.I), "the Downloads folder"),
    (re.compile(r"\\\$recycle\.bin\\", re.I), "the Recycle Bin"),
    (re.compile(r"\\users\\public\\", re.I), "the Public user folder"),
    (
        re.compile(r"\\programdata\\[^\\\"]+\.(?:exe|dll|scr|bat|cmd|ps1|vbs|js)\b", re.I),
        "the top of ProgramData",
    ),
    (
        re.compile(
            r"\\appdata\\(?:roaming|local|locallow)\\[^\\\"]+\.(?:exe|dll|scr|bat|cmd|ps1|vbs|js)\b",
            re.I,
        ),
        "the top of AppData",
    ),
)


def suspicious_location(text: str) -> str:
    """Where malware likes to live, if ``text`` (a path or command line) points there."""
    for pattern, where in _LOCATIONS:
        if pattern.search(text or ""):
            return where
    return ""


def _root() -> str:
    return ntpath.normcase(str(winapi.system_root()))


def in_windows_dir(path: str) -> bool:
    return ntpath.normcase(path).startswith(_root() + "\\")


def system_dir_ok(path: str) -> bool:
    """True for the folders the real Windows system programs run from."""
    root = _root()
    folder = ntpath.dirname(ntpath.normcase(path))
    return folder in (root, root + "\\system32", root + "\\syswow64") or folder.startswith(
        root + "\\winsxs\\"
    )


def _short(text: str, n: int = 160) -> str:
    return text if len(text) <= n else text[: n - 3] + "..."


def _digest(items: Iterable[str]) -> str:
    return hashlib.sha1("\n".join(sorted(items)).encode()).hexdigest()[:12]


def _label(p: Proc | None, conn: Conn | None = None) -> str:
    if p is not None:
        return f"{p.name} (PID {p.pid})"
    if conn is not None:
        return f"{conn.process or 'unknown program'} (PID {conn.pid})"
    return "unknown program"


def miners(procs: Iterable[Proc]) -> list[Finding]:
    out = []
    for p in procs:
        by_name = ind.program_key(p.exe or p.name) in ind.MINER_PROGRAMS
        by_cmd = bool(ind.MINER_COMMAND_LINE.search(p.cmdline))
        if not (by_name or by_cmd):
            continue
        why = "known miner program" if by_name else "mining options on its command line"
        out.append(
            Finding(
                CRITICAL,
                "Crypto-miner",
                f"Crypto-miner running: {_label(p)}",
                f"{why}; CPU {p.cpu:.0f}%, GPU {p.gpu:.0f}%; {_short(p.exe or p.cmdline)}",
                f"miner:{(p.exe or p.name).lower()}",
                p.pid,
                p.exe,
            )
        )
    return out


def pools(scan: SecurityScan, procs: dict[int, Proc]) -> list[Finding]:
    out = []
    connected: set[str] = set()
    for c in scan.connections:
        hits = [h for h in c.hosts if ind.is_pool_domain(h)]
        if not hits:
            continue
        connected.update(hits)
        p = procs.get(c.pid)
        out.append(
            Finding(
                CRITICAL,
                "Crypto-miner",
                f"Connected to a mining pool: {hits[0]}",
                f"{_label(p, c)} -> {c.remote_ip}:{c.remote_port}",
                f"pool:{hits[0]}",
                c.pid,
                p.exe if p else "",
            )
        )
    for entry in scan.info.dns:
        for name in (entry.get("entry"), entry.get("name")):
            host = str(name or "").lower().rstrip(".")
            if host and host not in connected and ind.is_pool_domain(host):
                connected.add(host)
                out.append(
                    Finding(
                        WARNING,
                        "Crypto-miner",
                        f"This PC looked up a mining pool: {host}",
                        "found in the DNS cache: a program (or a web page) contacted it recently",
                        f"pool:{host}",
                    )
                )
    return out


def ports(scan: SecurityScan, procs: dict[int, Proc]) -> list[Finding]:
    out = []
    for c in scan.connections:
        reason = ind.SUSPICIOUS_PORTS.get(c.remote_port)
        if not reason or c.inbound or not c.external:
            continue
        p = procs.get(c.pid)
        untrusted = p is not None and (p.signature in UNTRUSTED or bool(suspicious_location(p.exe)))
        hosts = f" ({', '.join(c.hosts[:2])})" if c.hosts else ""
        out.append(
            Finding(
                CRITICAL if untrusted else WARNING,
                "Network",
                f"{_label(p, c)} connects to port {c.remote_port}: {reason}",
                f"{c.remote_ip}:{c.remote_port}{hosts}",
                f"port:{ind.program_key(p.exe if p else c.process)}:{c.remote_port}",
                c.pid,
                p.exe if p else "",
            )
        )
    return out


def inbound(scan: SecurityScan, procs: dict[int, Proc]) -> list[Finding]:
    out = []
    for c in scan.connections:
        if not c.inbound or c.status != "ESTABLISHED" or c.remote_ip.startswith("127."):
            continue
        if c.remote_ip in ("::1",) or c.remote_ip.startswith("::ffff:127."):
            continue
        p = procs.get(c.pid)
        if c.local_port == rdp_port(scan.info):
            out.append(_rdp_session(scan.info, c, p))
            continue
        service = ind.REMOTE_ACCESS_PORTS.get(c.local_port)
        if service:
            out.append(
                Finding(
                    WARNING,
                    "Remote access",
                    f"Someone is connected to this PC by {service} from {c.remote_ip}",
                    f"{_label(p, c)} on port {c.local_port}",
                    f"session:{c.local_port}:{c.remote_ip}",
                    c.pid,
                    p.exe if p else "",
                )
            )
        elif c.external:
            out.append(
                Finding(
                    WARNING,
                    "Network",
                    f"Inbound connection from the internet to {_label(p, c)}",
                    f"{c.remote_ip}:{c.remote_port} -> port {c.local_port}",
                    f"inbound:{ind.program_key(p.exe if p else c.process)}:{c.local_port}",
                    c.pid,
                    p.exe if p else "",
                )
            )
    return out


def rdp_enabled(info: SystemInfo) -> bool:
    return (info.registry.get("rdp") or {}).get("fDenyTSConnections") == 0


def rdp_port(info: SystemInfo) -> int:
    port = (info.registry.get("rdp_tcp") or {}).get("PortNumber")
    return port if isinstance(port, int) and 0 < port < 65536 else RDP_PORT


def tailscale_installed(info: SystemInfo) -> bool:
    return bool(info.tailscale and info.tailscale.get("installed"))


def _rdp_session(info: SystemInfo, c: Conn, p: Proc | None) -> Finding:
    """A Remote Desktop session: expected over Tailscale; from anywhere else it is critical
    when it came from the internet or this PC uses Tailscale (so RDP should only be there)."""
    key = f"session:{c.local_port}:{c.remote_ip}"
    where = f"{_label(p, c)} on port {c.local_port}"
    if is_tailscale(c.remote_ip):
        return Finding(
            WARNING,
            "Remote access",
            f"Someone is connected to this PC by Remote Desktop from {c.remote_ip} (Tailscale)",
            where,
            key,
            c.pid,
            p.exe if p else "",
        )
    if c.external or tailscale_installed(info):
        return Finding(
            CRITICAL,
            "Remote access",
            f"RDP is reachable outside Tailscale: session from {c.remote_ip}",
            f"{where}; limit the Remote Desktop firewall rules to 100.64.0.0/10",
            key,
            c.pid,
            p.exe if p else "",
        )
    return Finding(
        WARNING,
        "Remote access",
        f"Someone is connected to this PC by Remote Desktop from {c.remote_ip}",
        where,
        key,
        c.pid,
        p.exe if p else "",
    )


def remote_tools(procs: Iterable[Proc]) -> list[Finding]:
    out = []
    for p in procs:
        key = ind.program_key(p.exe or p.name)
        tool = ind.REMOTE_ACCESS_TOOLS.get(key)
        if tool:
            out.append(
                Finding(
                    WARNING,
                    "Remote access",
                    f"Remote-access tool running: {tool}",
                    f"{p.exe or p.name}; fine if you installed it (Trust it to stop this warning)",
                    f"remote:{key}",
                    p.pid,
                    p.exe,
                )
            )
    return out


def masquerade(procs: Iterable[Proc]) -> list[Finding]:
    out = []
    for p in procs:
        if ind.program_key(p.name) in ind.SYSTEM_PROCESSES and p.exe and not system_dir_ok(p.exe):
            out.append(
                Finding(
                    CRITICAL,
                    "Malware",
                    f"Fake system program: {_label(p)}",
                    f"runs from {p.exe}; the real {p.name} lives in the Windows folder",
                    f"fake:{p.exe.lower()}",
                    p.pid,
                    p.exe,
                )
            )
    return out


def online_programs(scan: SecurityScan, procs: dict[int, Proc]) -> list[Finding]:
    talking: dict[int, list[Conn]] = defaultdict(list)
    for c in scan.connections:
        if c.external:
            talking[c.pid].append(c)
    out = []
    for pid, conns in talking.items():
        p = procs.get(pid)
        if p is None or not p.exe:
            continue
        remote = ", ".join(sorted({f"{c.remote_ip}:{c.remote_port}" for c in conns})[:3])
        where = suspicious_location(p.exe)
        if where:
            out.append(
                Finding(
                    CRITICAL if p.signature in UNTRUSTED else WARNING,
                    "Network",
                    f"Program running from {where} is online: {_label(p)}",
                    f"{p.exe} -> {remote}",
                    f"online:{p.exe.lower()}",
                    pid,
                    p.exe,
                )
            )
        elif p.signature == "invalid":
            out.append(
                Finding(
                    WARNING,
                    "Network",
                    f"Program with a broken signature is online: {_label(p)}",
                    f"{p.exe} -> {remote}",
                    f"online:{p.exe.lower()}",
                    pid,
                    p.exe,
                )
            )
        elif p.signature == "unsigned":
            out.append(
                Finding(
                    INFO,
                    "Network",
                    f"Unsigned program is online: {_label(p)}",
                    f"{p.exe} -> {remote}",
                    f"online:{p.exe.lower()}",
                    pid,
                    p.exe,
                )
            )
    return out


def busy_programs(procs: Iterable[Proc], own_pid: int) -> list[Finding]:
    out = []
    for p in procs:
        if p.pid in (0, 4, own_pid) or p.name.lower() in IDLE_PROCESSES or not p.exe:
            continue
        busy = []
        if p.cpu >= BUSY_CPU:
            busy.append(f"{p.cpu:.0f}% CPU")
        if p.gpu >= BUSY_GPU:
            busy.append(f"{p.gpu:.0f}% GPU")
        if not busy or p.signature == "signed":
            continue
        where = suspicious_location(p.exe)
        what = "Unsigned" if p.signature in UNTRUSTED else "Unverified"
        out.append(
            Finding(
                CRITICAL if where and p.signature in UNTRUSTED else WARNING,
                "Crypto-miner",
                f"{what} program using {' and '.join(busy)}: {_label(p)}",
                f"{p.exe}; hidden miners look like this. Make sure you know the program",
                f"busy:{p.exe.lower()}",
                p.pid,
                p.exe,
            )
        )
    return out


def listeners(scan: SecurityScan, procs: dict[int, Proc]) -> list[Finding]:
    open_ports: dict[int, set[int]] = defaultdict(set)
    for lst in scan.listeners:
        if lst.exposed and lst.pid not in (0, 4):
            open_ports[lst.pid].add(lst.port)
    out = []
    for pid, port_set in open_ports.items():
        p = procs.get(pid)
        if p is None or not p.exe:
            continue
        where = suspicious_location(p.exe)
        if not where and p.signature not in UNTRUSTED:
            continue
        why = f"runs from {where}" if where else f"is {p.signature}"
        port_list = ", ".join(str(x) for x in sorted(port_set)[:6])
        out.append(
            Finding(
                WARNING,
                "Network",
                f"Program that {why} accepts network connections: {_label(p)}",
                f"{p.exe}; listening on port(s) {port_list}",
                f"listen:{p.exe.lower()}",
                pid,
                p.exe,
            )
        )
    return out


def autostarts(items: Iterable[Autostart]) -> list[Finding]:
    out = []
    for a in items:
        if not a.enabled:
            continue
        key = f"autostart:{a.source}:{a.name}".lower()
        where_from = f"{a.source}: {_short(a.command, 200)}"
        if ind.MALICIOUS_COMMAND.search(a.command):
            out.append(
                Finding(
                    CRITICAL,
                    "Autostart",
                    f"Encoded or downloading script starts automatically: {a.name}",
                    where_from,
                    key,
                    path=a.path,
                )
            )
            continue
        if a.source.startswith("WMI"):
            out.append(
                Finding(
                    WARNING,
                    "Autostart",
                    f"WMI event consumer: {a.name}",
                    f"{where_from} (rarely used legitimately; popular with fileless malware)",
                    key,
                    path=a.path,
                )
            )
            continue
        where = suspicious_location(a.command) or suspicious_location(a.path)
        if where:
            out.append(
                Finding(
                    CRITICAL if a.signature in UNTRUSTED else WARNING,
                    "Autostart",
                    f"Starts automatically from {where}: {a.name}",
                    where_from,
                    key,
                    path=a.path,
                )
            )
        elif ind.HIDDEN_COMMAND.search(a.command):
            out.append(
                Finding(
                    WARNING,
                    "Autostart",
                    f"Hidden PowerShell window starts automatically: {a.name}",
                    where_from,
                    key,
                    path=a.path,
                )
            )
        elif a.signature == "invalid":
            out.append(
                Finding(
                    WARNING,
                    "Autostart",
                    f"Program with a broken signature starts automatically: {a.name}",
                    where_from,
                    key,
                    path=a.path,
                )
            )
        elif a.signature == "unsigned":
            out.append(
                Finding(
                    INFO,
                    "Autostart",
                    f"Unsigned program starts automatically: {a.name}",
                    where_from,
                    key,
                    path=a.path,
                )
            )
    return out


def registry(info: SystemInfo) -> list[Finding]:
    reg = info.registry
    out = []
    winlogon = reg.get("winlogon") or {}
    shell = str(winlogon.get("Shell") or "").strip()
    if shell and shell.lower() not in ("explorer.exe", r"c:\windows\explorer.exe"):
        out.append(
            Finding(
                CRITICAL,
                "Malware",
                "The Windows logon shell was changed",
                f"Winlogon Shell = {shell} (normally explorer.exe)",
                f"winlogon-shell:{shell.lower()}",
            )
        )
    userinit = str(winlogon.get("Userinit") or "").strip().rstrip(",").strip()
    if userinit and not ntpath.normcase(userinit).endswith(r"\system32\userinit.exe"):
        out.append(
            Finding(
                CRITICAL,
                "Malware",
                "Windows logon starts an extra program",
                f"Winlogon Userinit = {userinit}",
                f"winlogon-userinit:{userinit.lower()}",
            )
        )
    for image, debugger in reg.get("debuggers") or []:
        out.append(
            Finding(
                WARNING,
                "Autostart",
                f"Starting {image} runs another program instead",
                f"Image File Execution Options debugger: {debugger} "
                "(Process Explorer and debuggers set this legitimately)",
                f"ifeo:{str(image).lower()}:{str(debugger).lower()}",
            )
        )
    appinit = reg.get("appinit") or {}
    dlls = str(appinit.get("AppInit_DLLs") or "").strip()
    if dlls and appinit.get("LoadAppInit_DLLs") == 1:
        out.append(
            Finding(
                WARNING,
                "Autostart",
                "DLLs are injected into every program (AppInit_DLLs)",
                dlls,
                f"appinit:{dlls.lower()}",
            )
        )
    proxy = reg.get("proxy") or {}
    server = str(proxy.get("ProxyServer") or "").strip()
    if proxy.get("ProxyEnable") == 1 and server:
        out.append(
            Finding(
                WARNING,
                "Network",
                f"A system proxy is set: {server}",
                "web traffic goes through it; fine if it is your company's or VPN's",
                f"proxy:{server.lower()}",
            )
        )
    pac = str(proxy.get("AutoConfigURL") or "").strip()
    if pac:
        out.append(
            Finding(
                WARNING,
                "Network",
                "Web traffic is routed by a proxy script",
                f"AutoConfigURL = {pac}",
                f"pac:{pac.lower()}",
            )
        )
    rdp = reg.get("rdp") or {}
    if rdp.get("fDenyTSConnections") == 0:
        out.append(
            Finding(
                INFO,
                "Remote access",
                "Remote Desktop is enabled",
                "anyone with your password can sign in remotely; turn it off in Settings if unused",
                "rdp-enabled",
            )
        )
    return out


def rdp(info: SystemInfo) -> list[Finding]:
    """Remote Desktop settings: NLA (sign in before a session starts)."""
    if not rdp_enabled(info):
        return []
    if (info.registry.get("rdp_tcp") or {}).get("UserAuthentication") != 0:
        return []
    return [
        Finding(
            WARNING,
            "Remote access",
            "Remote Desktop accepts sessions without Network Level Authentication",
            "anyone who reaches the port gets a Windows sign-in screen before proving who "
            "they are; turn on 'Require devices to use Network Level Authentication'",
            "rdp-nla-off",
        )
    ]


def _scope_entry_tailscale(entry: str) -> bool:
    start, sep, end = entry.partition("-")
    try:
        if sep:
            return is_tailscale(start.strip()) and is_tailscale(end.strip())
        net = ipaddress.ip_network(entry.strip(), strict=False)
    except ValueError:
        return False
    return is_tailscale(str(net.network_address)) and is_tailscale(str(net.broadcast_address))


def scope_is_tailscale(remote: Iterable[str]) -> bool:
    """True when every remote address of a firewall rule is inside the Tailscale ranges
    (``Any``, ``LocalSubnet`` and the like are not)."""
    entries = [str(e) for e in remote if str(e).strip()]
    return bool(entries) and all(_scope_entry_tailscale(e) for e in entries)


def rdp_firewall(info: SystemInfo) -> list[Finding]:
    out = []
    for r in info.rdp_firewall or []:
        if not (r.get("enabled") and r.get("inbound") and r.get("allow")):
            continue
        remote = [str(x) for x in r.get("remote") or []]
        if scope_is_tailscale(remote):
            continue
        name = str(r.get("name") or "")
        out.append(
            Finding(
                WARNING,
                "Remote access",
                f"Remote Desktop firewall rule allows more than Tailscale: "
                f"{r.get('display') or name}",
                f"remote addresses: {', '.join(remote) or 'Any'}; set the rule's scope to "
                "100.64.0.0/10 so only your tailnet can reach Remote Desktop",
                f"rdp-firewall-scope:{name.lower()}",
            )
        )
    return out


def upnp(scan: SecurityScan) -> list[Finding]:
    """Router port forwards (UPnP) to this PC: to Remote Desktop or a listening port is
    critical (the port is open to the internet), the rest are listed."""
    own = {a.lower() for a in scan.info.addresses}
    if not own:
        return []
    reachable = {a for a in own if not ipaddress.ip_address(a.split("%")[0]).is_loopback}
    listening = {lst.port for lst in scan.listeners if lst.exposed or lst.ip.lower() in reachable}
    port = rdp_port(scan.info)
    out = []
    others = []
    for m in scan.info.upnp:
        if not m.get("enabled") or str(m.get("client") or "").lower() not in own:
            continue
        proto = str(m.get("protocol") or "").upper()
        ext, internal = int(m.get("external_port") or 0), int(m.get("internal_port") or 0)
        mapping = f"{proto} {ext} -> {m.get('client')}:{internal}"
        exposed = internal in (port, RDP_PORT) or ext in (port, RDP_PORT)
        if exposed or (proto == "TCP" and internal in listening):
            what = "Remote Desktop" if exposed else f"port {internal}"
            out.append(
                Finding(
                    CRITICAL,
                    "Network",
                    f"The router forwards internet traffic to {what} on this PC",
                    f"UPnP mapping {mapping} ({m.get('description') or 'no description'}); "
                    "remove it in the router and turn UPnP off",
                    f"upnp:{proto.lower()}:{ext}:{internal}",
                )
            )
        else:
            others.append(mapping)
    if others:
        out.append(
            Finding(
                INFO,
                "Network",
                f"The router forwards {len(others)} other port(s) to this PC (UPnP)",
                "; ".join(others[:8]),
                f"upnp-mappings:{_digest(others)}",
            )
        )
    return out


def logons(info: SystemInfo) -> list[Finding]:
    """Failed sign-ins per source address and a summary of Remote Desktop sign-ins."""
    out = []
    failures: dict[str, list[dict[str, object]]] = defaultdict(list)
    sessions: Counter[str] = Counter()
    for e in info.logons:
        ip = str(e.get("ip") or "").strip()
        if e.get("id") == 4625 and ip not in NO_SOURCE:
            failures[ip].append(e)
        elif e.get("id") == 4624 and e.get("type") == 10:
            account = (
                f"{e.get('domain')}\\{e.get('account')}" if e.get("domain") else e.get("account")
            )
            sessions[f"{account} from {ip or 'unknown'}"] += 1
    for ip, events in sorted(failures.items()):
        if len(events) < LOGON_FAILURES:
            continue
        accounts = sorted({str(e.get("account") or "?") for e in events})
        last = max(str(e.get("time") or "") for e in events)
        where = "Tailscale" if is_tailscale(ip) else "internet" if is_external(ip) else "local"
        out.append(
            Finding(
                WARNING,
                "Remote access",
                f"{len(events)} failed sign-ins from {ip} ({where}) in the last 24 h",
                f"accounts tried: {', '.join(accounts[:5])}; last at {last}. "
                "Someone may be guessing passwords",
                f"logon-failures:{ip}",
            )
        )
    if sessions:
        summary = "; ".join(f"{who} ({n}x)" for who, n in sorted(sessions.items()))
        out.append(
            Finding(
                INFO,
                "Remote access",
                f"{sum(sessions.values())} Remote Desktop sign-in(s) in the last 24 h",
                _short(summary, 300),
                f"rdp-logons:{_digest(sessions)}",
            )
        )
    return out


def lockout(info: SystemInfo) -> list[Finding]:
    if info.lockout is None or not rdp_enabled(info):
        return []
    if int(info.lockout.get("threshold") or 0) != 0:
        return []
    return [
        Finding(
            WARNING,
            "Remote access",
            "Accounts never lock after wrong passwords",
            "with Remote Desktop on, passwords can be guessed without limit; set an account "
            "lockout threshold (for example 10) in Local Security Policy",
            "lockout-off",
        )
    ]


def tailscale(info: SystemInfo) -> list[Finding]:
    t = info.tailscale
    if t is None:
        return []
    out = []
    backend = str(t.get("backend") or "")
    if rdp_enabled(info) and (not t.get("installed") or backend != ts.RUNNING):
        state = "missing" if not t.get("installed") else backend.lower() or "unknown"
        why = (
            "Tailscale is not installed"
            if state == "missing"
            else f"Tailscale is not connected (state: {backend or 'unknown'})"
        )
        out.append(
            Finding(
                WARNING,
                "Remote access",
                f"Remote Desktop is on but {why[0].lower()}{why[1:]}",
                "Remote Desktop is meant to be reached over Tailscale only; start Tailscale "
                "and sign in, or turn Remote Desktop off",
                f"tailscale-down:{state}",
            )
        )
    if t.get("installed") and backend == ts.RUNNING and info.tailnet_lock is False:
        out.append(
            Finding(
                INFO,
                "Remote access",
                "Tailnet Lock is off",
                "with Tailnet Lock, a new device needs a signature from one of your trusted "
                "devices, not just the coordination server's approval",
                "tailnet-lock-off",
            )
        )
    return out


def tailnet_peers(scan: SecurityScan) -> list[Finding]:
    return [
        Finding(
            WARNING,
            "Network devices",
            f"New device in your tailnet: {p.name or p.dns or p.id}",
            f"{p.dns or p.name}  {', '.join(p.ips[:2])}  {p.os}; it can reach this PC "
            "over Tailscale. Remove it in the Tailscale admin console if you don't know it",
            f"tailnet-peer:{p.id}",
        )
        for p in scan.peers
        if p.new
    ]


SYSTEM_ACCOUNTS = {"system", "nt authority\\system", "localsystem", "s-1-5-18"}
SERVICE_ACCOUNTS = {
    "local service",
    "localservice",
    "nt authority\\local service",
    "nt authority\\localservice",
    "s-1-5-19",
    "network service",
    "networkservice",
    "nt authority\\network service",
    "nt authority\\networkservice",
    "s-1-5-20",
}
ADMIN_GROUPS = {"s-1-5-32-544", "administrators", "builtin\\administrators"}
TRUSTED_WRITERS = {
    "S-1-5-18",  # SYSTEM
    "S-1-5-32-544",  # Administrators
    "S-1-3-0",  # CREATOR OWNER
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",  # TrustedInstaller
}
NON_ADMIN_GROUPS = {
    "S-1-1-0",  # Everyone
    "S-1-5-11",  # Authenticated Users
    "S-1-5-32-545",  # Users
    "S-1-5-32-546",  # Guests
    "S-1-5-4",  # INTERACTIVE
    "S-1-5-7",  # ANONYMOUS LOGON
}
RUNLEVEL_HIGHEST = 1
_PROGRAM_FILES = re.compile(r"^[a-z]:\\program files( \(x86\))?\\", re.I)


def _matches_admin(principal: str, admins: list[dict[str, str]] | None) -> bool:
    p = principal.strip().lower()
    if not p or admins is None:
        return False
    for m in admins:
        name, sid = m.get("name", "").lower(), m.get("sid", "").lower()
        if p in (name, sid) or (name and "\\" not in p and name.rsplit("\\", 1)[-1] == p):
            return True
    return False


def task_elevated(task: dict[str, object], admins: list[dict[str, str]] | None) -> str:
    """Why a task runs elevated (as SYSTEM, as an administrator, with highest privileges),
    or '' when it doesn't (or that can't be told)."""
    user = str(task.get("user_id") or "").strip().lower()
    group = str(task.get("group_id") or "").strip().lower()
    if user in SYSTEM_ACCOUNTS:
        return "runs as SYSTEM"
    if task.get("run_level") == RUNLEVEL_HIGHEST:
        return "runs with highest privileges"
    if group in ADMIN_GROUPS or _matches_admin(user, admins):
        return "runs as an administrator"
    return ""


def non_admin_writer(entry: dict[str, object], admins: list[dict[str, str]] | None) -> bool:
    """A principal that isn't an administrator: Everyone, Users, Authenticated Users and
    the like, or a user account outside Administrators (only when the members are known)."""
    sid = str(entry.get("sid") or "").upper()
    if sid in TRUSTED_WRITERS:
        return False
    if sid in NON_ADMIN_GROUPS:
        return True
    if admins is None or not sid.startswith("S-1-5-21-"):
        return False
    return sid not in {m.get("sid", "").upper() for m in admins}


def task_privilege(info: SystemInfo) -> list[Finding]:
    """An elevated task whose program, script or their folder a non-admin can change:
    anyone who can change it runs code with the task's rights."""
    out = []
    for t in info.tasks:
        if str(t.get("state")) == "Disabled":
            continue
        why = task_elevated(t, info.admins)
        if not why:
            continue
        name = str(t.get("name") or "")
        for target in task_targets(t):
            for path, verb in ((target, "change"), (ntpath.dirname(target), "add files to")):
                writers = [
                    e
                    for e in info.task_acls.get(path.lower(), [])
                    if non_admin_writer(e, info.admins)
                ]
                if not writers:
                    continue
                who = sorted({str(e.get("name") or e.get("sid")) for e in writers})
                out.append(
                    Finding(
                        CRITICAL,
                        "Scheduled task",
                        f"Elevated task runs a file non-admins can {verb}: {name}",
                        f"the task {why}; {', '.join(who[:4])} can {verb} {path}. Anyone "
                        "using that account gets the task's rights: remove their write access",
                        f"task-writable:{name.lower()}:{path.lower()}",
                        path=target,
                    )
                )
    return out


def _system_owned(path: str) -> bool:
    return in_windows_dir(path) or bool(_PROGRAM_FILES.match(path))


def task_runlevel(info: SystemInfo) -> list[Finding]:
    """Your own tasks (outside \\Microsoft\\) that run your scripts with highest privileges."""
    out = []
    for t in info.tasks:
        name = str(t.get("name") or "")
        user = str(t.get("user_id") or "").strip().lower()
        if (
            str(t.get("state")) == "Disabled"
            or name.lower().startswith("\\microsoft\\")
            or t.get("run_level") != RUNLEVEL_HIGHEST
            or user in SYSTEM_ACCOUNTS | SERVICE_ACCOUNTS
        ):
            continue
        mine = [p for p in task_targets(t) if not _system_owned(p)]
        if not mine:
            continue
        out.append(
            Finding(
                WARNING,
                "Scheduled task",
                f"Task runs your script with highest privileges: {name}",
                f"{_short(', '.join(mine), 200)}; if it doesn't need administrator, untick "
                "'Run with highest privileges' so a bug or a bad dependency can't take over the PC",
                f"task-highest:{name.lower()}",
                path=mine[-1],
            )
        )
    return out


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def plaintext_secrets(info: SystemInfo) -> list[Finding]:
    """Likely secrets in the folders the user asked to scan: file, kind and lines only."""
    out = []
    for hit in info.secrets:
        lines = ", ".join(str(n) for n in hit.lines[:10]) + (" ..." if len(hit.lines) > 10 else "")
        out.append(
            Finding(
                WARNING,
                "Secrets",
                f"Possible plaintext secret ({hit.kind}): {ntpath.basename(hit.path)}",
                f"{hit.path}, line(s) {lines}; anything that can read this file can use it. "
                "Keep it in Windows Credential Manager or a file only your account can read",
                f"secret:{hit.path.lower()}:{_slug(hit.kind)}",
                path=hit.path,
            )
        )
    return out


def _antivirus_on(state: int) -> bool:
    return bool(state & 0x1000)


def _other_antivirus(info: SystemInfo) -> list[str]:
    return [
        str(a.get("name"))
        for a in info.antivirus
        if _antivirus_on(int(a.get("state") or 0)) and "defender" not in str(a.get("name")).lower()
    ]


def defender(info: SystemInfo) -> list[Finding]:
    out = []
    others = _other_antivirus(info)
    d = info.defender
    if d is None:
        if info.antivirus and not any(
            _antivirus_on(int(a.get("state") or 0)) for a in info.antivirus
        ):
            out.append(
                Finding(
                    WARNING,
                    "Antivirus",
                    "No active antivirus",
                    "Windows Security reports every antivirus as off",
                    "no-antivirus",
                )
            )
    else:
        if not d.get("realtime") and not others:
            out.append(
                Finding(
                    WARNING,
                    "Antivirus",
                    "Microsoft Defender real-time protection is off",
                    "turn it on in Windows Security > Virus & threat protection",
                    "defender-realtime-off",
                )
            )
        age = int(d.get("signature_age") or 0)
        if d.get("antivirus") and age > STALE_SIGNATURE_DAYS:
            out.append(
                Finding(
                    WARNING,
                    "Antivirus",
                    f"Defender's virus definitions are {age} days old",
                    "run Windows Update",
                    "defender-stale",
                )
            )
    if info.exclusions:
        out.append(
            Finding(
                WARNING,
                "Antivirus",
                f"Defender skips {len(info.exclusions)} excluded location(s) or program(s)",
                "; ".join(info.exclusions[:6])
                + ". Malware adds itself here; remove any you don't recognize",
                f"defender-exclusions:{_digest(x.lower() for x in info.exclusions)}",
            )
        )
    for t in info.threats:
        removed = bool(t.get("removed"))
        name = str(t.get("name") or "threat")
        out.append(
            Finding(
                WARNING if removed else CRITICAL,
                "Antivirus",
                f"Defender detected {name}" + ("" if removed else " (NOT removed)"),
                f"{t.get('time')}: {_short(str(t.get('resources') or ''))}",
                f"threat:{name.lower()}:{t.get('time')}",
            )
        )
    return out


def hardening(info: SystemInfo) -> list[Finding]:
    """Baseline Windows settings: Tamper Protection, BitLocker, UAC, SMBv1, LSA protection,
    Windows Update age and the Guest account. Each is skipped when its source had no data."""
    out = []
    d = info.defender
    if (
        info.tamper_protected is False
        and d is not None
        and d.get("antivirus")
        and not _other_antivirus(info)
    ):
        out.append(
            Finding(
                WARNING,
                "Antivirus",
                "Defender Tamper Protection is off",
                "malware running as administrator can switch Defender off; turn on Tamper "
                "Protection in Windows Security > Virus & threat protection settings",
                "defender-tamper-off",
            )
        )
    for v in info.bitlocker:
        if v.get("system") and v.get("protection") == "off":
            drive = str(v.get("drive") or "")
            out.append(
                Finding(
                    WARNING,
                    "Encryption",
                    f"BitLocker is off on the system drive {drive}",
                    "anyone who takes the disk (or boots another system) can read everything "
                    "on it, saved passwords and API keys included",
                    f"bitlocker-off:{drive.lower()}",
                )
            )
    uac = (info.registry.get("uac") or {}).get("EnableLUA")
    if uac == 0:
        out.append(
            Finding(
                CRITICAL,
                "Hardening",
                "User Account Control is off",
                "every program you start runs as administrator without asking (EnableLUA = 0); "
                "malware sometimes does this. Turn UAC back on and restart",
                "uac-off",
            )
        )
    if info.smb1:
        out.append(
            Finding(
                WARNING,
                "Network",
                "SMBv1 file sharing is on",
                "the protocol WannaCry spread through; turn off 'SMB 1.0/CIFS File Sharing "
                "Support' in Windows Features",
                "smb1-on",
            )
        )
    lsa = info.registry.get("lsa")
    if isinstance(lsa, dict) and lsa.get("RunAsPPL") not in (1, 2):
        out.append(
            Finding(
                INFO,
                "Hardening",
                "LSA protection is off",
                "turning on Local Security Authority protection (Windows Security > Device "
                "security > Core isolation) makes stealing sign-in secrets from memory harder",
                "lsa-protection-off",
            )
        )
    u = info.updates
    if u is not None and int(u.get("days") or 0) >= STALE_UPDATES_DAYS:
        out.append(
            Finding(
                WARNING,
                "Hardening",
                f"No Windows update installed for {u.get('days')} days",
                f"last on {u.get('last')} ({u.get('source')}); run Windows Update",
                "updates-stale",
            )
        )
    g = info.guest
    if g is not None and g.get("enabled"):
        out.append(
            Finding(
                WARNING,
                "Accounts",
                f"The Guest account is enabled ({g.get('name') or 'Guest'})",
                "anyone can sign in to it without a password; disable it",
                "guest-enabled",
            )
        )
    return out


def network_profile(scan: SecurityScan) -> list[Finding]:
    """A Private profile on a network other people's devices share: Public is safer
    (no discovery, stricter firewall)."""
    others = [d for d in scan.devices if not d.router]
    if not others:
        return []
    interface = scan.info.route.get("interface") if scan.info.route else None
    out = []
    for p in scan.info.net_profiles:
        if p.get("category") != "Private":
            continue
        if interface is not None and p.get("interface") not in (None, interface):
            continue
        name = str(p.get("name") or p.get("alias") or "network")
        out.append(
            Finding(
                INFO,
                "Network",
                f"This PC trusts the network '{name}' (Private profile)",
                f"{len(others)} other device(s) share it; set it to Public in Settings > "
                "Network & internet so they can't discover this PC or its shares",
                f"network-private:{name.lower()}",
            )
        )
    return out


def group_members(scan: SecurityScan) -> list[Finding]:
    return [
        Finding(
            WARNING,
            "Accounts",
            f"New member of {GROUP_NAMES.get(m['group'], m['group'])}: {m['name'] or m['sid']}",
            f"{m['sid']}; "
            + (
                "it can do anything on this PC"
                if m["group"] == ADMINISTRATORS_SID
                else "it can sign in by Remote Desktop"
            )
            + ". Remove it if you didn't add it",
            f"group-member:{m['group']}:{m['sid']}",
        )
        for m in scan.new_members
    ]


def firewall(info: SystemInfo) -> list[Finding]:
    return [
        Finding(
            WARNING,
            "Network",
            f"Windows Firewall is off for the {p.get('name')} network profile",
            "turn it on in Windows Security > Firewall & network protection",
            f"firewall:{str(p.get('name')).lower()}",
        )
        for p in info.firewall
        if not p.get("enabled")
    ]


def hosts_file(info: SystemInfo) -> list[Finding]:
    out = []
    if info.hosts_redirects:
        sample = ", ".join(f"{n} -> {ip}" for n, ip in info.hosts_redirects[:5])
        out.append(
            Finding(
                WARNING,
                "Network",
                f"The hosts file redirects {len(info.hosts_redirects)} name(s)",
                f"{sample}; spyware uses this to send you to fake sites",
                f"hosts:{_digest(f'{n} {ip}' for n, ip in info.hosts_redirects)}",
            )
        )
    if info.hosts_blocks:
        out.append(
            Finding(
                INFO,
                "Network",
                f"The hosts file blocks {info.hosts_blocks} name(s)",
                "usually an ad or telemetry blocker",
                "hosts-blocks",
            )
        )
    return out


def devices(scan: SecurityScan) -> list[Finding]:
    out = []
    for d in scan.devices:
        if not d.new:
            continue
        note = "; randomized MAC (phone, tablet or laptop)" if d.random_mac else ""
        out.append(
            Finding(
                WARNING,
                "Network devices",
                f"New device on your network: {d.name or d.ip}",
                f"{d.ip}  {d.mac}{note}",
                f"device:{d.mac}",
            )
        )
    return out


def captured(scan: SecurityScan) -> list[Finding]:
    cap = scan.capture
    if cap is None or cap.error:
        return []
    out = []
    for name, count in cap.dns:
        if ind.is_pool_domain(name):
            out.append(
                Finding(
                    CRITICAL,
                    "Crypto-miner",
                    f"Mining pool looked up during the capture: {name}",
                    f"{count} quer(ies) in {cap.seconds} s",
                    f"pool:{name}",
                )
            )
    for ip, port, packets in cap.destinations:
        reason = ind.SUSPICIOUS_PORTS.get(port)
        if reason and is_external(ip):
            out.append(
                Finding(
                    WARNING,
                    "Network",
                    f"Traffic to port {port} ({reason}) during the capture",
                    f"{ip}:{port}, {packets} packet(s)",
                    f"capture-port:{ip}:{port}",
                )
            )
    return out


def role_checks(info: SystemInfo, role: str) -> list[Finding]:
    """Checks a machine's role adds (the other checks run whatever the role).

    client: connects out with Remote Desktop, so it shouldn't accept sessions itself and
    needs Tailscale up to reach the host. host: is meant to accept Remote Desktop."""
    rdp_known = "fDenyTSConnections" in (info.registry.get("rdp") or {})
    out: list[Finding] = []
    if role == "client":
        if rdp_known and rdp_enabled(info):
            out.append(
                Finding(
                    WARNING,
                    "Remote access",
                    "Remote Desktop is on, on a PC set up as the client",
                    "this PC only connects to the host; turn off Settings › System › "
                    "Remote Desktop so nobody can connect to it",
                    "role-client:rdp-enabled",
                )
            )
        t = info.tailscale
        if t is not None:
            backend = str(t.get("backend") or "")
            if not t.get("installed") or backend != ts.RUNNING:
                state = "missing" if not t.get("installed") else backend.lower() or "unknown"
                out.append(
                    Finding(
                        WARNING,
                        "Remote access",
                        "Tailscale is not installed"
                        if state == "missing"
                        else f"Tailscale is not running (state: {backend or 'unknown'})",
                        "the client reaches the host's Remote Desktop over Tailscale only; "
                        "install or start Tailscale and sign in",
                        f"role-client:tailscale:{state}",
                    )
                )
    elif role == "host" and rdp_known and not rdp_enabled(info):
        out.append(
            Finding(
                INFO,
                "Remote access",
                "Remote Desktop is off, on a PC set up as the host",
                "the client can't connect until Remote Desktop is turned on (Settings › "
                "System › Remote Desktop)",
                "role-host:rdp-off",
            )
        )
    return out


def evaluate(scan: SecurityScan, own_pid: int = 0, role: str = "standalone") -> list[Finding]:
    """Every rule's findings, one per key (the most severe), most severe first."""
    procs = {p.pid: p for p in scan.processes}
    found = [
        *miners(scan.processes),
        *pools(scan, procs),
        *masquerade(scan.processes),
        *ports(scan, procs),
        *inbound(scan, procs),
        *remote_tools(scan.processes),
        *online_programs(scan, procs),
        *busy_programs(scan.processes, own_pid),
        *listeners(scan, procs),
        *autostarts(scan.autostarts),
        *registry(scan.info),
        *rdp(scan.info),
        *rdp_firewall(scan.info),
        *upnp(scan),
        *logons(scan.info),
        *lockout(scan.info),
        *tailscale(scan.info),
        *role_checks(scan.info, role),
        *tailnet_peers(scan),
        *task_privilege(scan.info),
        *task_runlevel(scan.info),
        *plaintext_secrets(scan.info),
        *hardening(scan.info),
        *network_profile(scan),
        *group_members(scan),
        *defender(scan.info),
        *firewall(scan.info),
        *hosts_file(scan.info),
        *devices(scan),
        *captured(scan),
    ]
    best: dict[str, Finding] = {}
    for f in found:
        current = best.get(f.key)
        if current is None or SEVERITY_RANK[f.severity] < SEVERITY_RANK[current.severity]:
            best[f.key] = f
    return sorted(best.values(), key=lambda f: SEVERITY_RANK[f.severity])
