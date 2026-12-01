"""Local network discovery: interfaces, VLANs, VPNs and reachable subnets.

Self-contained (no registered module) so the Toolkit can drive it. It enumerates
local interfaces, recognises VLAN sub-interfaces and VPN/tunnel interfaces, and
derives the IPv4 subnets you can reach — so a scan knows what's a VLAN vs a VPN
vs plain Ethernet. Prefers ``psutil``; falls back to the OS's own commands.
"""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
import sys

VPN_NAME_PREFIXES = ("tun", "tap", "ppp", "wg", "utun", "ipsec", "gpd", "nordlynx")
VPN_DESC_HINTS = ("vpn", "wireguard", "openvpn", "tap-windows", "tunnel",
                  "anyconnect", "globalprotect", "zerotier", "tailscale",
                  "fortinet", "pulse", "ipsec", "l2tp", "pptp", "sstp")


# --------------------------------------------------------------------------- #
#  Pure helpers
# --------------------------------------------------------------------------- #
def classify_iface(name: str, desc: str = "") -> str:
    """Return 'vlan', 'vpn', 'loopback', or 'ethernet' for an interface."""
    n = (name or "").lower()
    d = (desc or "").lower()
    if n in ("lo", "lo0") or n.startswith("loopback"):
        return "loopback"
    if re.search(r"\.\d+(@|$)", name or "") or "vlan" in n or "vlan" in d:
        return "vlan"
    # VPN by interface-name prefix (tun0, wg0, …) or by a VPN keyword appearing in
    # either the name or the description (e.g. Windows friendly name "Tailscale").
    if n.startswith(VPN_NAME_PREFIXES) or any(h in n or h in d for h in VPN_DESC_HINTS):
        return "vpn"
    return "ethernet"


def is_scannable_subnet(cidr: str) -> bool:
    """A subnet worth sweeping: private, not loopback/link-local, not a /32 host."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    return (net.is_private and not net.is_loopback and not net.is_link_local
            and net.prefixlen < 32)


def vlan_id_of(name: str) -> str:
    m = re.search(r"\.(\d+)(@|$)", name or "")
    return m.group(1) if m else ""


def subnet_of(ip: str, mask: str) -> str:
    if not ip or not mask:
        return ""
    try:
        return ipaddress.ip_network(f"{ip}/{mask}", strict=False).with_prefixlen
    except ValueError:
        return ""


def is_private(cidr: str) -> bool:
    try:
        return ipaddress.ip_network(cidr, strict=False).is_private
    except ValueError:
        return False


def parse_ip_addr(text: str) -> list[dict]:
    """Parse Linux `ip -o addr show`."""
    out: dict[str, dict] = {}
    for line in text.splitlines():
        m = re.match(r"^\d+:\s+(\S+?)(?:@\S+)?\s+", line)
        if not m:
            continue
        name = m.group(1)
        rec = out.setdefault(name, {"name": name, "ip": "", "mask": "", "mac": "",
                                    "desc": "", "rawname": name,
                                    "up": "state up" in line.lower()})
        m4 = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
        if m4:
            rec["ip"], rec["mask"] = m4.group(1), m4.group(2)
        mmac = re.search(r"\blink/\w+\s+([0-9a-fA-F:]{17})", line)
        if mmac:
            rec["mac"] = mmac.group(1)
        mraw = re.match(r"^\d+:\s+(\S+)\s+", line)
        if mraw and "@" in mraw.group(1):
            rec["rawname"] = mraw.group(1)
    return list(out.values())


def parse_ipconfig(text: str) -> list[dict]:
    """Parse Windows `ipconfig /all`."""
    out = []
    cur = None
    for line in text.splitlines():
        if re.match(r"^[A-Za-z].*adapter .*:", line):
            if cur:
                out.append(cur)
            name = re.sub(r"^.*adapter\s+", "", line).rstrip(":").strip()
            cur = {"name": name, "ip": "", "mask": "", "mac": "", "desc": "",
                   "rawname": name, "up": True}
        elif cur is not None:
            low = line.strip().lower()
            if low.startswith("description"):
                cur["desc"] = line.split(":", 1)[1].strip()
            elif low.startswith("physical address"):
                cur["mac"] = line.split(":", 1)[1].strip()
            elif "ipv4 address" in low:
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                if m:
                    cur["ip"] = m.group(1)
            elif low.startswith("subnet mask"):
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                if m:
                    cur["mask"] = m.group(1)
            elif "media state" in low and "disconnected" in low:
                cur["up"] = False
    if cur:
        out.append(cur)
    return out


def _parse_ifconfig(text: str) -> list[dict]:
    """Minimal BSD/macOS ifconfig parser."""
    out = []
    cur = None
    for line in text.splitlines():
        m = re.match(r"^(\w[\w\.]*):?\s", line)
        if m and not line.startswith((" ", "\t")):
            if cur:
                out.append(cur)
            cur = {"name": m.group(1), "ip": "", "mask": "", "mac": "", "desc": "",
                   "rawname": m.group(1), "up": True}
        elif cur is not None:
            m4 = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(\S+)", line)
            if m4:
                mask = m4.group(2)
                if mask.startswith("0x"):
                    mask = ".".join(str((int(mask, 16) >> s) & 0xFF)
                                    for s in (24, 16, 8, 0))
                cur["ip"], cur["mask"] = m4.group(1), mask
            mmac = re.search(r"\bether\s+([0-9a-fA-F:]{17})", line)
            if mmac:
                cur["mac"] = mmac.group(1)
    if cur:
        out.append(cur)
    return out


# --------------------------------------------------------------------------- #
#  Collection
# --------------------------------------------------------------------------- #
def _collect_psutil() -> list[dict] | None:
    try:
        import psutil  # type: ignore
    except Exception:
        return None
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    out = []
    for name, al in addrs.items():
        rec = {"name": name, "ip": "", "mask": "", "mac": "", "desc": "",
               "rawname": name, "up": stats[name].isup if name in stats else True}
        for a in al:
            if a.family == socket.AF_INET:
                rec["ip"], rec["mask"] = a.address, a.netmask or ""
            elif getattr(psutil, "AF_LINK", None) is not None and a.family == psutil.AF_LINK:
                rec["mac"] = a.address
        out.append(rec)
    return out


def _collect_commands() -> list[dict]:
    system = platform.system()
    try:
        if system == "Windows":
            r = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True,
                               timeout=30)
            return parse_ipconfig(r.stdout)
        try:
            r = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True,
                               text=True, timeout=20)
            return parse_ip_addr(r.stdout)
        except FileNotFoundError:
            r = subprocess.run(["ifconfig", "-a"], capture_output=True, text=True,
                               timeout=20)
            return _parse_ifconfig(r.stdout)
    except Exception:
        return []


def collect_interfaces() -> list[dict]:
    ifs = _collect_psutil()
    if ifs is None:
        ifs = _collect_commands()
    for rec in ifs:
        rec["kind"] = classify_iface(rec.get("rawname") or rec.get("name", ""),
                                     rec.get("desc", ""))
        rec["subnet"] = subnet_of(rec.get("ip", ""), rec.get("mask", ""))
        rec["vlan_id"] = vlan_id_of(rec.get("rawname") or rec.get("name", ""))
    return ifs


def interface_names() -> list[str]:
    """Interface names (loopback last) for GUI dropdowns."""
    names = [i["name"] for i in collect_interfaces() if i.get("name")]
    seen: list[str] = []
    for n in names:
        if n not in seen:
            seen.append(n)
    seen.sort(key=lambda n: (n.lower() in ("lo", "lo0"), n.lower()))
    return seen


def discovered_subnets(private_only: bool = True) -> list[str]:
    """Reachable IPv4 subnets derived from local interfaces."""
    out: list[str] = []
    for i in collect_interfaces():
        net = i.get("subnet")
        if net and net not in out and (not private_only or is_private(net)):
            out.append(net)
    return out


def segmentation_lines() -> list[str]:
    """Human-readable segmentation report: which interfaces are VLAN / VPN /
    Ethernet, their subnets, and the reachable private subnets to scan."""
    ifs = collect_interfaces()
    lines: list[str] = []
    tag = {"vlan": "[VLAN]", "vpn": "[VPN] ", "loopback": "[LOOP]",
           "ethernet": "[ETH] "}
    vlans, vpns = [], []
    lines.append("Local interfaces:")
    for i in sorted(ifs, key=lambda x: x.get("kind", "")):
        kind = i.get("kind", "ethernet")
        if kind == "loopback":
            continue
        up = "up" if i.get("up") else "down"
        extra = ""
        if kind == "vlan" and i.get("vlan_id"):
            extra = f"  VLAN id {i['vlan_id']}"
            vlans.append(i)
        elif kind == "vpn":
            vpns.append(i)
        subnet = i.get("subnet") or "-"
        ip = i.get("ip") or "-"
        lines.append(f"  {tag.get(kind,'[ETH] ')} {i['name']:<24} {ip:<16} "
                     f"{subnet:<20} ({up}){extra}")
    lines.append("")
    if vlans:
        lines.append(f"✔ Detected {len(vlans)} VLAN sub-interface(s): " +
                     ", ".join(f"{v['name']} (id {v.get('vlan_id') or '?'})"
                               for v in vlans))
    else:
        lines.append("• No tagged VLAN sub-interfaces on this host "
                     "(VLANs may still be reachable by routed subnet).")
    if vpns:
        lines.append(f"✔ Detected {len(vpns)} VPN/tunnel interface(s): " +
                     ", ".join(v["name"] for v in vpns))
    else:
        lines.append("• No active VPN/tunnel interface detected.")
    subs = [s for s in discovered_subnets(private_only=True) if is_scannable_subnet(s)]
    lines.append("")
    lines.append("Reachable private subnets (add these to Scope, then scan them):")
    for s in subs:
        lines.append(f"  • {s}")
    if not subs:
        lines.append("  (none found)")
    return lines
