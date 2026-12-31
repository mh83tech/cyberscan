"""Home network check: which devices are here, and can TVs and speakers reach
known trackers? Changes nothing. Adapted from upstream cloakwatch/home.py (MIT),
with Windows network/ARP parsing.
"""
import html
import ipaddress
import os
import re
import socket
import struct
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from .win import IS_WINDOWS, powershell_json, run

FILTER_DNS = ("94.140.14.14", "94.140.15.15")  # AdGuard's free public service
PLAIN_DNS = "1.1.1.1"
TRACKERS = {
    "Samsung TV": ("log-config.samsungacr.com", "acr-us-prd.samsungcloud.tv"),
    "LG TV": ("us.ad.lgsmartad.com",),
    "Vizio TV": ("tvinteractive.tv",),
    "Roku": ("logs.roku.com", "scribe.logs.roku.com", "ads.roku.com"),
    "Amazon Echo and Fire TV": ("device-metrics-us.amazon.com", "device-metrics-us-2.amazon.com",
                                "mads.amazon-adsystem.com"),
}
SETTINGS = (
    ("Samsung TV", "turn off Viewing Information Services"),
    ("LG TV", "turn off Live Plus"),
    ("Vizio TV", "turn off Viewing Data"),
    ("Roku", "turn off Use Info from TV Inputs"),
    ("Fire TV", "in Privacy Settings, turn off Device Usage Data and Collect App Usage Data"),
    ("Amazon Echo", "in the Alexa app, open Alexa Privacy and choose not to save recordings"),
)


def clean(text):
    text = html.unescape(str(text)).replace("\u2019", "'")
    return re.sub(r"[^\w .,'()+\-\"]", "", text).strip()[:60]


def lookup(name, server, timeout=2.0):
    ident = os.urandom(2)
    query = ident + b"\x01\x00\x00\x01" + b"\0" * 6
    query += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\x00\x01\x00\x01"
    try:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect((server, 53))
            s.send(query)
            data = s.recv(4096)
        return parse_dns(data, ident)
    except (OSError, IndexError, struct.error):
        return None


def parse_dns(data, ident):
    if data[:2] != ident or data[3] & 15 not in (0, 3):
        return None

    def skip(pos):
        while data[pos]:
            if data[pos] & 0xC0:
                return pos + 2
            pos += data[pos] + 1
        return pos + 1

    questions, answers = struct.unpack(">HH", data[4:8])
    pos, found = 12, []
    for _ in range(questions):
        pos = skip(pos) + 4
    for _ in range(answers):
        pos = skip(pos)
        kind, _, _, size = struct.unpack(">HHIH", data[pos:pos + 10])
        if kind == 1 and size == 4:
            found.append(socket.inet_ntoa(data[pos + 10:pos + 14]))
        pos += 10 + size
    return found


def verdict(answer, plain):
    if answer is None:
        return "unknown"
    if any(ipaddress.ip_address(a).is_global for a in answer):
        return "open"
    return "blocked" if plain and any(ipaddress.ip_address(a).is_global for a in plain) else "unknown"


def _first_ipv4(value):
    if isinstance(value, list):
        value = value[0] if value else ""
    match = re.search(r"\d+\.\d+\.\d+\.\d+", str(value or ""))
    return match.group() if match else ""


def network():
    """Interface, address, router and the DNS the router gives out, or None."""
    if IS_WINDOWS:
        data = powershell_json(
            "Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1 "
            "@{n='iface';e={$_.InterfaceAlias}},"
            "@{n='address';e={$_.IPv4Address.IPAddress}},"
            "@{n='router';e={$_.IPv4DefaultGateway.NextHop}},"
            "@{n='dns';e={($_.DNSServer | Where-Object AddressFamily -eq 2).ServerAddresses}} "
            "| ConvertTo-Json -Compress", timeout=45)
        if isinstance(data, dict) and data.get("address"):
            address = _first_ipv4(data["address"])
            router = _first_ipv4(data.get("router"))
            dns = _first_ipv4(data.get("dns")) or router
            try:
                if ipaddress.ip_address(address).is_private and router:
                    return {"interface": str(data.get("iface") or ""), "address": address,
                            "router": router, "dns": dns}
            except ValueError:
                pass
        return _network_ipconfig()
    return None


def parse_ipconfig(text):
    """Best-effort parse of `ipconfig /all` for the first adapter with a gateway."""
    blocks = re.split(r"\r?\n(?=\S)", text)
    for block in blocks:
        address = re.search(r"IPv4 Address[ .]*:\s*([\d.]+)", block)
        gateway = re.search(r"Default Gateway[ .]*:\s*([\d.]+)", block)
        if not address or not gateway:
            continue
        dns = re.search(r"DNS Servers[ .]*:\s*([\d.]+)", block)
        iface = block.splitlines()[0].strip().rstrip(":") if block.splitlines() else ""
        return {"interface": iface, "address": address.group(1),
                "router": gateway.group(1), "dns": dns.group(1) if dns else gateway.group(1)}
    return None


def _network_ipconfig():
    _, out = run(["ipconfig.exe", "/all"])
    net = parse_ipconfig(out)
    if net:
        try:
            if ipaddress.ip_address(net["address"]).is_private:
                return net
        except ValueError:
            return None
    return None


def trackers(dns):
    jobs = [(group, name) for group, names in TRACKERS.items() for name in names]

    def check(job):
        group, name = job
        plain = lookup(name, PLAIN_DNS)
        return {"for": group, "address": name, "now": verdict(lookup(name, dns), plain),
                "filtered": verdict(lookup(name, FILTER_DNS[0]), plain)}
    with ThreadPoolExecutor(8) as pool:
        return list(pool.map(check, jobs))


def describe(ip, location):
    url = urlparse(location)
    if url.scheme != "http" or url.hostname != ip:
        return ""

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
        text = opener.open(location, timeout=2).read(65536).decode("utf-8", "replace")
    except (OSError, ValueError):
        return ""
    parts = [re.search(r"<%s>([^<]+)<" % tag, text) for tag in ("friendlyName", "manufacturer", "modelName")]
    return clean(", ".join(dict.fromkeys(p.group(1).strip() for p in parts if p)))


def announced(seconds=3.0):
    found = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(0.5)
        try:
            for target in ("ssdp:all", "roku:ecp"):
                s.sendto(("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n"
                          "ST: %s\r\n\r\n" % target).encode(), ("239.255.255.250", 1900))
        except OSError:
            return found
        end = time.time() + seconds
        while time.time() < end:
            try:
                data, (ip, _) = s.recvfrom(4096)
            except OSError:
                continue
            place = re.search(rb"(?im)^location:\s*(\S+)", data)
            if place:
                found.setdefault(ip, place.group(1).decode("latin1"))
    with ThreadPoolExecutor(8) as pool:
        names = list(pool.map(lambda item: describe(*item), found.items()))
    return dict(zip(found, names))


def parse_arp(text):
    """Windows `arp -a` and Unix `arp -an` lines -> private IPs in use."""
    found = []
    for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", text):
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if address.is_private and not address.is_link_local \
                and mac.lower() not in ("ff-ff-ff-ff-ff-ff", "ff:ff:ff:ff:ff:ff"):
            found.append(ip)
    for ip, mac in re.findall(r"\(([\d.]+)\) at ([0-9a-f:]+) ", text):
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if address.is_private and not address.is_link_local and mac != "ff:ff:ff:ff:ff:ff":
            found.append(ip)
    return found


def neighbours(net):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for host in ipaddress.ip_network(net["address"] + "/24", strict=False).hosts():
            try:
                s.sendto(b"", (str(host), 9))
            except OSError:
                pass
            time.sleep(0.002)
    time.sleep(1.5)
    _, out = run(["arp.exe", "-a"] if IS_WINDOWS else ["arp", "-an"])
    return [ip for ip in parse_arp(out) if ip != net["address"]]


def check():
    net = network()
    if not net:
        return None
    named = announced()
    ips = sorted(set(neighbours(net)) | set(named), key=ipaddress.ip_address)
    return {"network": net,
            "devices": [{"ip": ip, "name": "router" if ip == net["router"] else named.get(ip, "")}
                        for ip in ips if ip != net["address"]],
            "services": [], "trackers": trackers(net["dns"])}


def report(result):
    if not result:
        return "# Home network\n\nNo home network found. Connect to your Wi-Fi and try again.\n"
    net, rows = result["network"], result["trackers"]
    count = {k: sum(r["now"] == k for r in rows) for k in ("open", "blocked", "unknown")}
    better = sum(r["now"] == "open" and r["filtered"] == "blocked" for r in rows)
    out = ["# Home network", "",
           "**%d of %d known TV, Roku and Amazon tracker addresses are open on this network.** "
           "%d blocked, %d could not be checked." % (count["open"], len(rows), count["blocked"], count["unknown"]), "",
           "This tests your network, not each device: it shows what a TV or speaker here could reach, "
           "not what one sent.", "", "## Trackers", ""]
    for group in TRACKERS:
        out.append("- %s: %s" % (group, ", ".join("`%s` %s" % (r["address"],
                                                                "**open**" if r["now"] == "open" else r["now"])
                                                  for r in rows if r["for"] == group)))
    out += ["", "## Devices here (%d)" % len(result["devices"]), ""]
    out += ["- %s: %s" % (d["ip"], d["name"] or "did not say what it is") for d in result["devices"]]
    out += ["", "Anything you do not recognise? Check it in your router's app, and change the Wi-Fi "
                "password if it is not yours.", "", "## Lock it down", "",
            "**1. Turn off tracking on the device.** This is the most reliable fix. Menu names can differ by model.", ""]
    out += ["- %s: %s." % row for row in SETTINGS]
    if better:
        out += ["", "**2. Block trackers for every device.** Open your router at http://%s and set its DNS "
                    "servers to `%s` and `%s` (AdGuard, free). That would block %d of the %d open addresses "
                    "above. Then restart the TV and run this again."
                % ((net["router"],) + FILTER_DNS + (better, count["open"])), "",
                "- Write down the old DNS values first, so you can put them back.",
                "- AdGuard will then see which sites your home looks up, instead of your internet provider.",
                "- If your router also has IPv6 DNS, change it to `2a10:50c0::ad1:ff` and `2a10:50c0::ad2:ff`, "
                "or devices can go around the block."]
    out += ["", "**3. Put TVs and speakers on the guest Wi-Fi** if your router has one, so they cannot reach "
                "your computers. Casting from your phone may stop working.", "", "## What this cannot do", "",
            "- Stop a device that uses its own DNS or sends tracking through the same address as its normal service.",
            "- Stop a company from selling data it already has.",
            "- See inside your devices' traffic."]
    return "\n".join(out) + "\n"
