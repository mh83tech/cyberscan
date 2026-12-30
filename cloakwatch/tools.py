"""Tracker blocking on this Mac: AdGuard's free address lookup, only on connections that have no DNS set, and undone the same way."""
import re
import urllib.request

from .home import FILTER_DNS
from .system import run

NETWORKSETUP = "/usr/sbin/networksetup"
UNSET = "There aren't any DNS Servers"


# Official releases, pinned by content. A changed file is refused. (address, sha256, Apple team that must have signed it)
def dns_services():
    """Real network connections using the router's DNS. A custom DNS (work, VPN, own filter) is always left alone."""
    _, out = run(NETWORKSETUP, "-listallnetworkservices")
    names = [n for n in out.splitlines()[1:] if n and not n.startswith("*")
             and re.search(r"wi-?fi|ethernet|\blan\b", n, re.I)]
    return [n for n in names if UNSET in run(NETWORKSETUP, "-getdnsservers", n)[1]]


def dns_on():
    """Returns the connections changed, so undo can put exactly those back."""
    return [n for n in dns_services() if run(NETWORKSETUP, "-setdnsservers", n, *FILTER_DNS)[0] == 0]


def dns_off(names):
    """Undo, but only where our own setting is still in place."""
    failed = []
    for name in names:
        if run(NETWORKSETUP, "-getdnsservers", name)[1].split() == list(FILTER_DNS):
            if run(NETWORKSETUP, "-setdnsservers", name, "Empty")[0] != 0:
                failed.append(name)
    return failed
