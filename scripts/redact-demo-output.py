#!/usr/bin/env python3
import ipaddress
import re
import sys

NETWORKS = ("192.0.2", "198.51.100", "203.0.113")
addresses = {}
address_pattern = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def redact_address(match):
    address = match.group(0)
    try:
        parsed = ipaddress.IPv4Address(address)
    except ipaddress.AddressValueError:
        return address

    if not (parsed.is_private or parsed.is_loopback or parsed.is_link_local):
        return address

    if address not in addresses:
        if len(addresses) >= len(NETWORKS) * 254:
            return "192.0.2.254"
        network = NETWORKS[len(addresses) // 254]
        host = len(addresses) % 254 + 1
        addresses[address] = "{}.{}".format(network, host)
    return addresses[address]


for line in sys.stdin:
    sys.stdout.write(address_pattern.sub(redact_address, line))
