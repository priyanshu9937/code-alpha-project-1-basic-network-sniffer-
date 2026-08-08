from scapy.all import get_if_list
from typing import List


def list_interfaces() -> List[str]:
    """Return a list of available network interfaces."""
    try:
        interfaces = get_if_list()
        return sorted(interfaces)
    except Exception:
        return []
