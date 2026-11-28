import socket


def get_local_ip(IPv6: bool = False) -> str | None:
    """Determine the local IP address of the machine.

    A UDP socket is connected to a well-known public DNS server (no packets
    are actually sent) so that the operating system selects the outbound
    interface, and the resulting local socket address is returned.

    Args:
        IPv6 (bool): If ``True``, resolve the local IPv6 address using a
            public IPv6 DNS server; otherwise resolve the local IPv4 address.

    Returns:
        str | None: The local IP address as a ``string``, or ``None`` if the address could not be determined (e.g. no route to the network).
    """
    ipv = socket.AF_INET6 if IPv6 else socket.AF_INET
    target = '2001:4860:4860::8888' if IPv6 else '8.8.8.8'
    with socket.socket(ipv, socket.SOCK_DGRAM) as sct:
        try:
            sct.connect((target, 53))
            local_ip: str = sct.getsockname()[0]
        except OSError:
            return None
    return local_ip