import socket
import ipaddress as ipa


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


def get_network_range(ip: str | None = None, mask: str = '255.255.255.0') -> ipa.IPv4Network | ipa.IPv6Network:
    """Build the network range (subnet) that contains the given IP address.
    
    Args:
        ip (str | None): IPv4 or IPv6 address to build the network from.
            If ``None``, the local IP address is obtained via
            :func:`get_local_ip`.
        mask (str): Netmask in dotted-decimal notation (e.g.
            ``'255.255.255.0'``) or a prefix length, optionally prefixed
            with a slash (e.g. ``'24'`` or ``'/24'``). A leading ``'/'`` is
            stripped before parsing. Defaults to ``'255.255.255.0'``.
    
    Returns:
        IPv4Network | IPv6Network: The network object built from the resolved
            address and mask.
    
    Raises:
        RuntimeError: If ``ip`` is not provided and the local IP address
            could not be determined.
        ValueError: If the supplied IP address or mask is invalid.
    """
    target_ip = ip if ip != None else get_local_ip()
    if not target_ip:
        raise RuntimeError('Could not determine local IP address')
    mask = str(mask).lstrip('/')
    net = ipa.ip_network(f'{target_ip}/{mask}', 0) # raises ValueError if mask or IP is invalid.
    return net