import threading
import datetime

from scapy.all import AsyncSniffer, ARP, DNS, ICMP, IP, IPv6, TCP, UDP


_sniffer = None
_lock = threading.Lock()


def start_capture(interface, callback):
    """
    Запускает захват пакетов на выбранном сетевом интерфейсе.
    """
    global _sniffer
    with _lock:
        if _sniffer is not None and (
            _sniffer.running or (_sniffer.thread and _sniffer.thread.is_alive())
        ):
            raise RuntimeError("Захват уже идет")

        started = threading.Event()
        sniffer = AsyncSniffer(
            iface=interface,
            store=False,  # не хранить пакеты с помощью Scapy
            prn=lambda packet: callback(
                packet
            ),  # TODO: добавить обработчик пакетов proccess_packet и отдать в callback
            started_callback=started.set,
        )
        _sniffer = sniffer
        try:
            sniffer.start()
        except Exception:
            _sniffer = None
            raise

        if not started.wait(3.0):  # подождать, что захват реально начался
            _sniffer = None
            if sniffer.exception is not None:
                raise RuntimeError("Ошибка при запуске захвата") from sniffer.exception
            raise TimeoutError("Таймаут запуска")

        if sniffer.exception is not None:
            _sniffer = None
            raise RuntimeError("Ошибка при запуске захвата") from sniffer.exception

        return sniffer


def stop_capture():
    """
    Останавливает текущий захват пакетов.
    """
    global _sniffer
    with _lock:
        sniffer = _sniffer
        _sniffer = None

    if sniffer is None or sniffer.thread is None:
        return False  # нечего останавливать

    thread = sniffer.thread
    s = thread is threading.current_thread()  # если остановка была вызвана из callback
    active = bool(sniffer.running or thread.is_alive())

    if sniffer.running:
        sniffer.stop(join=False)
    elif thread.is_alive() and not s:
        thread.join(timeout=2.0)

    return active


def get_packet_info(packet):
    """
    Извлечение основной информации из сетевого пакета
    """
    pkt_time = float(getattr(packet, "time", datetime.now().timestamp()))
    timestamp = datetime.fromtimestamp(pkt_time).strftime("%Y.%m.%d %H:%M")

    src_ip = "N/A"
    dst_ip = "N/A"
    protocol = "OTHER"

    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
    elif IPv6 in packet:
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst
    elif ARP in packet:
        src_ip = packet[ARP].psrc
        dst_ip = packet[ARP].pdst
        protocol = "ARP"

    if DNS in packet:
        protocol = "DNS"
    elif TCP in packet:
        sport, dport = packet[TCP].sport, packet[TCP].dport
        if 80 in (sport, dport):
            protocol = "HTTP"
        elif 443 in (sport, dport):
            protocol = "HTTPS"
        else:
            protocol = "TCP"
    elif UDP in packet:
        protocol = "UDP"
    elif ICMP in packet:
        protocol = "ICMP"

    return {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "size": len(packet),
    }
