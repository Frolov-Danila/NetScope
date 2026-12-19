import json
import threading

from datetime import datetime
from typing import Any, Dict, Iterable, Optional, List

from scapy.all import AsyncSniffer, ARP, DNS, ICMP, IP, IPv6, TCP, UDP, Packet

_sniffer = None
_lock = threading.Lock()


def start_capture(interface, callback):
    """
    Запускает захват пакетов на выбранном сетевом интерфейсе.

    Args:
        interface (str | None): Имя адаптера или ``None`` для автовыбора.
        callback (Callable): Функция, принимающая словарь с данными
            обработанного пакета.

    Returns:
        AsyncSniffer: Экземпляр запущенного сниффера.

    Raises:
        RuntimeError: Если захват уже запущен.
        TimeoutError: Если истекло время ожидания запуска.
    """
    global _sniffer
    with _lock:
        if _sniffer is not None and (
            _sniffer.running
            or (_sniffer.thread and _sniffer.thread.is_alive())
        ):
            raise RuntimeError("Захват уже идет")

        def _handle_packet(packet: Packet) -> None:
            """Передаёт приложению только сведения о пакете.

            Args:
                packet: Очередной пакет от Scapy.

            Returns:
                None: При ошибке сообщает о ней через объект захвата.
            """
            try:
                callback(process_packet(packet))
            except Exception as error:
                sniffer.exception = error.with_traceback(None)

        started = threading.Event()
        cancelled = threading.Event()

        def _on_start() -> None:
            """Останавливает поздний запуск после таймаута.

            Returns:
                None: Сигнализирует о готовности сетевого адаптера.
            """
            started.set()
            if cancelled.is_set():
                sniffer.stop(join=False)

        sniffer = AsyncSniffer(
            iface=interface,
            store=False,
            promisc=False,
            prn=_handle_packet,
            started_callback=_on_start,
        )
        _sniffer = sniffer
        try:
            sniffer.start()
        except Exception:
            _sniffer = None
            raise

        if not started.wait(3.0):
            cancelled.set()
            _sniffer = None
            if started.is_set() and sniffer.running:
                sniffer.stop(join=False)
            if sniffer.exception is not None:
                raise RuntimeError(
                    "Ошибка при запуске захвата"
                ) from sniffer.exception
            raise TimeoutError("Таймаут запуска")

        if sniffer.exception is not None:
            _sniffer = None
            if sniffer.running:
                sniffer.stop(join=False)
            raise RuntimeError(
                "Ошибка при запуске захвата"
            ) from sniffer.exception

        return sniffer


def stop_capture() -> bool:
    """
    Останавливает текущий захват пакетов.

    Returns:
        bool: ``True``, если захват был активен и успешно остановлен;
            ``False``, если захват не был запущен.
    """
    global _sniffer
    with _lock:
        sniffer = _sniffer
        _sniffer = None

    if sniffer is None or sniffer.thread is None:
        return False

    thread = sniffer.thread
    same_thread = thread is threading.current_thread()
    active = bool(sniffer.running or thread.is_alive())

    if sniffer.running:
        sniffer.stop(join=False)
        if not same_thread:
            thread.join(timeout=2.0)
    elif thread.is_alive() and not same_thread:
        thread.join(timeout=2.0)

    return active


def get_packet_info(packet: Packet) -> Dict[str, Any]:
    """
    Извлечение основной информации из сетевого пакета.

    Args:
        packet (Packet): Объект пакета Scapy.

    Returns:
        dict[str, Any]: Словарь с основными характеристиками пакета:
        ``'time'`` (время в формате ``'ДД.ММ.ГГГГ ЧЧ:ММ'``),
        ``'protocol'`` (название протокола), ``'src'`` (адрес
        отправителя), ``'dst'`` (адрес получателя) и ``'size'``
        (размер пакета).
    """
    pkt_time = float(getattr(packet, "time", datetime.now().timestamp()))
    time = datetime.fromtimestamp(pkt_time).strftime("%d.%m.%Y %H:%M")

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
        "time": time,
        "protocol": protocol,
        "src": src_ip,
        "dst": dst_ip,
        "size": len(packet),
    }


def process_packet(item: Any) -> Dict[str, Any]:
    """
    Обрабатывает пакет на входе и приводит к единому формату словаря.

    Args:
        item (dict[str, Any] | Packet): Словарь или объект пакета Scapy.

    Returns:
        dict[str, Any]: Словарь в едином формате

    Raises:
        TypeError: Если передан объект неподдерживаемого типа.
    """
    if isinstance(item, dict):
        return item
    if isinstance(item, Packet):
        return get_packet_info(item)
    raise TypeError("Неподдерживаемый тип")


def filter_packets(
    packets: Iterable[Any],
    protocol: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Фильтрует список пакетов по протоколу и/или IP-адресу.

    Args:
        packets (Iterable[dict[str, Any] | Packet]): Коллекция пакетов
        protocol (str | None): Название протокола, по умолчанию ``None``.
        ip_address (str | None): Целевой IP-адрес, по умолчанию ``None``.

    Returns:
        list[dict[str, Any]]: Отфильтрованный список пакетов
    """
    if protocol:
        target_proto = protocol.strip().upper()
    else:
        target_proto = None

    if ip_address:
        target_ip = ip_address.strip()
    else:
        target_ip = None

    res = []

    for pkt in packets:
        pkt = process_packet(pkt)
        if target_proto and pkt.get("protocol", "").upper() != target_proto:
            continue
        if target_ip and target_ip not in (pkt.get("src"), pkt.get("dst")):
            continue
        res.append(pkt)

    return res


def get_protocol_statistics(packets: Iterable[Any]) -> Dict[str, int]:
    """
    Подсчитывает количество пакетов по каждому протоколу.

    Args:
        packets (Iterable[dict[str, Any] | Packet]): Коллекция пакетов.

    Returns:
        dict[str, int]: Словарь, где ключи - названия протоколов,
        значения - количество пакетов

    Raises:
        TypeError: Один из пакетов имеет неподдерживаемый тип.
    """
    statistics = {}
    for pkt in packets:
        pkt = process_packet(pkt)
        proto = pkt.get("protocol", "OTHER")
        statistics[proto] = statistics.get(proto, 0) + 1

    return statistics


def export_packets(packets: Iterable[Any], filename: str) -> str:
    """
    Сохраняет результаты анализа пакетов в файл формата JSON

    Args:
        packets (Iterable[dict[str, Any] | Packet]): Коллекция пакетов
        filename (str): Имя файла (с расширением ``.json``).

    Returns:
        str: Путь к сохраненому файлу.
    """
    processed = [process_packet(pkt) for pkt in packets]
    if not filename.lower().endswith(".json"):
        filename += ".json"
    with open(filename, mode="w", encoding="utf-8") as f:
        json.dump(processed, f, ensure_ascii=False, indent=2)

    return filename
