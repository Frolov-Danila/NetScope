import threading

from scapy.all import AsyncSniffer


_sniffer = None
_lock = threading.Lock()


def start_capture(interface, callback):
    global _sniffer
    with _lock:
        thread = _sniffer.thread if _sniffer is not None else None

        if thread is not None and thread.isalive():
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

        started.wait(1.0)  # подождать, что захват реально начался
        if sniffer.exception is not None:
            _sniffer = None
            raise RuntimeError(f"{sniffer.exception}")

        return sniffer


def stop_capture():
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
        sniffer.stop(join=not s)
    elif thread.is_alive() and not s:
        thread.join(timeout=1.0)

    return active
