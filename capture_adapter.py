"""Связь вкладки анализа трафика с фоновым захватом Scapy."""

import sys
from queue import Empty, Full, Queue
from threading import Event, Thread


class CaptureSession(Thread):
    """Управляет одним запуском анализатора без обращений к Tkinter.

    Attributes:
        interface: Имя адаптера или None для автоматического выбора.
        filters: Протокол и IP-адрес, выбранные перед запуском.
        ready: Устанавливается после успешного старта Scapy.
        stop_requested: Сигнал остановки от вкладки.
        error: Причина завершения при сбое, иначе None.
        _packets: Очередь отфильтрованных записей для главного потока.
    """

    def __init__(self, interface: str, filters: dict[str, str | None]):
        """Сохраняет параметры текущего запуска.

        Args:
            interface: Имя сетевого интерфейса или пустая строка.
            filters: Значения полей protocol и ip_address.

        Returns:
            None: Захват начнётся только при вызове start().
        """
        super().__init__(name="NetScope capture", daemon=True)
        self.interface = interface or None
        self.filters = filters.copy()
        self.ready = Event()
        self.stop_requested = Event()
        self.error: Exception | None = None
        self._packets: Queue[dict] = Queue(maxsize=2048)

    def _receive(self, packet: dict) -> None:
        """Применяет фильтры и передаёт запись из Scapy в очередь.

        Args:
            packet: Сведения об одном пакете без содержимого.

        Returns:
            None: При переполнении останавливает захват с сообщением.
        """
        from analyzer import filter_packets

        if self.stop_requested.is_set():
            return
        if filter_packets([packet], **self.filters):
            try:
                self._packets.put_nowait(packet)
            except Full:
                self.error = RuntimeError(
                    "Очередь пакетов заполнена. Уточните фильтр."
                )
                self.stop_requested.set()

    def read_batch(self) -> list[dict]:
        """Забирает часть очереди, чтобы окно успевало обработать события.

        Returns:
            list[dict]: До 128 записей в порядке поступления.
        """
        batch = []
        for _ in range(128):
            try:
                batch.append(self._packets.get_nowait())
            except Empty:
                break
        return batch

    def run(self) -> None:
        """Запускает анализатор и ждёт остановки или ошибки Scapy.

        Returns:
            None: Причина сбоя передаётся вкладке через поле error.
        """
        try:
            # При обычном запуске сканера загружать Scapy не требуется.
            import analyzer

            if self.stop_requested.is_set():
                return
            try:
                sniffer = analyzer.start_capture(self.interface, self._receive)
            except Exception:
                from scapy.all import conf

                if sys.platform == "win32" and not conf.use_pcap:
                    raise RuntimeError(
                        "Для захвата в Windows нужен драйвер Npcap."
                    ) from None
                raise
            try:
                self.ready.set()
                while not self.stop_requested.wait(0.1):
                    if sniffer.exception is not None:
                        raise sniffer.exception
                    if not sniffer.running:
                        raise RuntimeError("Захват неожиданно завершился.")
            finally:
                analyzer.stop_capture()
        except Exception as error:
            self.error = error.with_traceback(None)
