"""Передача параметров формы сканеру локальной сети."""

import ipaddress
import multiprocessing
from collections.abc import Callable
from multiprocessing.connection import Connection
from threading import Event

import scanner
from ports import TCP_PORTS


LOCAL_NETWORKS = tuple(ipaddress.ip_network(block) for block in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "::1/128", "fc00::/7",
))
MAX_ADDRESSES = 1024  # Ограничение scan_hosts в scanner.py.
MAX_PORTS = 64


def parse_ports(text: str) -> set[int]:
    """Разбирает перечисление TCP-портов без повторяющихся номеров.

    Args:
        text: Номера и диапазоны через запятую. Пустое поле оставляет
            только проверку доступности узлов.

    Returns:
        set[int]: Выбранные номера с учётом обеих границ диапазона.

    Raises:
        ValueError: Неверный номер, порядок границ или размер списка.
    """
    ports = set()
    if not text.strip():
        return ports
    for item in text.split(","):
        parts = [part.strip() for part in item.split("-")]
        if len(parts) > 2 or not all(
            part.isdecimal() and len(part) <= 5 for part in parts
        ):
            raise ValueError("Проверь список портов и диапазонов.")
        first, last = int(parts[0]), int(parts[-1])
        if not 1 <= first <= last <= 65535:
            raise ValueError("Укажи порты от 1 до 65535 по возрастанию.")
        for port in range(first, last + 1):
            ports.add(port)
            if len(ports) > MAX_PORTS:
                raise ValueError(f"Выбери не более {MAX_PORTS} TCP-портов.")
    return ports


def _scan_options(params: dict[str, str]) -> dict:
    """Переводит значения полей в именованные аргументы get_scan_result.

    Args:
        params: Поля формы host, network и ports без внешних пробелов.
            Если указан узел, сеть только ограничивает выбор адреса.

    Returns:
        dict: Адрес, длина префикса и выбранная часть базы TCP-портов.

    Raises:
        ValueError: Адрес не входит в локальную сеть, запрос слишком
            большой или поля заполнены некорректно.
    """
    host = params["host"]
    network = params["network"]
    if not host and not network:
        raise ValueError("Введите IP-адрес или подсеть.")
    if host:
        address = ipaddress.ip_address(host)
        if network and address not in ipaddress.ip_network(network):
            raise ValueError("Узел не входит в указанную подсеть.")
        # Один адрес не должен превращаться в подсеть по умолчанию.
        target = ipaddress.ip_network(address)
    else:
        target = ipaddress.ip_network(network)
    if not any(
        target.version == net.version and target.subnet_of(net)
        for net in LOCAL_NETWORKS
    ):
        raise ValueError("Выбери адрес компьютера или частную сеть.")
    if target.num_addresses > MAX_ADDRESSES:
        raise ValueError(f"Выбери подсеть до {MAX_ADDRESSES} адресов.")

    ports = parse_ports(params["ports"])
    services = {p: TCP_PORTS.get(p, "unknown") for p in sorted(ports)}
    return {
        "ip": str(target.network_address),
        "mask": target.prefixlen,
        "ports": {"tcp": services},
    }


def _collect_results(ip: str, mask: int, ports: dict) -> list[dict]:
    """Запрашивает данные узлов у модуля scanner.

    Для самого компьютера не нужна предварительная проверка через ping.
    В этом случае модуль проверяет только выбранные локальные порты.

    Args:
        ip: Адрес узла или сети.
        mask: Длина префикса.
        ports: Справочник служб для выбранных портов.

    Returns:
        list[dict]: Узлы и их открытые TCP-порты для таблицы.
    """
    if (ip, mask) not in {("127.0.0.1", 32), ("::1", 128)}:
        return scanner.get_scan_result(ip=ip, mask=mask, ports=ports)

    services = ports["tcp"]
    opened = scanner.scan_ports(ip, ports) if services else []
    return [{
        "ip": ip,
        "status": "Локальный",
        "open_ports": [
            {"port": p, "protocol": "tcp", "service": services[p]}
            for p in opened
        ],
    }]


def _send_result(output: Connection, scan: Callable, options: dict) -> None:
    """Выполняет вызов сканера в дочернем процессе без доступа к Tk.

    Args:
        output: Канал передачи единственного ответа.
        scan: Функция модуля scanner.
        options: Проверенные аргументы функции.

    Returns:
        None: Передаёт узлы или текст ошибки и закрывает канал.
    """
    with output:
        try:
            result = scan(**options)
            if not isinstance(result, list):
                raise TypeError("Сканер не вернул список узлов.")
        except Exception as error:
            output.send(str(error) or type(error).__name__)
        else:
            output.send(result)


def scan_from_form(params: dict[str, str], stop: Event) -> list[dict]:
    """Передаёт запрос сканеру и ждёт результат в рабочем потоке GUI.

    У get_scan_result нет параметра отмены. Отдельный процесс позволяет
    прервать текущий запуск, не закрывая окно и не меняя код сканера.

    Args:
        params: Строки host, network и ports с вкладки сканирования.
        stop: Событие остановки при отмене или закрытии окна.

    Returns:
        list[dict]: Данные узлов для таблицы. После отмены ответ
            отбрасывается и возвращается пустой список.

    Raises:
        ValueError: Недопустимые параметры формы.
        RuntimeError: Сканер сообщил об ошибке или не прислал ответ.
        OSError: Не удалось создать процесс или прочитать канал.
    """
    if stop.is_set():
        return []
    options = _scan_options(params)
    context = multiprocessing.get_context("spawn")
    reader, writer = context.Pipe(duplex=False)
    with reader, writer:
        process = context.Process(
            target=_send_result,
            args=(writer, _collect_results, options),
            daemon=True,
        )
        process.start()
        writer.close()
        try:
            while not stop.is_set():
                if reader.poll(0.05):
                    result = reader.recv()
                    if isinstance(result, str):
                        raise RuntimeError(result)
                    if not options["ports"]["tcp"]:
                        for host in result:
                            host["ports_checked"] = False
                    return result
            return []
        except EOFError as error:
            raise RuntimeError("Сканер завершился без ответа.") from error
        finally:
            if stop.is_set() and process.is_alive():
                process.terminate()
            process.join()
            process.close()
