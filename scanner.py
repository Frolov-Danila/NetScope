import socket
import ipaddress as ipa
import errno
import platform
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from itertools import islice

from ports import PORTS_DB


DEFAULT_PORTS = (80, 443, 445, 22, 135)


def get_local_ip(ipv6: bool = False) -> str | None:
    """Определяет локальный IP-адрес машины.

    UDP-сокет подключается к общеизвестному публичному DNS-серверу (пакеты
    при этом фактически не отправляются), чтобы операционная система выбрала
    исходящий интерфейс, после чего возвращается полученный локальный адрес
    сокета.

    Args:
        ipv6 (bool): Если ``True``, определяется локальный IPv6-адрес с
            использованием публичного DNS-сервера; иначе определяется
            локальный IPv4-адрес.

    Returns:
        str | None: Локальный IP-адрес. ``None``, если адрес не удалось
            определить (например, нет маршрута к сети).
    """
    ipv = socket.AF_INET6 if ipv6 else socket.AF_INET
    target = '2001:4860:4860::8888' if ipv6 else '8.8.8.8'
    with socket.socket(ipv, socket.SOCK_DGRAM) as sct:
        try:
            sct.connect((target, 53))
            local_ip: str = sct.getsockname()[0]
        except OSError:
            return None
    return local_ip


def get_network_range(
    ip: str | None = None,
    mask: str | int = '255.255.255.0',
) -> ipa.IPv4Network | ipa.IPv6Network:
    """Строит диапазон сети (подсеть), содержащий заданный IP-адрес.

    Args:
        ip (str | None): IPv4- или IPv6-адрес, на основе которого строится
            сеть. Если ``None``, локальный IP-адрес определяется через
            :func:`get_local_ip`.
        mask (str | int): Маска сети в точечной нотации или длина
            префикса, при необходимости с ведущим слешем. По умолчанию
            ``'255.255.255.0'``.

    Returns:
        IPv4Network | IPv6Network: Объект сети, построенный по определённому
            адресу и маске.

    Raises:
        RuntimeError: Если ``ip`` не задан и локальный IP-адрес не удалось
            определить.
        ValueError: Если переданный IP-адрес или маска некорректны.
    """
    target_ip = ip if ip is not None else get_local_ip()
    if not target_ip:
        raise RuntimeError('Could not determine local IP address')
    mask = str(mask).lstrip('/')
    net = ipa.ip_network(f'{target_ip}/{mask}', 0)
    return net


def check_host(ip: str, timeout: float = 0.5) -> bool:
    """Проверяет, доступен ли узел в сети.

    Сначала узел проверяется системной утилитой ``ping`` (если она доступна),
    при этом командная строка подстраивается под текущую операционную
    систему. Если проверка через ping не подтвердила доступность, выполняется
    резервная TCP-проверка по набору распространённых портов. Узел считается
    доступным, если ping завершился успешно, либо если TCP-соединение
    установлено или активно отклонено (что всё равно доказывает, что узел
    включён).

    Args:
        ip (str): IPv4-адрес проверяемого узла.
        timeout (float): Максимальное время в секундах ожидания каждой
            отдельной проверки. По умолчанию ``0.5``.

    Returns:
        bool: ``True``, если узел доступен, иначе ``False``.
    """
    if shutil.which('ping') is not None:
        system_name = platform.system().lower()
        is_ipv6 = ipa.ip_address(ip).version == 6
        if system_name == 'windows':
            cmd = [
                'ping',
                '-6' if is_ipv6 else '-4',
                '-n', '1',
                '-w', str(int(timeout * 1000)),
                ip,
            ]
        else:
            cmd = [
                'ping',
                '-6' if is_ipv6 else '-4',
                '-c', '1',
                '-W', str(max(1, int(timeout))),
                ip,
            ]

        try:
            result = subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout + 1,
            )
            if result.returncode == 0:
                return True
        except (subprocess.SubprocessError, OSError):
            pass

    refused_codes = {errno.ECONNREFUSED, 111, 10061}

    for port in DEFAULT_PORTS:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sct:
            sct.settimeout(timeout)
            try:
                code = sct.connect_ex((ip, port))
                if code == 0 or code in refused_codes:
                    return True
            except OSError:
                continue

    return False


def scan_hosts(
    network: ipa.IPv4Network | ipa.IPv6Network,
    max_workers: int = 50,
    max_hosts: int = 1024,
) -> list[str]:
    """Сканирует сеть и возвращает список активных узлов.

    Перебирает все адреса узлов в заданной сети и параллельно проверяет
    каждый из них на доступность с помощью :func:`check_host`, используя
    пул потоков. Найденные активные узлы возвращаются в отсортированном
    по возрастанию IP-адреса виде.

    Args:
        network (IPv4Network | IPv6Network): Объект сети, узлы которой
            необходимо просканировать.
        max_workers (int): Максимальное число потоков, одновременно
            выполняющих проверки. По умолчанию ``50``.
        max_hosts (int): Максимальное число узлов, которые необходимо
            проверить. По умолчанию ``1024``.

    Returns:
        list[str]: Отсортированный список IP-адресов активных узлов. Пустой
            список, если в сети нет доступных узлов.

    Raises:
        ValueError: Некорректное ограничение числа узлов или потоков.
        OSError: Системная ошибка при создании сокета.
    """
    hosts = [str(host) for host in islice(network.hosts(), max_hosts)]
    if not hosts:
        return []

    active_hosts: list[str] = []
    with ThreadPoolExecutor(max_workers=max_workers) as exec:
        future_to_ip = {exec.submit(check_host, ip): ip for ip in hosts}
        for future in as_completed(future_to_ip):
            if future.result():
                active_hosts.append(future_to_ip[future])
    return sorted(active_hosts, key=ipa.ip_address)


def _create_tcp_socket(ip: str, timeout: float = 0.5) -> socket.socket:
    """Создаёт TCP-сокет, подходящий для указанного IP-адреса.

    Семейство адресов (``AF_INET`` или ``AF_INET6``) выбирается автоматически
    в зависимости от версии переданного IP-адреса, после чего для сокета
    устанавливается заданный тайм-аут.

    Args:
        ip (str): IPv4- или IPv6-адрес, определяющий семейство адресов сокета.
        timeout (float): Тайм-аут операций сокета в секундах.
            По умолчанию ``0.5``.

    Returns:
        socket.socket: Настроенный потоковый TCP-сокет.
    """
    version = ipa.ip_address(ip).version
    family = socket.AF_INET6 if version == 6 else socket.AF_INET
    sct = socket.socket(family, socket.SOCK_STREAM)
    sct.settimeout(timeout)
    return sct


def _check_tcp_port(ip: str, port: int, timeout: float = 0.5) -> bool:
    """Проверяет, открыт ли TCP-порт на указанном узле.

    Устанавливает TCP-соединение с заданным узлом и портом. Порт считается
    открытым, если соединение успешно установлено.

    Args:
        ip (str): IPv4- или IPv6-адрес проверяемого узла.
        port (int): Номер проверяемого TCP-порта.
        timeout (float): Тайм-аут установления соединения в секундах.
            По умолчанию ``0.5``.

    Returns:
        bool: ``True``, если порт открыт, иначе ``False``.
    """
    with _create_tcp_socket(ip, timeout) as sct:
        try:
            return sct.connect_ex((ip, port)) == 0
        except OSError:
            return False


def scan_ports(
    ip: str,
    ports: dict[str, dict[int, str]] | list[int] | tuple[int, ...],
    max_workers: int = 50,
    timeout: float = 0.5,
) -> list[int]:
    """Сканирует TCP-порты указанного узла и возвращает список открытых портов.

    Параллельно проверяет каждый порт на возможность установления
    TCP-соединения с помощью :func:`_check_tcp_port`. Если передан словарь
    базы портов (например, ``PORTS_DB``), из него автоматически берётся
    набор TCP-портов по ключу ``'tcp'``.

    Args:
        ip (str): IPv4- или IPv6-адрес сканируемого узла.
        ports (dict[str, dict[int, str]] | list[int] | tuple[int, ...]):
            Список или кортеж портов, либо словарь базы портов.
        max_workers (int): Максимальное число потоков, одновременно
            выполняющих проверки. По умолчанию ``50``.
        timeout (float): Тайм-аут установления соединения для каждого порта
            в секундах. По умолчанию ``0.5``.

    Returns:
        list[int]: Отсортированный список открытых портов. Пустой список,
            если открытых портов не найдено.

    Raises:
        ValueError: Некорректный адрес, тайм-аут или число потоков.
        OSError: Не удалось создать или настроить сокет.
    """
    if isinstance(ports, dict):
        ports = list(ports.get('tcp', {}).keys())
    else:
        ports = list(ports)

    if not ports:
        return []

    open_ports: list[int] = []
    with ThreadPoolExecutor(max_workers=max_workers) as exec:
        future_to_port = {
            exec.submit(_check_tcp_port, ip, port, timeout): port
            for port in ports
        }
        for future in as_completed(future_to_port):
            if future.result():
                open_ports.append(future_to_port[future])

    return sorted(open_ports)


def get_service_name(
        port: int,
        ports: dict[str, dict[int, str]] | list[int] | tuple[int, ...],
        protocol: str = 'tcp',
) -> str:
    """Возвращает читаемое имя сервиса, соответствующее порту.

    Имя сначала ищется в переданной базе портов для указанного протокола,
    затем — по протоколам ``tcp`` и ``udp``. Если совпадений нет,
    используется системная функция :func:`socket.getservbyport`.
    Для списка или кортежа номеров поиск сразу идёт в системной базе.

    Args:
        port (int): Номер порта.
        ports (dict[str, dict[int, str]] | list[int] | tuple[int, ...]):
            Словарь служб по протоколам либо последовательность номеров.
        protocol (str): Имя транспортного протокола (``'tcp'`` или ``'udp'``).
            По умолчанию ``'tcp'``.

    Returns:
        str: Имя сервиса, например ``'ssh (The Secure Shell (SSH) Protocol)'``,
            или ``'unknown'``, если имя определить не удалось.
    """
    protocol = protocol.lower()
    if isinstance(ports, dict):
        proto_ports = ports.get(protocol, {})
        if port in proto_ports:
            return proto_ports[port]
        for other_proto in ('tcp', 'udp'):
            if port in ports.get(other_proto, {}):
                return ports[other_proto][port]

    try:
        return socket.getservbyport(port, protocol)
    except OSError:
        return 'unknown'


def _scan_host_details(
        ip: str,
        ports_map: dict[str, dict[int, str]] | list[int],
        port_workers: int,
        timeout: float,
) -> dict[str, object]:
    """Собирает подробную информацию об одном узле.

    Сканирует TCP-порты указанного узла с помощью :func:`scan_ports` и для
    каждого открытого порта определяет имя соответствующего сервиса через
    :func:`get_service_name`. Результат оформляется в виде словаря, готового
    к использованию в итоговом отчёте сканирования.

    Args:
        ip (str): IPv4- или IPv6-адрес сканируемого узла.
        ports_map (dict[str, dict[int, str]] | list[int]): Список портов либо
            словарь базы портов (например, ``PORTS_DB``).
        port_workers (int): Максимальное число потоков, одновременно
            проверяющих порты.
        timeout (float): Тайм-аут установления соединения для каждого порта
            в секундах.

    Returns:
        dict[str, object]: Словарь с ключами ``'ip'`` (адрес узла),
            ``'status'`` (строка ``'online'``) и ``'open_ports'`` (список
            словарей с ключами ``'port'``, ``'protocol'`` и ``'service'``).
    """
    open_ports = scan_ports(
        ip, ports_map, max_workers=port_workers, timeout=timeout,
    )
    service_names = [
        {
            'port': port,
            'protocol': 'tcp',
            'service': get_service_name(port, ports_map),
        }
        for port in open_ports
    ]
    return {
        'ip': ip,
        'status': 'online',
        'open_ports': service_names,
    }


def get_scan_result(
        ip: str | None = None,
        mask: str | int = 24,
        ports: dict[str, dict[int, str]] = PORTS_DB,
        host_workers: int = 50,
        port_workers: int = 50,
        timeout: float = 0.5,
) -> list[dict[str, object]]:
    """Выполняет полное сканирование сети и возвращает сведения об узлах.

    Строит диапазон сети по заданным адресу и маске с помощью
    :func:`get_network_range`, находит активные узлы через :func:`scan_hosts`,
    а затем параллельно собирает подробности о каждом из них с помощью
    :func:`_scan_host_details`. Итоговый список сортируется по возрастанию
    IP-адреса.

    Args:
        ip (str | None): IPv4- или IPv6-адрес, на основе которого строится
            сеть. Если ``None``, используется локальный IP-адрес. По умолчанию
            ``None``.
        mask (str | int): Маска сети в точечно-десятичной нотации или длина
            префикса. По умолчанию ``24``.
        ports (dict[str, dict[int, str]]): База портов для сканирования
            (например, ``PORTS_DB``). По умолчанию ``PORTS_DB``.
        host_workers (int): Максимальное число потоков, одновременно
            проверяющих узлы. По умолчанию ``50``.
        port_workers (int): Максимальное число потоков, одновременно
            проверяющих порты каждого узла. По умолчанию ``50``.
        timeout (float): Тайм-аут установления соединения для каждого порта
            в секундах. По умолчанию ``0.5``.

    Returns:
        list[dict[str, object]]: Список словарей с информацией об активных
            узлах (см. :func:`_scan_host_details`), отсортированный по
            возрастанию IP-адреса. Пустой список, если узлы не найдены.

    Raises:
        RuntimeError: Не удалось определить локальный IP-адрес.
        ValueError: Ошибка адреса, маски или параметров проверки.
        OSError: Системная ошибка в рабочем потоке. При сбое частичный
            список узлов не возвращается.
    """
    network = get_network_range(ip, mask)
    if network is None:
        return []

    active_hosts = scan_hosts(network, max_workers=host_workers)

    hosts_data: list[dict[str, object]] = []
    if active_hosts:
        parallel_hosts = min(len(active_hosts), 10)
        with ThreadPoolExecutor(max_workers=parallel_hosts) as exec:
            futures = [
                exec.submit(
                    _scan_host_details, host_ip, ports, port_workers, timeout,
                )
                for host_ip in active_hosts
            ]
            for future in as_completed(futures):
                hosts_data.append(future.result())
    hosts_data.sort(key=lambda item: ipa.ip_address(str(item['ip'])))
    return hosts_data
