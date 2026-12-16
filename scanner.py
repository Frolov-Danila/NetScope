import socket
import ipaddress as ipa
import errno
import platform
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed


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
        str | None: Локальный IP-адрес.``None`` если адрес не удалось определить (например, нет маршрута к сети).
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


def get_network_range(ip: str | None = None, mask: str = '255.255.255.0') -> ipa.IPv4Network | ipa.IPv6Network:
    """Строит диапазон сети (подсеть), содержащий заданный IP-адрес.
    
    Args:
        ip (str | None): IPv4- или IPv6-адрес, на основе которого строится
            сеть. Если ``None``, локальный IP-адрес определяется через
            :func:`get_local_ip`.
        mask (str): Маска сети в точечно-десятичной нотации или длина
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
    target_ip = ip if ip != None else get_local_ip()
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
        if system_name == 'windows':
            cmd = ['ping', '-n', '1', '-w', str(int(timeout * 1000)), ip]
        else:
            cmd = ['ping', '-c', '1', '-W', max(1, int(timeout)), ip]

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
    test_ports = (80, 443, 445, 22, 135)

    for port in test_ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sct:
            sct.settimeout(timeout)
            try:
                code = sct.connect((ip, port))
                if code == 0 or code in refused_codes:
                    return True
            except OSError:
                continue

    return False


def scan_hosts(
    network: ipa.IPv4Network | ipa.IPv6Network,
    max_workers: int = 50,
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

    Returns:
        list[str]: Отсортированный список IP-адресов активных узлов. Пустой
            список, если в сети нет доступных узлов.
    """
    hosts = [str(host) for host in network.hosts()]
    if not hosts:
        return []

    active_hosts = []
    with ThreadPoolExecutor(max_workers=max_workers) as exec:
        future_to_ip = {exec.submit(check_host, ip): ip for ip in hosts}
        for future in as_completed(future_to_ip):
            ip = future_to_ip[future]
            try:
                if future.result():
                    active_hosts.append(ip)
            except Exception:
                pass
    return sorted(active_hosts, key=ipa.ip_address)