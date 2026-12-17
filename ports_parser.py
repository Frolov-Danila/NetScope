import csv
import urllib.request as url
import io
import pprint


EXTRA_PORTS = {
    "tcp": {
        2375: "docker (Docker REST API, unencrypted)",
        2376: "docker-tls (Docker REST API, TLS)",
        3000: "dev-server (Node.js / Grafana / Gitea)",
        5000: "flask-registry (Flask / Docker Registry)",
        5601: "kibana (Kibana Web UI)",
        6379: "redis (Redis In-Memory Store)",
        6443: "kubernetes-api (Kubernetes API Server)",
        8000: "http-alt (Django / Gunicorn / Dev HTTP)",
        8080: "http-proxy (HTTP Proxy / Tomcat / Jenkins)",
        8443: "https-alt (HTTPS Alternative)",
        9000: "php-fpm-minio (PHP-FPM / MinIO / SonarQube)",
        9090: "prometheus-cockpit (Prometheus / Cockpit)",
        9200: "elasticsearch-http (Elasticsearch HTTP API)",
        11211: "memcached (Memcached)",
        15672: "rabbitmq-mgmt (RabbitMQ Management UI)",
        25565: "minecraft (Minecraft Server)",
        27017: "mongodb (MongoDB)",
        32400: "plex (Plex Media Server)",
    },
    "udp": {
        5353: "mdns (Multicast DNS / Bonjour)",
        51820: "wireguard (WireGuard VPN)",
    },
}
IANA_URL = (
    'https://www.iana.org/assignments/service-names-port-numbers/'
    'service-names-port-numbers.csv'
)


def port_range_check(port: str) -> list[int]:
    """Преобразует строку с номером порта или диапазоном портов
    в список целых чисел.

    Args:
        port (str): Строка с одиночным номером порта (например, ``"80"``) или
            диапазоном портов (например, ``"1000-1010"``).

    Returns:
        list[int]: Список номеров портов. Корректный одиночный порт даёт
            список из одного элемента, корректный диапазон — последовательность
            всех портов этого диапазона. Некорректный ввод или порт вне
            диапазона ``0..65535`` даёт пустой список.
    """
    if '-' in port:
        start, end = [int(el) for el in port.split('-')]
        if 0 <= start <= end <= 65535:
            return list(range(start, end + 1))
        return []
    elif port.isdigit():
        port = int(port)
        if 0 <= port <= 65535:
            return [port]
        return []
    return []


def _format_ports(name: str, mapping: dict[int, str]) -> str:
    """Форматирует словарь портов в PEP8-совместимый литерал.

    Открывающая и закрывающая фигурные скобки размещаются на отдельных
    строках, а элементы словаря получают отступ в четыре пробела. Длинные
    строковые значения переносятся средствами :func:`pprint.pformat` с
    сохранением корректного синтаксиса.

    Args:
        name (str): Имя переменной, которой присваивается словарь.
        mapping (dict[int, str]): Словарь соответствия «порт — сервис».

    Returns:
        str: Готовая строка с присваиванием словаря.
    """
    if not mapping:
        return f'{name}: dict[int, str] = {{}}\n'
    body = pprint.pformat(mapping, indent=4, width=79, sort_dicts=False)
    lines = body[1:-1].split('\n')
    lines[0] = '    ' + lines[0].lstrip()
    literal = '{\n' + '\n'.join(lines) + '\n}'
    return f'{name}: dict[int, str] = {literal}\n'


def create_ports_file(filename: str = "ports.py") -> None:
    """Формирует Python-модуль, сопоставляющий TCP/UDP-порты и названия
    сервисов.

    Скачивает CSV-реестр IANA «Service Names and Port Numbers», извлекает
    записи для протоколов TCP и UDP и объединяет их с вручную
    поддерживаемым словарём ``EXTRA_PORTS``. Результат записывается в
    Python-файл, содержащий словари ``TCP_PORTS``, ``UDP_PORTS`` и
    ``PORTS_DB``.

    Args:
        filename (str): Путь к генерируемому Python-файлу.
            По умолчанию ``"ports.py"``.

    Returns:
        None: Функция записывает сгенерированный модуль в ``filename``
            и не возвращает значения.

    Raises:
        urllib.error.URLError: Если реестр IANA недоступен.
        OSError: Если выходной файл не удалось открыть для записи.
    """
    with url.urlopen(IANA_URL, timeout=20) as response:
        text = response.read().decode('utf-8')

    tcp_ports = {}
    udp_ports = {}

    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        protocol = row.get('Transport Protocol', '').strip().lower()
        if protocol not in ('tcp', 'udp'):
            continue

        service = row.get('Service Name', '').strip()
        description = row.get('Description', '').strip()
        if not service:
            continue

        ports = port_range_check(row.get('Port Number', '').strip())
        if not ports:
            continue

        if protocol == 'tcp':
            target = tcp_ports
        else:
            target = udp_ports

        for port in ports:
            label = service
            if description:
                description = ' '.join(description.split()).strip()
                if 'IANA assigned this' in description:
                    description = (
                        description.split('IANA assigned this')[0].strip()
                    )
                label += f' ({description})'
            target.setdefault(port, label)

    for protocol, rows in EXTRA_PORTS.items():
        if protocol == 'tcp':
            target = tcp_ports
        else:
            target = udp_ports

        for port, label in rows.items():
            target.setdefault(port, label)

    content = (
        _format_ports('TCP_PORTS', tcp_ports)
        + _format_ports('UDP_PORTS', udp_ports)
        + 'PORTS_DB: dict[str, dict[int, str]] = {\n'
        '    "tcp": TCP_PORTS,\n'
        '    "udp": UDP_PORTS,\n'
        '}\n'
    )

    with open(filename, 'w', encoding='utf-8') as file:
        file.write(content)


if __name__ == '__main__':
    create_ports_file()
