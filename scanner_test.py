"""Тесты для функций модуля :mod:`scanner`.

Сетевые операции изолируются с помощью моков, поэтому тесты не зависят от
реального состояния сети и работают быстро и детерминированно.
"""

import ipaddress as ipa
import socket
import unittest
from unittest.mock import MagicMock, patch

from scanner import (
    DEFAULT_PORTS,
    _check_tcp_port,
    _create_tcp_socket,
    _scan_host_details,
    check_host,
    get_local_ip,
    get_network_range,
    get_scan_result,
    get_service_name,
    scan_hosts,
    scan_ports,
)


class GetLocalIpTests(unittest.TestCase):
    """Тесты для :func:`scanner.get_local_ip`."""

    @staticmethod
    def _mock_socket(getsockname=('192.168.0.10', 53)):
        sock = MagicMock()
        sock.getsockname.return_value = getsockname
        ctx = MagicMock()
        ctx.__enter__.return_value = sock
        return ctx, sock

    def test_returns_ipv4_address(self):
        ctx, _ = self._mock_socket()
        with patch('scanner.socket.socket', return_value=ctx) as mock_socket:
            self.assertEqual(get_local_ip(), '192.168.0.10')
        mock_socket.assert_called_once_with(socket.AF_INET, socket.SOCK_DGRAM)

    def test_returns_ipv6_address(self):
        ctx, _ = self._mock_socket(('fe80::1', 53, 0, 0))
        with patch('scanner.socket.socket', return_value=ctx) as mock_socket:
            self.assertEqual(get_local_ip(ipv6=True), 'fe80::1')
        mock_socket.assert_called_once_with(socket.AF_INET6, socket.SOCK_DGRAM)

    def test_returns_none_on_oserror(self):
        ctx, sock = self._mock_socket()
        sock.connect.side_effect = OSError('no route to host')
        with patch('scanner.socket.socket', return_value=ctx):
            self.assertIsNone(get_local_ip())


class GetNetworkRangeTests(unittest.TestCase):
    """Тесты для :func:`scanner.get_network_range`."""

    def test_dotted_mask(self):
        net = get_network_range('192.168.1.50', '255.255.255.0')
        self.assertEqual(str(net), '192.168.1.0/24')

    def test_prefix_mask_as_int(self):
        net = get_network_range('192.168.1.50', 24)
        self.assertEqual(str(net), '192.168.1.0/24')

    def test_prefix_mask_with_slash(self):
        net = get_network_range('192.168.1.50', '/24')
        self.assertEqual(str(net), '192.168.1.0/24')

    def test_ipv6_network(self):
        net = get_network_range('2001:db8::1', '64')
        self.assertEqual(net.version, 6)
        self.assertEqual(str(net), '2001:db8::/64')

    def test_uses_local_ip_when_not_given(self):
        with patch('scanner.get_local_ip', return_value='10.0.0.5'):
            net = get_network_range(mask=24)
        self.assertEqual(str(net), '10.0.0.0/24')

    def test_raises_when_local_ip_unknown(self):
        with patch('scanner.get_local_ip', return_value=None):
            with self.assertRaises(RuntimeError):
                get_network_range()

    def test_raises_on_invalid_ip(self):
        with self.assertRaises(ValueError):
            get_network_range('999.999.999.999', 24)


class CheckHostTests(unittest.TestCase):
    """Тесты для :func:`scanner.check_host`."""

    @staticmethod
    def _tcp_socket(connect_result=None, side_effect=None):
        sock = MagicMock()
        if side_effect is not None:
            sock.connect_ex.side_effect = side_effect
        else:
            sock.connect_ex.return_value = connect_result
        ctx = MagicMock()
        ctx.__enter__.return_value = sock
        return ctx

    def test_ping_success_returns_true(self):
        with patch('scanner.shutil.which', return_value='ping'), \
                patch('scanner.platform.system', return_value='Windows'), \
                patch('scanner.subprocess.run') as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            self.assertTrue(check_host('192.168.0.1'))
            cmd = mock_run.call_args[0][0]
            self.assertEqual(cmd[0], 'ping')
            self.assertIn('192.168.0.1', cmd)

    def test_ping_failure_falls_back_to_tcp_success(self):
        ctx = self._tcp_socket(connect_result=0)
        with patch('scanner.shutil.which', return_value='ping'), \
                patch('scanner.platform.system', return_value='Windows'), \
                patch('scanner.subprocess.run') as mock_run, \
                patch('scanner.socket.socket', return_value=ctx):
            mock_run.return_value = MagicMock(returncode=1)
            self.assertTrue(check_host('192.168.0.1'))

    def test_ping_arguments_are_strings(self):
        """На Linux все аргументы subprocess должны быть строками."""
        with (
            patch('scanner.shutil.which', return_value='ping'),
            patch('scanner.platform.system', return_value='Linux'),
            patch('scanner.subprocess.run') as run,
        ):
            run.return_value.returncode = 0
            self.assertTrue(check_host('10.0.32.1'))
        args = run.call_args.args[0]
        self.assertTrue(all(isinstance(arg, str) for arg in args))

    def test_tcp_refused_code_returns_true(self):
        ctx = self._tcp_socket(connect_result=111)
        with patch('scanner.shutil.which', return_value=None), \
                patch('scanner.socket.socket', return_value=ctx):
            self.assertTrue(check_host('192.168.0.1'))

    def test_all_checks_fail_returns_false(self):
        ctx = self._tcp_socket(side_effect=OSError('refused'))
        with (
            patch('scanner.shutil.which', return_value=None),
            patch('scanner.socket.socket', return_value=ctx) as mock_socket,
        ):
            self.assertFalse(check_host('192.168.0.1'))
        self.assertEqual(mock_socket.call_count, len(DEFAULT_PORTS))

    def test_ping_subprocess_error_is_ignored(self):
        ctx = self._tcp_socket(side_effect=OSError('refused'))
        with patch('scanner.shutil.which', return_value='ping'), \
                patch('scanner.platform.system', return_value='Windows'), \
                patch('scanner.subprocess.run',
                      side_effect=OSError('boom')), \
                patch('scanner.socket.socket', return_value=ctx):
            self.assertFalse(check_host('192.168.0.1'))


class ScanHostsTests(unittest.TestCase):
    """Тесты для :func:`scanner.scan_hosts`."""

    def test_returns_sorted_active_hosts(self):
        net = ipa.ip_network('192.168.1.0/29')
        active = {'192.168.1.3', '192.168.1.1'}
        with patch('scanner.check_host',
                   side_effect=lambda ip: ip in active):
            result = scan_hosts(net, max_workers=4)
        self.assertEqual(result, ['192.168.1.1', '192.168.1.3'])

    def test_no_active_hosts_returns_empty(self):
        net = ipa.ip_network('192.168.1.0/29')
        with patch('scanner.check_host', return_value=False):
            self.assertEqual(scan_hosts(net, max_workers=4), [])

    def test_host_worker_error(self):
        """Сбой проверки узла передаётся вызывающему коду."""
        net = ipa.ip_network('10.0.32.1/32')
        with patch('scanner.check_host', side_effect=RuntimeError('host')):
            with self.assertRaisesRegex(RuntimeError, 'host'):
                scan_hosts(net)

    def test_max_hosts_limits_scan(self):
        net = ipa.ip_network('192.168.1.0/24')
        with patch('scanner.check_host', return_value=True):
            result = scan_hosts(net, max_workers=4, max_hosts=2)
        self.assertEqual(result, ['192.168.1.1', '192.168.1.2'])

    def test_zero_max_hosts_returns_empty(self):
        net = ipa.ip_network('192.168.1.0/24')
        with patch('scanner.check_host', return_value=True):
            self.assertEqual(scan_hosts(net, max_hosts=0), [])


class CreateTcpSocketTests(unittest.TestCase):
    """Тесты для :func:`scanner._create_tcp_socket`."""

    def test_ipv4_family(self):
        with patch('scanner.socket.socket') as mock_socket:
            sct = _create_tcp_socket('192.168.0.1', timeout=1.5)
        mock_socket.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        sct.settimeout.assert_called_once_with(1.5)

    def test_ipv6_family(self):
        with patch('scanner.socket.socket') as mock_socket:
            _create_tcp_socket('::1')
        mock_socket.assert_called_once_with(
            socket.AF_INET6, socket.SOCK_STREAM
        )


class CheckTcpPortTests(unittest.TestCase):
    """Тесты для :func:`scanner._check_tcp_port`."""

    @staticmethod
    def _socket_context(connect_ex_result=None, side_effect=None):
        sock = MagicMock()
        if side_effect is not None:
            sock.connect_ex.side_effect = side_effect
        else:
            sock.connect_ex.return_value = connect_ex_result
        ctx = MagicMock()
        ctx.__enter__.return_value = sock
        return ctx

    def test_open_port_returns_true(self):
        ctx = self._socket_context(connect_ex_result=0)
        with patch('scanner._create_tcp_socket', return_value=ctx):
            self.assertTrue(_check_tcp_port('192.168.0.1', 80))

    def test_closed_port_returns_false(self):
        ctx = self._socket_context(connect_ex_result=111)
        with patch('scanner._create_tcp_socket', return_value=ctx):
            self.assertFalse(_check_tcp_port('192.168.0.1', 80))

    def test_oserror_returns_false(self):
        ctx = self._socket_context(side_effect=OSError('fail'))
        with patch('scanner._create_tcp_socket', return_value=ctx):
            self.assertFalse(_check_tcp_port('192.168.0.1', 80))


class ScanPortsTests(unittest.TestCase):
    """Тесты для :func:`scanner.scan_ports`."""

    def test_filters_and_sorts_open_ports(self):
        open_set = {22, 80}
        with patch('scanner._check_tcp_port',
                   side_effect=lambda ip, port, timeout: port in open_set):
            result = scan_ports('192.168.0.1', [80, 22, 443])
        self.assertEqual(result, [22, 80])

    def test_accepts_ports_database_dict(self):
        ports_db = {'tcp': {443: 'https', 80: 'http'}, 'udp': {53: 'dns'}}
        with patch('scanner._check_tcp_port', return_value=True):
            result = scan_ports('192.168.0.1', ports_db)
        self.assertEqual(result, [80, 443])

    def test_empty_list_returns_empty(self):
        self.assertEqual(scan_ports('192.168.0.1', []), [])

    def test_empty_database_returns_empty(self):
        self.assertEqual(scan_ports('192.168.0.1', {'tcp': {}}), [])

    def test_port_worker_error(self):
        """При сбое одного задания частичный результат не выдаётся."""
        results = [True, RuntimeError('port')]
        with patch('scanner._check_tcp_port', side_effect=results):
            with self.assertRaisesRegex(RuntimeError, 'port'):
                scan_ports('10.0.32.1', [80, 443], max_workers=1)


class GetServiceNameTests(unittest.TestCase):
    """Тесты для :func:`scanner.get_service_name`."""

    def setUp(self):
        self.ports_db = {'tcp': {80: 'http'}, 'udp': {53: 'dns'}}

    def test_name_from_requested_protocol(self):
        self.assertEqual(get_service_name(80, self.ports_db, 'tcp'), 'http')

    def test_name_from_other_protocol(self):
        self.assertEqual(get_service_name(53, self.ports_db, 'tcp'), 'dns')

    def test_fallback_to_socket_database(self):
        with patch('scanner.socket.getservbyport',
                   return_value='http') as mock_getserv:
            self.assertEqual(get_service_name(80, {'tcp': {}}), 'http')
        mock_getserv.assert_called_once_with(80, 'tcp')

    def test_unknown_when_socket_raises(self):
        with patch('scanner.socket.getservbyport', side_effect=OSError):
            self.assertEqual(get_service_name(80, {'tcp': {}}), 'unknown')

    def test_fallback_without_service_names(self):
        """Для номеров без подписей имя берётся из системной базы."""
        for ports in ({}, [], (), [80], (80,)):
            with self.subTest(ports=ports):
                with patch('scanner.socket.getservbyport') as lookup:
                    lookup.return_value = 'http'
                    self.assertEqual(get_service_name(80, ports), 'http')
                    lookup.assert_called_once_with(80, 'tcp')

    def test_missing_service_returns_unknown(self):
        """Отсутствие записи во всех справочниках даёт строку unknown."""
        with patch('scanner.socket.getservbyport', side_effect=OSError):
            self.assertEqual(get_service_name(80, {}), 'unknown')
            self.assertEqual(get_service_name(80, [80]), 'unknown')


class ScanHostDetailsTests(unittest.TestCase):
    """Тесты для :func:`scanner._scan_host_details`."""

    def test_builds_details_dict(self):
        names = {22: 'ssh', 80: 'http'}
        with patch('scanner.scan_ports', return_value=[22, 80]), \
                patch('scanner.get_service_name',
                      side_effect=lambda port, ports: names[port]):
            result = _scan_host_details('192.168.0.1', {'tcp': {}}, 50, 0.5)
        self.assertEqual(result, {
            'ip': '192.168.0.1',
            'status': 'online',
            'open_ports': [
                {'port': 22, 'protocol': 'tcp', 'service': 'ssh'},
                {'port': 80, 'protocol': 'tcp', 'service': 'http'},
            ],
        })

    def test_no_open_ports(self):
        with patch('scanner.scan_ports', return_value=[]):
            result = _scan_host_details('192.168.0.1', {'tcp': {}}, 50, 0.5)
        self.assertEqual(result['open_ports'], [])
        self.assertEqual(result['status'], 'online')


class GetScanResultTests(unittest.TestCase):
    """Тесты для :func:`scanner.get_scan_result`."""

    def test_returns_sorted_hosts(self):
        net = ipa.ip_network('192.168.1.0/29')

        def details(ip, *_args):
            """Возвращает данные узла без обращения к сети."""
            return {'ip': ip, 'status': 'online', 'open_ports': []}

        with patch('scanner.get_network_range', return_value=net), \
                patch('scanner.scan_hosts',
                      return_value=['192.168.1.2', '192.168.1.1']), \
                patch('scanner._scan_host_details', side_effect=details):
            result = get_scan_result('192.168.1.1')
        self.assertEqual([h['ip'] for h in result],
                         ['192.168.1.1', '192.168.1.2'])

    def test_returns_empty_when_network_unknown(self):
        with patch('scanner.get_network_range', return_value=None):
            self.assertEqual(get_scan_result(), [])

    def test_details_worker_error(self):
        """Ошибка сборки записи узла доходит до вызывающего кода."""
        with (
            patch('scanner.scan_hosts', return_value=['10.0.32.1']),
            patch('scanner._scan_host_details', side_effect=OSError('fail')),
        ):
            with self.assertRaisesRegex(OSError, 'fail'):
                get_scan_result('10.0.32.1', 32)

    def test_returns_empty_when_no_active_hosts(self):
        net = ipa.ip_network('192.168.1.0/29')
        with patch('scanner.get_network_range', return_value=net), \
                patch('scanner.scan_hosts', return_value=[]):
            self.assertEqual(get_scan_result(), [])


if __name__ == '__main__':
    unittest.main()
