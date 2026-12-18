"""Тесты для функций модуля :mod:`ports_parser`.

Загрузка реестра IANA подменяется моком, поэтому тесты не обращаются к сети
и работают детерминированно.
"""

import ast
import importlib.util
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from ports_parser import (
    EXTRA_PORTS,
    _format_ports,
    create_ports_file,
    port_range_check,
)


class PortRangeCheckTests(unittest.TestCase):
    """Тесты для :func:`ports_parser.port_range_check`."""

    def test_single_port(self):
        self.assertEqual(port_range_check('80'), [80])

    def test_boundary_zero(self):
        self.assertEqual(port_range_check('0'), [0])

    def test_boundary_max(self):
        self.assertEqual(port_range_check('65535'), [65535])

    def test_port_out_of_range(self):
        self.assertEqual(port_range_check('65536'), [])

    def test_range(self):
        self.assertEqual(port_range_check('1000-1003'),
                         [1000, 1001, 1002, 1003])

    def test_range_single_value(self):
        self.assertEqual(port_range_check('80-80'), [80])

    def test_range_zero(self):
        self.assertEqual(port_range_check('0-2'), [0, 1, 2])

    def test_reversed_range(self):
        self.assertEqual(port_range_check('10-5'), [])

    def test_range_out_of_range(self):
        self.assertEqual(port_range_check('100-70000'), [])

    def test_non_numeric(self):
        self.assertEqual(port_range_check('abc'), [])

    def test_empty_string(self):
        self.assertEqual(port_range_check(''), [])

    def test_malformed_range_raises(self):
        with self.assertRaises(ValueError):
            port_range_check('-1')


class FormatPortsTests(unittest.TestCase):
    """Тесты для :func:`ports_parser._format_ports`."""

    def test_empty_mapping(self):
        self.assertEqual(_format_ports('EMPTY', {}),
                         'EMPTY: dict[int, str] = {}\n')

    def test_single_entry(self):
        result = _format_ports('TCP_PORTS', {80: 'http'})
        self.assertTrue(result.startswith('TCP_PORTS: dict[int, str] = {\n'))
        self.assertTrue(result.endswith('\n}\n'))
        self.assertIn('    80: ', result)

    def test_literal_is_valid_and_complete(self):
        mapping = {80: 'http', 443: 'https', 22: 'ssh'}
        result = _format_ports('TCP_PORTS', mapping)
        literal = result.split('=', 1)[1].strip()
        self.assertEqual(ast.literal_eval(literal), mapping)


class CreatePortsFileTests(unittest.TestCase):
    """Тесты для :func:`ports_parser.create_ports_file`."""

    CSV_TEXT = (
        'Service Name,Port Number,Transport Protocol,Description\n'
        'http,80,tcp,World Wide Web HTTP\n'
        'range-test,1000-1002,tcp,Test range service\n'
        'domain,53,udp,Domain Name Server\n'
        'sctp-test,9999,sctp,Should be ignored\n'
        'badport,abc,tcp,Bad port number\n'
        ',7777,tcp,No service name\n'
        'iana-test,5555,tcp,Some description IANA assigned this to somebody\n'
    )

    def _run_parser(self):
        response = MagicMock()
        response.read.return_value = self.CSV_TEXT.encode('utf-8')
        response.__enter__.return_value = response

        with tempfile.TemporaryDirectory() as tmp_dir:
            filename = os.path.join(tmp_dir, 'ports_out.py')
            with patch('ports_parser.url.urlopen', return_value=response):
                create_ports_file(filename)
            spec = importlib.util.spec_from_file_location(
                'ports_out', filename)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        return module

    def test_parses_tcp_entries(self):
        module = self._run_parser()
        self.assertEqual(module.TCP_PORTS[80], 'http (World Wide Web HTTP)')

    def test_expands_port_ranges(self):
        module = self._run_parser()
        for port in (1000, 1001, 1002):
            self.assertEqual(module.TCP_PORTS[port],
                             'range-test (Test range service)')

    def test_parses_udp_entries(self):
        module = self._run_parser()
        self.assertEqual(module.UDP_PORTS[53], 'domain (Domain Name Server)')

    def test_skips_non_tcp_udp_protocols(self):
        module = self._run_parser()
        self.assertNotIn(9999, module.TCP_PORTS)
        self.assertNotIn(9999, module.UDP_PORTS)

    def test_skips_invalid_port_and_empty_service(self):
        module = self._run_parser()
        self.assertNotIn(7777, module.TCP_PORTS)

    def test_trims_iana_assigned_note(self):
        module = self._run_parser()
        self.assertEqual(module.TCP_PORTS[5555],
                         'iana-test (Some description)')

    def test_merges_extra_ports(self):
        module = self._run_parser()
        self.assertEqual(module.TCP_PORTS[2375],
                         EXTRA_PORTS['tcp'][2375])
        self.assertEqual(module.PORTS_DB['udp'][5353],
                         EXTRA_PORTS['udp'][5353])

    def test_ports_db_structure(self):
        module = self._run_parser()
        self.assertIs(module.PORTS_DB['tcp'], module.TCP_PORTS)
        self.assertIs(module.PORTS_DB['udp'], module.UDP_PORTS)


if __name__ == '__main__':
    unittest.main()
