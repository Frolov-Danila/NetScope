"""Тесты для функций модуля :mod:`ports_parser`.

Загрузка реестра IANA подменяется моком, поэтому тесты не обращаются к сети
и работают детерминированно.
"""

import ast
import importlib.util
import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import URLError

import ports_parser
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

    def test_malformed_ranges_are_skipped(self):
        """Некорректный диапазон не прерывает обработку остальных строк."""
        for value in ('-1', '80-', '--', '1-2-3', 'abc-2', '1_x', '1-²'):
            with self.subTest(value=value):
                self.assertEqual(port_range_check(value), [])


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

    def test_invalid_rows_do_not_hide_valid_entries(self):
        """За неполной строкой и плохим диапазоном читается верный порт."""
        self.CSV_TEXT = (
            'Service Name,Port Number,Transport Protocol,Description\n'
            'incomplete,22\n'
            'bad,1-2-3,tcp,Invalid\n'
            'http,80,tcp,HTTP\n'
        )
        module = self._run_parser()
        self.assertEqual(module.TCP_PORTS[80], 'http (HTTP)')
        self.assertNotIn(22, module.TCP_PORTS)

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


class ParserCommandTests(unittest.TestCase):
    """Проверяет параметры запуска и сохранность старого справочника."""

    def setUp(self):
        """Подменяет загрузку реестра и выделяет временную папку."""
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.target = Path(folder) / 'результат' / 'мои порты.py'
        self.args = ['--output', self.target.as_posix()]
        self.download = self.enterContext(patch('ports_parser.url.urlopen'))
        self.download.return_value = io.BytesIO(
            CreatePortsFileTests.CSV_TEXT.encode('utf-8-sig')
        )

    def test_custom_path(self):
        """Файл создаётся по указанному пути, включая новую подпапку."""
        ports_parser.main(self.args)
        text = self.target.read_text(encoding='utf-8')
        self.assertIn('World Wide Web HTTP', text)
        self.assertIn('PORTS_DB', text)
        ast.parse(text)

    def test_default_path(self):
        """Без параметров сохраняется прежнее имя файла."""
        with patch('ports_parser.create_ports_file') as create:
            ports_parser.main([])
        create.assert_called_once_with(Path('ports.py'))

    def test_help_does_not_download(self):
        """Справка завершается без обращения к реестру."""
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit) as result:
            ports_parser.main(['--help'])
        self.assertEqual(result.exception.code, 0)
        self.assertIn('--output', output.getvalue())
        self.download.assert_not_called()

    def assert_failed_update(self, expected):
        """Проверяет сообщение, код завершения и сохранность файла.

        Args:
            expected: Фрагмент ожидаемого сообщения об ошибке.
        """
        self.target.parent.mkdir(exist_ok=True)
        self.target.write_text('old', encoding='utf-8')
        errors = io.StringIO()
        with redirect_stderr(errors), self.assertRaises(SystemExit) as result:
            ports_parser.main(self.args)
        self.assertEqual(result.exception.code, 1)
        self.assertIn(expected, errors.getvalue())
        self.assertNotIn('Traceback', errors.getvalue())
        self.assertEqual(self.target.read_text(encoding='utf-8'), 'old')
        self.assertEqual(list(self.target.parent.iterdir()), [self.target])

    def test_download_error(self):
        """Если нет связи с IANA, прежняя версия остаётся на месте."""
        self.download.side_effect = URLError('offline')
        self.assert_failed_update('offline')

    def test_bad_registry(self):
        """Повреждённые или пустые данные не заменяют справочник."""
        for data in (
            b'not a registry', b'\xff',
            b'Service Name,Port Number,Transport Protocol\n',
        ):
            with self.subTest(data=data):
                self.download.return_value = io.BytesIO(data)
                self.assert_failed_update('реестр')

    def test_write_error(self):
        """При сбое записи временный файл удаляется."""
        self.target.parent.mkdir(exist_ok=True)
        self.target.write_text('old', encoding='utf-8')
        with patch.object(Path, 'write_text', side_effect=OSError('disk')):
            with self.assertRaisesRegex(OSError, 'disk'):
                create_ports_file(self.target)
        self.assertEqual(self.target.read_text(encoding='utf-8'), 'old')
        self.assertEqual(list(self.target.parent.iterdir()), [self.target])

    def test_replace_error(self):
        """Ошибка замены файла показывается пользователю."""
        error = PermissionError('busy')
        with patch.object(Path, 'replace', side_effect=error):
            self.assert_failed_update('busy')


if __name__ == '__main__':
    unittest.main()
