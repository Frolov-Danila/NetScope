import unittest
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
from tkinter import Text, Tk, Toplevel, ttk
from unittest.mock import MagicMock, mock_open, patch

from interface import (
    create_analyzer_tab,
    create_main_window,
    create_scan_table,
    create_scanner_tab,
    export_results,
    valid_ports,
)


_root = None


def tearDownModule():
    """Закрывает общее окно Tk после всех тестов модуля."""
    global _root
    if _root is not None:
        _root.destroy()
        _root = None


class GuiTestCase(unittest.TestCase):
    """Использует один интерпретатор Tcl/Tk для тестов GUI."""

    def setUp(self):
        """Создаёт отдельное скрытое окно для текущего теста."""
        global _root
        if _root is None:
            _root = Tk()
            _root.withdraw()

        self.window = Toplevel(_root)
        self.window.withdraw()
        self.addCleanup(self.window.destroy)


class TestBackground(GuiTestCase):
    def setUp(self):
        """Передаёт тестовое окно функции создания главного окна."""
        super().setUp()
        factory = patch("interface.tk.Tk", return_value=self.window)
        factory.start()
        self.addCleanup(factory.stop)

    def test_default_background(self):
        """Проверяет загрузку стандартного фона из папки проекта."""
        with patch("interface.show_error") as error:
            window = create_main_window()
        error.assert_not_called()
        expected = Path(__file__).with_name("background.png")
        self.assertEqual(Path(window.rebecca["file"]), expected)

    def test_custom_background(self):
        """Проверяет выбор файла с пробелами и кириллицей в имени."""
        with TemporaryDirectory() as folder:
            path = Path(folder) / "мой фон.png"
            copyfile(Path(__file__).with_name("background.png"), path)
            with patch("interface.show_error") as error:
                window = create_main_window(path)
            error.assert_not_called()
            self.assertEqual(Path(window.rebecca["file"]), path)

    def test_missing_background(self):
        """Проверяет, что без картинки окно остаётся доступным."""
        with TemporaryDirectory() as folder:
            path = Path(folder) / "missing.png"
            with patch("interface.show_error") as error:
                window = create_main_window(path)
            error.assert_called_once()
            self.assertIn(path.as_posix(), error.call_args.args[0])
            self.assertTrue(window.winfo_exists())


class TestPorts(unittest.TestCase):
    def test_correct_port(self):
        """Проверяет, что ``valid_ports`` принимает один порт.

        Передаёт в ``valid_ports`` строку ``"80"`` в том же виде, в
        каком её возвращает поле ввода. Номер 80 входит в диапазон от 1
        до 65535, поэтому ожидается ``True``.
        """
        self.assertTrue(valid_ports("80"))

    def test_wrong_port(self):
        """Проверяет, что ``valid_ports`` отклоняет порты выше 65535.

        Строка ``"99999"`` состоит из пяти цифр и укладывается в
        ограничение по длине. Тест ожидает ``False``, поскольку числовое
        значение превышает верхнюю границу допустимого диапазона.
        """
        self.assertFalse(valid_ports("99999"))


class TestGUI(GuiTestCase):
    def test_empty_filters(self):
        """Проверяет исходные значения фильтров вкладки анализа.

        По умолчанию в списке протоколов выбрано «Все», а поле
        IP-адреса пусто. Метод ``get_packet_filters()`` должен
        вернуть словарь, где значения ключей ``protocol`` и
        ``ip_address`` равны ``None``. Так вкладка сообщает, что
        ограничений на отбор пакетов нет.
        """
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        result = tab.get_packet_filters()
        self.assertEqual(result, {"protocol": None, "ip_address": None})

    def test_filled_filters(self):
        """Проверяет одновременное чтение протокола и IP-адреса.

        Выбирает ``TCP`` в списке протоколов и вводит ``10.0.32.2`` в
        поле адреса. Затем проверяет, что ``get_packet_filters()``
        возвращает словарь со значением ``TCP`` по ключу ``protocol`` и
        значением ``10.0.32.2`` по ключу ``ip_address``.
        """
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        tab.children["protocol"].set("TCP")
        tab.children["ip_filter"].insert(0, "10.0.32.2")
        result = tab.get_packet_filters()
        self.assertEqual(
            result,
            {"protocol": "TCP", "ip_address": "10.0.32.2"},
        )

    def test_wrong_ip(self):
        """Проверяет реакцию вкладки на некорректный IPv4-адрес.

        Вводит адрес ``999.1.1.1``, в котором первый октет превышает
        255. На время проверки ``patch`` подменяет
        ``interface.show_error``, чтобы посчитать вызовы функции без
        открытия модального окна.

        Ожидается, что ``get_packet_filters()`` вернёт ``None`` и
        вызовет ``show_error`` ровно один раз.
        """
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        tab.children["ip_filter"].insert(0, "999.1.1.1")
        with patch("interface.show_error") as error:
            self.assertIsNone(tab.get_packet_filters())
            error.assert_called_once()


class TestScanResults(GuiTestCase):
    def setUp(self):
        """Создаёт скрытую вкладку сканера с таблицей и журналом."""
        super().setUp()
        self.tab = create_scanner_tab(ttk.Notebook(self.window))
        widgets = self.tab.winfo_children()
        self.table = next(w for w in widgets if isinstance(w, ttk.Treeview))
        self.output = next(w for w in widgets if isinstance(w, Text))
        self.host = {"ip": "10.0.32.1", "status": "up", "open_ports": []}

    def test_display_scan_results(self):
        """Проверяет замену данных и вывод узлов с портом и без."""
        self.tab.display_scan_results(self.host)
        other = {
            "ip": "10.0.32.2",
            "status": "up",
            "open_ports": [{"port": 80, "protocol": "TCP"}],
        }
        self.tab.display_scan_results([other, self.host])
        first, second = self.table.get_children()
        self.assertEqual(
            self.table.item(first, "values"),
            ("10.0.32.2", "80/TCP", "up", "—"),
        )
        self.assertEqual(
            self.table.item(second, "values"),
            ("10.0.32.1", "—", "up", "—"),
        )
        self.assertEqual(
            self.output.get("1.0", "end-1c").splitlines(),
            [
                "10.0.32.2 — up. Открытых портов: 1",
                "10.0.32.1 — up. Открытых портов: 0",
            ],
        )

    def test_invalid_scan_results(self):
        """Проверяет сохранение результатов при ошибке в ответе."""
        self.tab.display_scan_results(self.host)
        rows = self.table.get_children()
        log = self.output.get("1.0", "end-1c")
        invalid = [
            {"ip": "10.0.32.2"},
            {**self.host, "open_ports": None},
            [self.host, {**self.host, "open_ports": [{"port": 80}]}],
        ]
        for results in invalid:
            with self.subTest(results=results):
                with patch("interface.show_error") as error:
                    self.tab.display_scan_results(results)
                error.assert_called_once()
                self.assertEqual(self.table.get_children(), rows)
                self.assertEqual(self.output.get("1.0", "end-1c"), log)

    def test_clear_scan_results(self):
        """Проверяет очистку таблицы и журнала по пустому списку."""
        self.tab.display_scan_results(self.host)
        self.tab.display_scan_results([])
        self.assertFalse(self.table.get_children())
        self.assertEqual(self.output.get("1.0", "end-1c"), "")


class TestAnalyzerResults(GuiTestCase):
    def setUp(self):
        """Создаёт вкладку анализа с таблицей и счётчиком пакетов."""
        super().setUp()
        self.tab = create_analyzer_tab(ttk.Notebook(self.window))
        widgets = self.tab.winfo_children()
        self.table = next(w for w in widgets if isinstance(w, ttk.Treeview))
        self.stats = next(
            w for w in widgets
            if isinstance(w, ttk.Label)
            and w["text"].startswith("Всего пакетов")
        )
        self.packet = {
            "time": "12:00",
            "src": "10.0.32.1",
            "dst": "10.0.32.2",
            "protocol": "TCP",
            "size": 60,
        }

    def test_display_packets(self):
        """Проверяет порядок строк при добавлении новых пакетов."""
        self.tab.display_packets([self.packet])
        self.tab.display_packets([])
        self.tab.display_packets([{**self.packet, "protocol": "UDP"}])
        first, second = self.table.get_children()
        self.assertEqual(
            self.table.item(first, "values"),
            ("12:00", "10.0.32.1", "10.0.32.2", "TCP", "60"),
        )
        self.assertEqual(self.table.item(second, "values")[3], "UDP")

    def test_invalid_packets(self):
        """Проверяет отказ от всей группы при ошибке в пакете."""
        self.tab.display_packets([self.packet])
        rows = self.table.get_children()
        invalid = [
            [self.packet, {"time": "12:01"}],
            [None],
            None,
            [{**self.packet, "src": ""}],
            [{**self.packet, "size": -1}],
            [{**self.packet, "size": True}],
        ]
        for packets in invalid:
            with self.subTest(packets=packets):
                with patch("interface.show_error") as error:
                    self.tab.display_packets(packets)
                error.assert_called_once()
                self.assertEqual(self.table.get_children(), rows)

    def test_update_statistics(self):
        """Проверяет сумму, разбивку по протоколам и сброс счётчиков."""
        self.tab.update_statistics({"TCP": 3, "UDP": 2, "ICMP": 0})
        self.assertEqual(
            self.stats["text"],
            "Всего пакетов: 5 | TCP: 3 | UDP: 2 | ICMP: 0",
        )
        self.tab.update_statistics({})
        self.assertEqual(self.stats["text"], "Всего пакетов: 0")

    def test_invalid_statistics(self):
        """Проверяет сохранение сводки при неверных счётчиках."""
        self.tab.update_statistics({"TCP": 3})
        invalid = [
            None,
            [],
            {"": 1},
            {"TCP": "2"},
            {"UDP": -1},
            {"TCP": 1.5},
            {"TCP": 1, "ICMP": True},
        ]
        for statistics in invalid:
            with self.subTest(statistics=statistics):
                with patch("interface.show_error") as error:
                    self.tab.update_statistics(statistics)
                error.assert_called_once()
                self.assertEqual(
                    self.stats["text"], "Всего пакетов: 3 | TCP: 3"
                )


class TestExport(GuiTestCase):
    def test_export_csv(self):
        """Проверяет заголовки и порядок данных при экспорте в CSV.

        Создаёт таблицу в скрытом окне и добавляет одну запись об
        открытом порте 80 со службой HTTP на узле ``10.0.32.2``. Вызов
        функции ``export_results`` с путём к временному файлу позволяет
        сохранить таблицу без диалога выбора файла.

        Читает файл в кодировке ``utf-8-sig`` и сравнивает его
        содержимое с двумя ожидаемыми строками. Первая должна содержать
        русские заголовки, вторая — значения в том же порядке. В обеих
        строках поля должны разделяться точкой с запятой.
        """
        table = create_scan_table(self.window)
        table.insert("", "end", values=("10.0.32.2", 80, "open", "HTTP"))

        with TemporaryDirectory() as folder:
            path = Path(folder) / "results.csv"
            with patch("interface.show_error") as error:
                export_results(table, path)
            error.assert_not_called()
            lines = path.read_text(encoding="utf-8-sig").splitlines()

        self.assertEqual(
            lines,
            [
                "IP-адрес;Порт;Состояние;Служба",
                "10.0.32.2;80;open;HTTP",
            ],
        )


class TestExportErrors(unittest.TestCase):
    def setUp(self):
        """Имитирует таблицу с одной строкой без запуска Tkinter."""
        self.table = MagicMock(spec=ttk.Treeview)
        self.table.__getitem__.return_value = ("ip",)
        self.table.heading.return_value = "IP-адрес"
        self.table.get_children.return_value = ("row1",)
        self.table.item.return_value = ("10.0.32.2",)

        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "results.csv"

    def test_export_permission_denied(self):
        """Проверяет сообщение об отказе в доступе к файлу."""
        denied = PermissionError("Доступ к файлу запрещён")
        with (
            patch("interface.open", side_effect=denied),
            patch("interface.show_error") as error,
        ):
            export_results(self.table, self.path)

        error.assert_called_once_with(str(denied))
        self.assertFalse(self.path.exists())

    def test_export_write_error(self):
        """Проверяет сбой записи данных после заголовков."""
        failure = OSError("Недостаточно места на диске")
        open_file = mock_open()
        file = open_file.return_value
        # Заголовки записываются успешно, следующая строка даёт сбой.
        file.write.side_effect = [None, failure]

        with (
            patch("interface.open", open_file),
            patch("interface.show_error") as error,
        ):
            export_results(self.table, self.path)

        self.assertEqual(file.write.call_count, 2)
        error.assert_called_once_with(str(failure))

    def test_export_cancelled(self):
        """Проверяет отмену сохранения без записи и ошибок."""
        with (
            patch(
                "interface.filedialog.asksaveasfilename", return_value=""
            ) as dialog,
            patch("interface.open") as open_file,
            patch("interface.show_error") as error,
        ):
            export_results(self.table)

        dialog.assert_called_once()
        open_file.assert_not_called()
        error.assert_not_called()


if __name__ == "__main__":
    unittest.main()
