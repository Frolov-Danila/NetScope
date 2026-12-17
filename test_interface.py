import csv
import unittest
from io import StringIO
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
from tkinter import PhotoImage, TclError, Text, Tk, Toplevel, ttk
from unittest.mock import ANY, MagicMock, mock_open, patch

from interface import (
    clear_results,
    create_analyzer_tab,
    create_main_window,
    create_output_box,
    create_scan_table,
    create_scanner_tab,
    export_results,
    run_app,
    show_error,
    valid_ports,
)


class GuiTestCase(unittest.TestCase):
    """Подготавливает изолированные окна для тестов интерфейса.

    Тесты используют общий интерпретатор Tcl/Tk. Каждый тест получает
    отдельное окно, которое закрывается даже при ошибке проверки.

    Attributes:
        root: Скрытое корневое окно или ``None`` до первого запуска
            и после завершения всех тестов модуля.
        window: Временное окно текущего теста.
    """

    root: Tk | None = None

    def setUp(self):
        """Создаёт отдельное скрытое окно для текущего теста."""
        if GuiTestCase.root is None:
            root = Tk()
            root.withdraw()
            GuiTestCase.root = root

        self.window = Toplevel(GuiTestCase.root)
        self.window.withdraw()
        self.addCleanup(self.window.destroy)

    @classmethod
    def close_root(cls):
        """Закрывает общее окно после всех тестов модуля."""
        if cls.root is not None:
            cls.root.destroy()
            cls.root = None


tearDownModule = GuiTestCase.close_root


class TestStartup(unittest.TestCase):
    """Проверяет запуск программы и вывод ошибок при сбоях Tk."""

    def test_tk_startup_error(self):
        """Если Tk не запустился, программа выходит с кодом 1."""
        with (
            patch("sys.argv", ["main.py"]),
            patch("interface.tk.Tk", side_effect=TclError("Tk недоступен")),
            patch("sys.stderr", new_callable=StringIO) as stderr,
            self.assertRaises(SystemExit) as exit_error,
        ):
            run_app()

        self.assertEqual(exit_error.exception.code, 1)
        self.assertIn("Tk недоступен", stderr.getvalue())

    def test_error_dialog(self):
        """Диалог показывает исходный текст ошибки."""
        with patch("interface.messagebox.showerror") as dialog:
            show_error("Не удалось сохранить файл")

        dialog.assert_called_once_with("Ошибка", "Не удалось сохранить файл")

    def test_error_dialog_unavailable(self):
        """Если диалог недоступен, сообщение попадает в stderr."""
        with (
            patch("interface.messagebox.showerror", side_effect=TclError),
            patch("sys.stderr", new_callable=StringIO) as stderr,
        ):
            show_error("Не удалось сохранить файл")

        self.assertIn("Не удалось сохранить файл", stderr.getvalue())


class TestBackground(GuiTestCase):
    """Проверяет сборку окна, загрузку фона и пути из командной строки.

    Приложение получает скрытое окно текущего теста. Обе вкладки
    можно проверить, пока основной цикл Tk ещё не запущен.
    """

    def setUp(self):
        """Передаёт тестовое окно функции создания главного окна."""
        super().setUp()
        factory = patch("interface.tk.Tk", return_value=self.window)
        factory.start()
        self.addCleanup(factory.stop)

    def test_run_app(self):
        """Обе вкладки готовы до начала обработки событий."""
        with (
            patch("sys.argv", ["main.py"]),
            patch("tkinter.Misc.mainloop", autospec=True) as loop,
            patch("interface.show_error") as error,
        ):
            run_app()

        error.assert_not_called()
        loop.assert_called_once_with(self.window)
        tabs = next(
            widget for widget in self.window.winfo_children()
            if isinstance(widget, ttk.Notebook)
        )
        self.assertEqual(len(tabs.tabs()), 2)

    def test_widget_startup_errors(self):
        """При сбое виджета программа выходит до запуска цикла Tk.

        Отдельно имитируем ошибки таблицы и журнала сканера, а также
        списка протоколов анализатора. Причина должна попасть в stderr.
        """
        for widget in (
            "interface.ttk.Treeview",
            "interface.tk.Text",
            "interface.ttk.Combobox",
        ):
            with self.subTest(widget=widget):
                failure = TclError("Не удалось создать виджет")
                with (
                    patch("sys.argv", ["main.py"]),
                    patch(widget, side_effect=failure) as constructor,
                    patch("tkinter.Misc.mainloop") as loop,
                    patch("sys.stderr", new_callable=StringIO) as stderr,
                    self.assertRaises(SystemExit) as exit_error,
                ):
                    run_app()

                constructor.assert_called_once()
                loop.assert_not_called()
                self.assertEqual(exit_error.exception.code, 1)
                self.assertIn(str(failure), stderr.getvalue())

    def test_output_path_for_both_tabs(self):
        """Обе вкладки используют путь из ``--output``."""
        with TemporaryDirectory() as folder:
            target = Path(folder) / "мои отчёты" / "таблица.csv"
            argv = ["main.py", "--output", target.as_posix()]
            with (
                patch("sys.argv", argv),
                patch("tkinter.Misc.mainloop"),
                patch("interface.show_error") as error,
                patch("interface.filedialog.asksaveasfilename") as dialog,
                patch("interface.messagebox.askyesno") as confirm,
            ):
                run_app()
                self.assertFalse(target.exists())
                notebook = next(
                    w for w in self.window.winfo_children()
                    if isinstance(w, ttk.Notebook)
                )
                scan, analyzer = notebook.winfo_children()
                scan_save = getattr(scan, "save_button", None)
                analyzer_save = getattr(analyzer, "save_button", None)
                self.assertIsInstance(scan_save, ttk.Button)
                self.assertIsInstance(analyzer_save, ttk.Button)

                scan_save.invoke()
                confirm.assert_not_called()
                first = target.read_text(encoding="utf-8-sig")
                self.assertTrue(first.startswith("IP-адрес;Порт;"))

                confirm.return_value = False
                analyzer_save.invoke()
                confirm.assert_called_once()
                self.assertEqual(target.read_text(encoding="utf-8-sig"), first)

                confirm.return_value = True
                analyzer_save.invoke()
                second = target.read_text(encoding="utf-8-sig")
                self.assertTrue(second.startswith("Время;Отправитель;"))
                dialog.assert_not_called()
                error.assert_not_called()

    def test_default_background(self):
        """По умолчанию фон загружается из папки проекта."""
        with patch("interface.show_error") as error:
            window = create_main_window()
        error.assert_not_called()
        expected = Path(__file__).with_name("background.png")
        image = getattr(window, "rebecca", None)
        self.assertIsInstance(image, PhotoImage)
        self.assertEqual(Path(image["file"]), expected)

    def test_custom_background(self):
        """В пути к фону допустимы пробелы и кириллица."""
        with TemporaryDirectory() as folder:
            path = Path(folder) / "мой фон.png"
            copyfile(Path(__file__).with_name("background.png"), path)
            with patch("interface.show_error") as error:
                window = create_main_window(path)
            error.assert_not_called()
            image = getattr(window, "rebecca", None)
            self.assertIsInstance(image, PhotoImage)
            self.assertEqual(Path(image["file"]), path)

    def test_missing_background(self):
        """Если файл фона не найден, окно всё равно открывается."""
        with TemporaryDirectory() as folder:
            path = Path(folder) / "missing.png"
            with patch("interface.show_error") as error:
                window = create_main_window(path)
            error.assert_called_once()
            self.assertIn(path.as_posix(), error.call_args.args[0])
            self.assertTrue(window.winfo_exists())


class TestPorts(unittest.TestCase):
    """Проверяет допустимые и недопустимые номера TCP-портов."""

    def test_correct_port(self):
        """Строка с номером порта 80 проходит проверку."""
        self.assertTrue(valid_ports("80"))

    def test_wrong_port(self):
        """Порт 99999 выходит за верхнюю границу 65535."""
        self.assertFalse(valid_ports("99999"))


class TestGUI(GuiTestCase):
    """Проверяет создание вкладки анализа трафика и чтение фильтров.

    Охватывает пустые и заполненные поля, некорректный IP-адрес
    и сбой при обращении к виджету.
    """

    def test_create_analyzer_tab(self):
        """В новой вкладке обе кнопки захвата отключены."""
        notebook = ttk.Notebook(self.window)
        tab = create_analyzer_tab(notebook)

        self.assertEqual(notebook.tabs(), (str(tab),))
        self.assertTrue(tab.start_button.instate(["disabled"]))
        self.assertTrue(tab.stop_button.instate(["disabled"]))

    def test_create_analyzer_tab_destroyed_parent(self):
        """В закрытый контейнер нельзя добавить вкладку."""
        notebook = ttk.Notebook(self.window)
        notebook.destroy()

        with self.assertRaises(TclError):
            create_analyzer_tab(notebook)

    def test_empty_filters(self):
        """По умолчанию нет ограничений по протоколу и адресу."""
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        result = tab.get_packet_filters()
        self.assertEqual(result, {"protocol": None, "ip_address": None})

    def test_filled_filters(self):
        """Фильтр возвращает и протокол TCP, и заданный IP-адрес."""
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        protocol = tab.children["protocol"]
        address = tab.children["ip_filter"]
        self.assertIsInstance(protocol, ttk.Combobox)
        self.assertIsInstance(address, ttk.Entry)
        protocol.set("TCP")
        address.insert(0, "10.0.32.2")
        result = tab.get_packet_filters()
        self.assertEqual(
            result,
            {"protocol": "TCP", "ip_address": "10.0.32.2"},
        )

    def test_wrong_ip(self):
        """При неверном IP фильтр возвращает ``None``.

        Первый октет в ``999.1.1.1`` больше 255. Сообщение об ошибке
        должно появиться один раз.
        """
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        address = tab.children["ip_filter"]
        self.assertIsInstance(address, ttk.Entry)
        address.insert(0, "999.1.1.1")
        with patch("interface.show_error") as error:
            self.assertIsNone(tab.get_packet_filters())
            error.assert_called_once()

    def test_filter_widget_error(self):
        """Сбой чтения протокола прерывает сбор фильтров."""
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        with (
            patch(
                "tkinter.Entry.get", autospec=True, side_effect=TclError
            ) as read,
            patch("interface.show_error") as error,
        ):
            self.assertIsNone(tab.get_packet_filters())
        read.assert_called_once_with(tab.children["protocol"])
        error.assert_called_once()


class TestActivity(GuiTestCase):
    """Проверяет смену состояния кнопок и подписей на обеих вкладках.

    Attributes:
        scan: Вкладка сканера с кнопками запуска и остановки.
        analyzer: Вкладка анализа с элементами управления захватом.
    """

    def setUp(self):
        """Готовит кнопки обеих вкладок в одном скрытом окне."""
        super().setUp()
        notebook = ttk.Notebook(self.window)
        self.scan = create_scanner_tab(notebook)
        self.analyzer = create_analyzer_tab(notebook)

    def test_scan_activity(self):
        """Кнопки и статус отражают запуск и остановку сканера."""
        self.scan.set_scan_active(True)
        self.assertTrue(self.scan.start_button.instate(["disabled"]))
        self.assertFalse(self.scan.stop_button.instate(["disabled"]))
        self.assertEqual(self.scan.status_label["text"], "Идёт сканирование")

        self.scan.set_scan_active(False)
        self.assertFalse(self.scan.start_button.instate(["disabled"]))
        self.assertTrue(self.scan.stop_button.instate(["disabled"]))
        self.assertEqual(
            self.scan.status_label["text"], "Готово к сканированию"
        )

    def test_capture_activity(self):
        """Во время захвата нельзя запустить его повторно."""
        self.analyzer.set_capture_active(True)
        self.assertTrue(self.analyzer.start_button.instate(["disabled"]))
        self.assertFalse(self.analyzer.stop_button.instate(["disabled"]))
        self.assertEqual(self.analyzer.status_label["text"], "Идёт захват")

        self.analyzer.set_capture_active(False)
        self.assertFalse(self.analyzer.start_button.instate(["disabled"]))
        self.assertTrue(self.analyzer.stop_button.instate(["disabled"]))
        self.assertEqual(
            self.analyzer.status_label["text"], "Готово к захвату"
        )

    def test_activity_errors(self):
        """Ошибка смены статуса сохраняет прежнее состояние кнопок."""
        for tab, switch in (
            (self.scan, self.scan.set_scan_active),
            (self.analyzer, self.analyzer.set_capture_active),
        ):
            with self.subTest(method=switch.__name__):
                switch(False)
                status = tab.status_label["text"]
                with patch("interface.show_error") as error:
                    switch("False")
                error.assert_called_once()
                self.assertFalse(tab.start_button.instate(["disabled"]))

                with (
                    patch.object(
                        ttk.Label, "config",
                        autospec=True, side_effect=TclError,
                    ) as config,
                    patch("interface.show_error") as error,
                ):
                    switch(True)
                config.assert_called_once_with(tab.status_label, text=ANY)
                error.assert_called_once()
                self.assertFalse(tab.start_button.instate(["disabled"]))
                self.assertTrue(tab.stop_button.instate(["disabled"]))
                self.assertEqual(tab.status_label["text"], status)


class TestScannerWidgets(GuiTestCase):
    """Проверяет создание таблицы и журнала на вкладке сканера."""

    def test_create_scan_table(self):
        """В пустой таблице четыре столбца в порядке экспорта."""
        table = create_scan_table(self.window)
        columns = ("ip", "port", "status", "service")
        self.assertIsInstance(table, ttk.Treeview)
        self.assertEqual(table["columns"], columns)
        self.assertEqual(
            [table.heading(key, "text") for key in columns],
            ["IP-адрес", "Порт", "Состояние", "Служба"],
        )
        self.assertFalse(table.get_children())

    def test_create_scan_table_destroyed_parent(self):
        """На закрытой вкладке нельзя создать таблицу."""
        tab = ttk.Frame(self.window)
        tab.destroy()

        with self.assertRaises(TclError):
            create_scan_table(tab)

    def test_create_output_box(self):
        """Новый журнал пуст и защищён от ручного ввода."""
        output = create_output_box(self.window)
        self.assertIsInstance(output, Text)
        self.assertEqual(output["state"], "disabled")
        output.insert("end", "Попытка ввода")
        self.assertEqual(output.get("1.0", "end-1c"), "")

    def test_create_output_box_destroyed_parent(self):
        """На закрытой вкладке нельзя создать журнал."""
        tab = ttk.Frame(self.window)
        tab.destroy()

        with self.assertRaises(TclError):
            create_output_box(tab)


class TestScanResults(GuiTestCase):
    """Проверяет форму сканирования, таблицу и журнал результатов.

    Attributes:
        tab: Вкладка сканера со связанными обработчиками.
        fields: Поля для ввода адреса узла, подсети и портов.
        table: Таблица с одной строкой на каждый открытый порт.
        output: Текстовый журнал со сводками по узлам.
        host: Исходный словарь узла без открытых портов.
    """

    def setUp(self):
        """Создаёт скрытую вкладку сканера с таблицей и журналом."""
        super().setUp()
        self.tab = create_scanner_tab(ttk.Notebook(self.window))
        self.fields = {
            name: widget for name, widget in self.tab.children.items()
            if isinstance(widget, ttk.Entry)
        }
        widgets = self.tab.winfo_children()
        self.table = next(w for w in widgets if isinstance(w, ttk.Treeview))
        self.output = next(w for w in widgets if isinstance(w, Text))
        self.host = {"ip": "10.0.32.1", "status": "up", "open_ports": []}

    def test_default_save_dialog(self):
        """Без заданного пути открывается диалог сохранения."""
        with (
            patch(
                "interface.filedialog.asksaveasfilename", return_value=""
            ) as dialog,
            patch("interface.show_error") as error,
        ):
            self.tab.save_button.invoke()
        dialog.assert_called_once()
        error.assert_not_called()

    def test_scan_valid_input(self):
        """Форма принимает узел, сеть и диапазон портов вместе."""
        self.fields["host"].insert(0, "10.0.32.2")
        self.fields["network"].insert(0, "10.0.32.0/24")
        self.fields["ports"].insert(0, "80, 443-445")
        with (
            patch("interface.show_error") as error,
            patch("interface.messagebox.showinfo") as info,
        ):
            self.tab.start_button.invoke()

        error.assert_not_called()
        info.assert_called_once()
        self.assertIn("80, 443-445", info.call_args.args[1])

    def test_scan_invalid_input(self):
        """При ошибке ввода диалог с параметрами не открывается."""
        cases = [
            ("", "", ""),
            ("999.0.32.1", "", ""),
            ("", "10.0.32.2/24", ""),
            ("10.0.32.1", "", "90-80"),
        ]
        for values in cases:
            with self.subTest(values=values):
                for key, value in zip(("host", "network", "ports"), values):
                    field = self.fields[key]
                    field.delete(0, "end")
                    field.insert(0, value)
                with (
                    patch("interface.show_error") as error,
                    patch("interface.messagebox.showinfo") as info,
                ):
                    self.tab.start_button.invoke()
                error.assert_called_once()
                info.assert_not_called()

    def test_display_scan_results(self):
        """В таблицу попадают и узлы без открытых портов."""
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
        """Ошибочные данные не затирают результаты сканирования."""
        self.tab.display_scan_results(self.host)
        rows = self.table.get_children()
        log = self.output.get("1.0", "end-1c")
        invalid = [
            {"ip": "10.0.32.2"},
            {**self.host, "ip": ""},
            {**self.host, "ip": "999.0.32.2"},
            {**self.host, "status": None},
            {**self.host, "status": "   "},
            {**self.host, "open_ports": None},
            {**self.host, "open_ports": [{"port": 0, "protocol": "TCP"}]},
            {**self.host, "open_ports": [{"port": 80, "protocol": ""}]},
            [self.host, {**self.host, "open_ports": [{"port": 80}]}],
        ]
        for results in invalid:
            with self.subTest(results=results):
                with patch("interface.show_error") as error:
                    self.tab.display_scan_results(results)
                error.assert_called_once()
                self.assertEqual(self.table.get_children(), rows)
                self.assertEqual(self.output.get("1.0", "end-1c"), log)

    def test_scan_widget_errors(self):
        """После сбоя Tk остаются прежние строки и записи журнала."""
        self.tab.display_scan_results(self.host)
        rows = self.table.get_children()
        log = self.output.get("1.0", "end-1c")
        other = {**self.host, "ip": "10.0.32.2"}
        for widget, method in (
            (self.table, "insert"),
            (self.output, "insert"),
            (self.output, "delete"),
            (self.table, "delete"),
        ):
            with self.subTest(widget=widget, method=method):
                with (
                    patch.object(widget, method, side_effect=TclError),
                    patch("interface.show_error") as error,
                ):
                    self.tab.display_scan_results(other)
                error.assert_called_once()
                self.assertEqual(self.table.get_children(), rows)
                self.assertEqual(self.output.get("1.0", "end-1c"), log)
                self.assertEqual(self.output["state"], "disabled")

    def test_clear_results(self):
        """Очистка журнала сохраняет строки таблицы."""
        self.tab.display_scan_results(self.host)
        rows = self.table.get_children()
        self.assertTrue(rows)
        self.assertTrue(self.output.get("1.0", "end-1c"))

        clear_results(self.output)

        self.assertEqual(self.output.get("1.0", "end-1c"), "")
        self.assertEqual(self.output["state"], "disabled")
        self.assertEqual(self.table.get_children(), rows)

    def test_clear_results_delete_error(self):
        """После сбоя очистки журнал доступен только для чтения."""
        self.tab.display_scan_results(self.host)
        previous = self.output.get("1.0", "end-1c")
        self.assertTrue(previous)
        failure = TclError("Не удалось очистить журнал")

        with (
            patch.object(self.output, "delete", side_effect=failure),
            self.assertRaises(TclError) as error,
        ):
            clear_results(self.output)

        self.assertIs(error.exception, failure)
        self.assertEqual(self.output["state"], "disabled")
        self.assertEqual(self.output.get("1.0", "end-1c"), previous)

    def test_clear_scan_results(self):
        """Пустой список узлов очищает и таблицу, и журнал."""
        self.tab.display_scan_results(self.host)
        self.tab.display_scan_results([])
        self.assertFalse(self.table.get_children())
        self.assertEqual(self.output.get("1.0", "end-1c"), "")


class TestAnalyzerResults(GuiTestCase):
    """Проверяет вывод пакетов и обновление статистики.

    Attributes:
        tab: Вкладка анализа трафика.
        table: Таблица для отображения полученных пакетов.
        stats: Подпись с общим числом пакетов и разбивкой по протоколам.
        packet: Данные корректного TCP-пакета для проверок.
    """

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
        """Новые пакеты добавляются в порядке поступления."""
        self.tab.display_packets([self.packet])
        self.tab.display_packets([])
        self.tab.display_packets([{**self.packet, "protocol": "UDP"}])
        first, second = self.table.get_children()
        self.assertEqual(
            self.table.item(first, "values"),
            ("12:00", "10.0.32.1", "10.0.32.2", "TCP", "60"),
        )
        self.assertEqual(self.table.item(second, "values")[3], "UDP")

    def test_packet_insert_error(self):
        """Сбой на втором пакете отменяет вставку всей группы."""
        self.tab.display_packets([self.packet])
        rows = self.table.get_children()
        insert = self.table.insert

        def fail_on_second(*args, **kwargs):
            """Имитирует сбой при добавлении второй строки.

            Args:
                *args: Позиционные аргументы метода вставки строки.
                **kwargs: Именованные параметры, включая данные строки.

            Returns:
                str: Идентификатор первой добавленной строки.

            Raises:
                TclError: Первая строка группы уже добавлена.
            """
            if len(self.table.get_children()) > len(rows):
                raise TclError("Не удалось вставить строку")
            return insert(*args, **kwargs)

        with (
            patch.object(self.table, "insert", side_effect=fail_on_second),
            patch("interface.show_error") as error,
        ):
            self.tab.display_packets([self.packet, self.packet])

        error.assert_called_once()
        self.assertEqual(self.table.get_children(), rows)

    def test_invalid_packets(self):
        """Один неверный пакет отменяет добавление всей группы."""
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
        """Пустой словарь сбрасывает сумму и счётчики протоколов."""
        self.tab.update_statistics({"TCP": 3, "UDP": 2, "ICMP": 0})
        self.assertEqual(
            self.stats["text"],
            "Всего пакетов: 5 | TCP: 3 | UDP: 2 | ICMP: 0",
        )
        self.tab.update_statistics({})
        self.assertEqual(self.stats["text"], "Всего пакетов: 0")

    def test_statistics_widget_error(self):
        """При сбое подписи на экране остаётся старая сводка."""
        previous = self.stats["text"]
        with (
            patch.object(
                ttk.Label, "config", autospec=True, side_effect=TclError
            ) as config,
            patch("interface.show_error") as error,
        ):
            self.tab.update_statistics({"TCP": 2})
        config.assert_called_once_with(self.stats, text=ANY)
        error.assert_called_once()
        self.assertEqual(self.stats["text"], previous)

    def test_invalid_statistics(self):
        """Ошибочные счётчики не меняют сводку."""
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
    """Проверяет заголовки, кодировку и строки CSV при экспорте."""

    def test_export_csv(self):
        """CSV сохраняет заголовки и порядок столбцов таблицы.

        Читаем файл с учётом BOM и сравниваем обе строки целиком,
        включая русские заголовки и разделители.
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
    """Проверяет отмену, замену файла и обработку ошибок экспорта.

    Attributes:
        table: Имитация таблицы с одним столбцом и одной строкой.
        path: Путь к CSV во временной папке текущего теста.
    """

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
        """При отказе в доступе файл не создаётся."""
        denied = PermissionError("Доступ к файлу запрещён")
        with (
            patch("builtins.open", side_effect=denied),
            patch("interface.show_error") as error,
        ):
            export_results(self.table, self.path)

        error.assert_called_once_with(str(denied))
        self.assertFalse(self.path.exists())

    def test_export_write_error(self):
        """Сбой записи второй строки вызывает сообщение об ошибке."""
        failure = OSError("Недостаточно места на диске")
        open_file = mock_open()
        file = open_file.return_value
        # Заголовки записываются успешно, следующая строка даёт сбой.
        file.write.side_effect = [None, failure]

        with (
            patch("builtins.open", open_file),
            patch("interface.show_error") as error,
        ):
            export_results(self.table, self.path)

        self.assertEqual(file.write.call_count, 2)
        error.assert_called_once_with(str(failure))

    def test_export_dialog_error(self):
        """При сбое диалога программа не открывает файл."""
        failure = TclError("Диалог недоступен")
        with (
            patch(
                "interface.filedialog.asksaveasfilename", side_effect=failure
            ),
            patch("builtins.open") as open_file,
            patch("interface.show_error") as error,
        ):
            export_results(self.table)

        error.assert_called_once_with(str(failure))
        open_file.assert_not_called()

    def test_export_replaces_existing_file(self):
        """После замены CSV временная папка удаляется."""
        self.path.write_bytes(b"old results")
        with patch("interface.show_error") as error:
            export_results(self.table, self.path)

        error.assert_not_called()
        lines = self.path.read_text(encoding="utf-8-sig").splitlines()
        self.assertEqual(lines, ["IP-адрес", "10.0.32.2"])
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_export_preserves_original(self):
        """При ошибке записи исходный CSV остаётся целым."""
        original = b"old results"
        for failure in (csv.Error("Ошибка CSV"), OSError("Сбой записи")):
            with self.subTest(failure=failure):
                self.path.write_bytes(original)
                self.table.item.side_effect = failure
                with patch("interface.show_error") as error:
                    export_results(self.table, self.path)

                error.assert_called_once_with(str(failure))
                self.assertEqual(self.path.read_bytes(), original)
                self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_export_replace_error(self):
        """Занятый файл остаётся целым при сбое замены."""
        self.path.write_bytes(b"old results")
        failure = PermissionError("Файл занят")
        with (
            patch("interface.Path.replace", side_effect=failure),
            patch("interface.show_error") as error,
        ):
            export_results(self.table, self.path)

        error.assert_called_once_with(str(failure))
        self.assertEqual(self.path.read_bytes(), b"old results")
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_export_cancelled(self):
        """Отмена сохранения не создаёт файл и не вызывает ошибку."""
        with (
            patch(
                "interface.filedialog.asksaveasfilename", return_value=""
            ) as dialog,
            patch("builtins.open") as open_file,
            patch("interface.show_error") as error,
        ):
            export_results(self.table)

        dialog.assert_called_once()
        open_file.assert_not_called()
        error.assert_not_called()


if __name__ == "__main__":
    unittest.main()
