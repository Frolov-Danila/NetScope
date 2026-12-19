import csv
import json
import multiprocessing
import unittest
from datetime import datetime
from functools import partial
from io import StringIO
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
from threading import Event, get_ident
from time import monotonic, sleep
from tkinter import TclError, Text, Tk, Toplevel, ttk
from typing import Any
from unittest.mock import ANY, MagicMock, mock_open, patch

from PIL import Image, ImageTk

from interface import (
    TrafficPacket,
    _color_title_bar,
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
from scan_adapter import (
    MAX_PORTS,
    _collect_results,
    _scan_options,
    parse_ports,
    scan_from_form,
)


def offline_scan(**options):
    """Запускает код сканера в дочернем процессе без сетевых операций.

    Args:
        **options: Параметры, которые были собраны из формы.

    Returns:
        list[dict]: Результаты для учебного узла с одной службой.
    """
    with (
        patch("scanner.check_host", return_value=True),
        patch("scanner._check_tcp_port", side_effect=lambda ip, p, t: p == 80),
    ):
        return _collect_results(**options)


def delayed_scan(started, **_options):
    """Сообщает о запуске и ждёт отмены без обращения к сети.

    Args:
        started: Межпроцессное событие начала работы.
        **_options: Параметры формы, которые не влияют на ожидание.

    Returns:
        list: Пустой ответ, если остановка не сработала.
    """
    started.set()
    sleep(8)
    return []


def interrupted_stream(*items, error_type=OSError):
    """Имитирует обрыв при чтении результатов из модуля.

    Args:
        *items: Записи, которые модуль успел передать до сбоя.
        error_type: Класс исключения, которое возникнет при чтении.

    Yields:
        dict: Очередной узел или пакет.

    Raises:
        OSError: Прервалась связь с модулем.
        RuntimeError: Модуль завершил работу с ошибкой.
    """
    yield from items
    raise error_type("Связь с модулем потеряна")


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
            patch(
                "interface.create_scanner_tab", wraps=create_scanner_tab
            ) as build,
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
        build.assert_called_once_with(
            tabs, output_path=None, task=scan_from_form
        )

    def test_demo_argument(self):
        """С ключом --demo приложение не передаёт задачу сканеру."""
        with (
            patch("sys.argv", ["main.py", "--demo"]),
            patch("tkinter.Misc.mainloop"),
            patch("interface.create_scanner_tab") as create_tab,
        ):
            run_app()
        self.assertIsNone(create_tab.call_args.kwargs["task"])

    def test_widget_startup_errors(self):
        """При сбое виджета программа выходит до запуска цикла Tk.

        Отдельно имитируем ошибки таблицы и журнала сканера, а также
        списка протоколов анализатора. Причина должна попасть в stderr.
        """
        for widget in (
            "interface.ttk.Style",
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

    def test_dark_theme(self):
        """Обе вкладки, журнал и список используют тёмную палитру."""
        window = create_main_window()
        style = ttk.Style(window)
        book = ttk.Notebook(window)
        scan = create_scanner_tab(book)
        analyzer = create_analyzer_tab(book)
        output = next(
            w for w in scan.winfo_children() if isinstance(w, Text)
        )
        field = style.lookup("TEntry", "fieldbackground")
        self.assertEqual(style.lookup("TFrame", "background"), window["bg"])
        self.assertEqual(output["background"], field)
        self.assertEqual(style.lookup("Treeview", "background"), field)
        self.assertEqual(
            style.lookup("TCombobox", "fieldbackground", ("readonly",)),
            field,
        )
        self.assertLess(max(window.winfo_rgb(field)), 32768)
        self.assertGreater(min(window.winfo_rgb(output["fg"])), 32768)
        self.assertNotEqual(
            style.lookup("Treeview", "background", ("selected",)), field
        )
        self.assertEqual(
            scan.start_button["style"], analyzer.start_button["style"]
        )

    def test_title_bar_fallback(self):
        """Сбой оформления рамки Windows не мешает работе приложения."""
        window = create_main_window()
        event = MagicMock(widget=window)
        with patch("interface.ctypes.windll", create=True) as libraries:
            apply_color = libraries.dwmapi.DwmSetWindowAttribute
            _color_title_bar(event)
            self.assertEqual(apply_color.call_count, 2)
            apply_color.reset_mock()
            apply_color.side_effect = OSError("Недоступно")
            _color_title_bar(event)
            apply_color.assert_called_once()
        self.assertTrue(window.winfo_exists())

    def test_default_background(self):
        """При запуске видна правая часть фона из папки проекта."""
        with patch("interface.show_error") as error:
            window = create_main_window()
        error.assert_not_called()
        image = getattr(window, "rebecca", None)
        self.assertIsInstance(image, ImageTk.PhotoImage)
        self.assertEqual((image.width(), image.height()), (350, 550))
        with Image.open(Path(__file__).with_name("background.png")) as source:
            right = source.crop((source.width - 350, 0, source.width, 550))
        self.assertEqual(
            ImageTk.getimage(image).tobytes(), right.convert("RGBA").tobytes()
        )

    def test_custom_background(self):
        """В пути к фону допустимы пробелы и кириллица."""
        with TemporaryDirectory() as folder:
            path = Path(folder) / "мой фон.png"
            copyfile(Path(__file__).with_name("background.png"), path)
            with (
                patch("interface.Image.open", wraps=Image.open) as load,
                patch("interface.show_error") as error,
            ):
                window = create_main_window(path)
            error.assert_not_called()
            load.assert_called_once_with(path)
            image = getattr(window, "rebecca", None)
            self.assertIsInstance(image, ImageTk.PhotoImage)

    def test_resize_background(self):
        """После масштабирования исходный вид картинки сохраняется."""
        window = create_main_window()
        window.attributes("-alpha", 0.0)
        window.deiconify()
        window.update()
        first = ImageTk.getimage(getattr(window, "rebecca"))
        with patch("interface.show_error") as error:
            for geometry, expected in (
                ("1280x660", (420, 660)),
                ("936x440", (280, 440)),
                ("1170x440", (350, 440)),
                ("700x550", (200, 314)),
                ("1170x550", (350, 550)),
            ):
                with self.subTest(geometry=geometry):
                    window.geometry(geometry)
                    window.update()
                    photo = getattr(window, "rebecca")
                    self.assertEqual((photo.width(), photo.height()), expected)
        error.assert_not_called()
        last = ImageTk.getimage(getattr(window, "rebecca"))
        self.assertEqual(first.tobytes(), last.tobytes())

    def test_resize_background_error(self):
        """При сбое масштабирования остаётся предыдущая картинка."""
        window = create_main_window()
        window.attributes("-alpha", 0.0)
        window.deiconify()
        window.update()
        previous = getattr(window, "rebecca")
        with (
            patch("interface.ImageOps.fit", side_effect=ValueError),
            patch("interface.show_error") as error,
        ):
            window.geometry("936x440")
            window.update()
        error.assert_called_once()
        self.assertIs(getattr(window, "rebecca"), previous)
        window.geometry("1060x660")
        window.update()
        self.assertEqual(getattr(window, "rebecca").height(), 660)

    def test_zero_size_background(self):
        """При нулевой ширине или высоте окна фон остаётся прежним."""
        window = create_main_window()
        window.attributes("-alpha", 0.0)
        window.deiconify()
        window.update()
        previous = getattr(window, "rebecca")

        # Оконный менеджер может заменить нулевой размер на единицу.
        for width, height in ((0, 550), (1170, 0), (0, 0)):
            with self.subTest(width=width, height=height):
                with (
                    patch("interface.ImageOps.fit") as fit,
                    patch("interface.show_error") as error,
                ):
                    window.event_generate(
                        "<Configure>", width=width, height=height
                    )
                fit.assert_not_called()
                error.assert_not_called()
                self.assertIs(getattr(window, "rebecca"), previous)

        window.event_generate("<Configure>", width=936, height=440)
        photo = getattr(window, "rebecca")
        self.assertEqual((photo.width(), photo.height()), (280, 440))

    def test_corrupt_background(self):
        """При повреждённом PNG окно открывается без фона."""
        with TemporaryDirectory() as folder:
            path = Path(folder) / "broken.png"
            path.write_bytes(b"\x89PNG\r\n\x1a\n")
            with patch("interface.show_error") as error:
                window = create_main_window(path)
            error.assert_called_once()
            self.assertIn(path.as_posix(), error.call_args.args[0])
            self.assertTrue(window.winfo_exists())
            self.assertFalse(hasattr(window, "rebecca"))

    def test_missing_background(self):
        """Если файл фона не найден, окно всё равно открывается."""
        with TemporaryDirectory() as folder:
            path = Path(folder) / "missing.png"
            with patch("interface.show_error") as error:
                window = create_main_window(path)
            error.assert_called_once()
            self.assertIn(path.as_posix(), error.call_args.args[0])
            self.assertTrue(window.winfo_exists())
            self.assertLess(max(window.winfo_rgb(window["bg"])), 32768)


class TestPorts(unittest.TestCase):
    """Проверяет допустимые и недопустимые номера TCP-портов."""

    def test_correct_port(self):
        """Строка с номером порта 80 проходит проверку."""
        self.assertTrue(valid_ports("80"))

    def test_wrong_port(self):
        """Порт 99999 выходит за верхнюю границу 65535."""
        self.assertFalse(valid_ports("99999"))

    def test_port_boundaries(self):
        """Порты 1 и 65535 допустимы, а 0 и 65536 выходят за границы."""
        for port, expected in (
            ("0", False),
            ("1", True),
            ("65535", True),
            ("65536", False),
        ):
            with self.subTest(port=port):
                self.assertIs(valid_ports(port), expected)

    def test_invalid_port_syntax(self):
        """Буквы, пропуск порта и лишний дефис делают ввод неверным."""
        for ports in ("abc", "80,,443", "80-90-100"):
            with self.subTest(ports=ports):
                self.assertFalse(valid_ports(ports))


class TestGUI(GuiTestCase):
    """Проверяет создание вкладки анализа трафика и чтение фильтров.

    Охватывает пустые и заполненные поля, некорректный IP-адрес
    и сбой при обращении к виджету.
    """

    def test_create_analyzer_tab(self):
        """На новой вкладке можно запустить захват, остановка недоступна."""
        notebook = ttk.Notebook(self.window)
        tab = create_analyzer_tab(notebook)

        self.assertEqual(notebook.tabs(), (str(tab),))
        self.assertFalse(tab.start_button.instate(["disabled"]))
        self.assertTrue(tab.stop_button.instate(["disabled"]))

    def test_create_analyzer_tab_destroyed_parent(self):
        """В закрытый контейнер нельзя добавить вкладку."""
        notebook = ttk.Notebook(self.window)
        notebook.destroy()

        with self.assertRaises(TclError):
            create_analyzer_tab(notebook)

    def test_network_interface(self):
        """Имя читается заново, пробелы внутри названия сохраняются."""
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        entry = tab.children["interface"]
        self.assertIsInstance(entry, ttk.Entry)
        entry.insert(0, "  Ethernet 2  ")
        self.assertEqual(tab.get_network_interface(), "Ethernet 2")
        entry.delete(0, "end")
        entry.insert(0, "Wi-Fi")
        self.assertEqual(tab.get_network_interface(), "Wi-Fi")

    def test_empty_network_interface(self):
        """Пустое поле и одни пробелы означают, что имя не задано."""
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        entry = tab.children["interface"]
        self.assertIsInstance(entry, ttk.Entry)
        with patch("interface.show_error") as error:
            self.assertEqual(tab.get_network_interface(), "")
            entry.insert(0, "   ")
            self.assertEqual(tab.get_network_interface(), "")
        error.assert_not_called()

    def test_network_interface_read_error(self):
        """При сбое чтения поля функция возвращает ``None``."""
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        tab.children["interface"].destroy()
        with patch("interface.show_error") as error:
            self.assertIsNone(tab.get_network_interface())
        error.assert_called_once()
        self.assertIn("сетевой интерфейс", error.call_args.args[0])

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

    def test_filter_enter(self):
        """Enter вызывает проверку корректного и ошибочного IP."""
        with patch("tkinter.Misc.bind", autospec=True) as bind:
            tab = create_analyzer_tab(ttk.Notebook(self.window))
        address = tab.children["ip_filter"]
        self.assertIsInstance(address, ttk.Entry)
        bind.assert_called_once_with(address, "<Return>", ANY)
        handler = bind.call_args.args[2]
        event = MagicMock(widget=address)
        with patch("interface.show_error") as error:
            address.insert(0, "10.0.32.2")
            self.assertEqual(
                handler(event), {"protocol": None, "ip_address": "10.0.32.2"}
            )
            error.assert_not_called()
            address.delete(0, "end")
            address.insert(0, "999.0.32.2")
            self.assertIsNone(handler(event))
            error.assert_called_once()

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


class TestScanAdapter(unittest.TestCase):
    """Проверяет параметры сканера и управление процессом."""

    def test_single_host(self):
        """Сеть не расширяет одиночный запрос до всей подсети."""
        for host, network, mask in (
            ("10.0.32.2", "10.0.32.0/24", 32),
            ("127.0.0.1", "", 32),
            ("::1", "", 128),
        ):
            with self.subTest(host=host):
                options = _scan_options({
                    "host": host, "network": network, "ports": "",
                })
                self.assertEqual(options["ip"], host)
                self.assertEqual(options["mask"], mask)
                self.assertEqual(options["ports"], {"tcp": {}})

    def test_network_and_ports(self):
        """Передаются указанные сеть и службы без повторных портов."""
        options = _scan_options({
            "host": "", "network": "10.0.32.0/24", "ports": "80, 80, 443-445",
        })
        self.assertEqual(options["ip"], "10.0.32.0")
        self.assertEqual(options["mask"], 24)
        services = options["ports"]["tcp"]
        self.assertEqual(set(services), {80, 443, 444, 445})
        self.assertTrue(services[80].startswith("http"))
        self.assertEqual(parse_ports(" 80 - 82, 81 "), {80, 81, 82})

    def test_invalid_options(self):
        """Неверные параметры отклоняются до создания процесса."""
        for host, network, ports in (
            ("", "", ""),
            ("10.0.32.2", "192.168.32.0/24", "80"),
            ("", "10.0.32.0/20", ""),
            ("", "10.0.32.5/24", ""),
            ("", "0.0.0.0/0", "80"),
            ("::1", "", "2-1"),
            ("::1", "", f"1-{MAX_PORTS + 1}"),
        ):
            with self.subTest(host=host, network=network, ports=ports):
                params = {"host": host, "network": network, "ports": ports}
                with patch("scan_adapter.multiprocessing.get_context") as ctx:
                    with self.assertRaises(ValueError):
                        scan_from_form(params, Event())
                    ctx.assert_not_called()

    def test_no_ports_requested(self):
        """Проверка доступности не запускает весь справочник служб."""
        params = {"host": "127.0.0.1", "network": "", "ports": ""}
        host, = scan_from_form(params, Event())
        self.assertFalse(host["ports_checked"])
        self.assertEqual(host["open_ports"], [])

    def test_local_ports_without_ping(self):
        """Для своего компьютера хватает локальной проверки портов."""
        ports = {"tcp": {80: "http", 443: "https"}}
        with (
            patch("scanner.scan_ports", return_value=[80]) as check,
            patch("scanner.get_scan_result") as network,
        ):
            host, = _collect_results("::1", 128, ports)
        network.assert_not_called()
        check.assert_called_once_with("::1", ports)
        self.assertEqual(host["status"], "Локальный")
        self.assertEqual(host["open_ports"][0]["service"], "http")

    def test_network_module_contract(self):
        """Сканер получает маску и словарь TCP-служб из формы."""
        params = {"host": "", "network": "10.0.32.0/30", "ports": "80"}
        options = _scan_options(params)
        with patch("scanner.get_scan_result", return_value=[]) as scan:
            self.assertEqual(_collect_results(**options), [])
        scan.assert_called_once_with(**options)

    def test_child_error(self):
        """Ошибка внутри процесса передаётся рабочему потоку."""
        params = {"host": "::1", "network": "", "ports": ""}
        with patch("scan_adapter._collect_results", dict):
            with self.assertRaisesRegex(RuntimeError, "список узлов"):
                scan_from_form(params, Event())

    def test_cancel_before_start(self):
        """Отмена до запуска не создаёт дочерний процесс."""
        stop = Event()
        stop.set()
        with patch("scan_adapter.multiprocessing.get_context") as ctx:
            self.assertEqual(scan_from_form({}, stop), [])
        ctx.assert_not_called()


class TestScannerTask(GuiTestCase):
    """Проверяет фоновую работу вкладки без обращения к сети.

    Attributes:
        host: Пример данных для таблицы.
        task: Подмена долгой операции.
        tab: Вкладка с подключённой тестовой задачей.
        table: Таблица с результатами.
        field: Поле адреса узла.
        error: Подмена диалога ошибок.
    """

    def setUp(self):
        """Создаёт форму и подставляет локальную задачу."""
        super().setUp()
        self.host = {"ip": "10.0.32.1", "status": "Демо", "open_ports": []}
        self.task = MagicMock(return_value=[self.host])
        self.tab = create_scanner_tab(
            ttk.Notebook(self.window), task=self.task
        )
        self.table = next(
            w for w in self.tab.winfo_children() if isinstance(w, ttk.Treeview)
        )
        field = self.tab.children["host"]
        self.assertIsInstance(field, ttk.Entry)
        self.field = field
        self.field.insert(0, " 10.0.32.1 ")
        self.error = self.enterContext(patch("interface.show_error"))

    def wait_for_finish(self, tab=None):
        """Обрабатывает события Tk до ответа задачи или тайм-аута.

        Args:
            tab: Проверяемая вкладка. По умолчанию берётся self.tab.
        """
        if tab is None:
            tab = self.tab
        deadline = monotonic() + 5
        while tab.stop_event is not None:
            if monotonic() > deadline:
                self.fail("Вкладка не вернулась в состояние ожидания")
            self.window.update()
            sleep(0.005)
        self.assertIsNone(tab.poll_id)
        self.assertFalse(tab.start_button.instate(["disabled"]))
        self.assertTrue(tab.stop_button.instate(["disabled"]))
        for control in tab.locked_controls:
            self.assertFalse(control.instate(["disabled"]))

    def test_background_result(self):
        """Окно отвечает, а таблицу обновляет главный поток."""
        gui_thread = get_ident()
        ready = Event()
        threads = []
        display = self.tab.display_scan_results

        def delayed_result(_params, _stop):
            """Ждёт сигнала из цикла событий Tk перед возвратом узла."""
            threads.append(get_ident())
            if not ready.wait(2):
                raise TimeoutError("Главное окно не обработало событие")
            return [self.host]

        def record_display(results):
            """Запоминает поток вывода и передаёт узлы в таблицу."""
            threads.append(get_ident())
            return display(results)

        self.task.side_effect = delayed_result
        self.tab.display_scan_results = record_display
        self.tab.start_button.invoke()
        self.assertTrue(self.field.instate(["disabled"]))
        self.assertEqual(self.tab.status_label["text"], "Выполняется…")
        self.window.after_idle(ready.set)
        self.wait_for_finish()
        self.error.assert_not_called()
        self.assertNotEqual(threads[0], gui_thread)
        self.assertEqual(threads[1], gui_thread)
        self.task.assert_called_once_with(
            {"host": "10.0.32.1", "network": "", "ports": ""}, ANY
        )
        row, = self.table.get_children()
        self.assertEqual(self.table.item(row, "values")[0], "10.0.32.1")
        self.assertEqual(self.tab.status_label["text"], "Завершено")

    def test_scanner_to_csv(self):
        """Проверяет путь от кнопки запуска до строки в CSV."""
        with TemporaryDirectory() as folder:
            target = Path(folder) / "результат.csv"
            tab = create_scanner_tab(
                ttk.Notebook(self.window), target, task=scan_from_form
            )
            for name, value in (("host", "10.0.32.1"), ("ports", "80,443")):
                field = tab.children[name]
                self.assertIsInstance(field, ttk.Entry)
                field.insert(0, value)
            with patch("scan_adapter._collect_results", offline_scan):
                tab.start_button.invoke()
                self.wait_for_finish(tab)
            self.error.assert_not_called()
            tab.save_button.invoke()
            with target.open(encoding="utf-8-sig", newline="") as stream:
                _, row = csv.reader(stream, delimiter=";")
            self.assertEqual(row[:3], ["10.0.32.1", "80/TCP", "online"])
            self.assertTrue(row[3].startswith("http"))

    def test_stop_running_process(self):
        """Остановка завершает уже запущенный процесс сканера."""
        started = multiprocessing.get_context("spawn").Event()
        tab = create_scanner_tab(
            ttk.Notebook(self.window), task=scan_from_form
        )
        field = tab.children["host"]
        self.assertIsInstance(field, ttk.Entry)
        field.insert(0, "127.0.0.1")
        slow_task = partial(delayed_scan, started)
        with patch("scan_adapter._collect_results", slow_task):
            tab.start_button.invoke()
            self.assertTrue(started.wait(5))
            tab.stop_button.invoke()
            self.wait_for_finish(tab)
        self.assertEqual(tab.status_label["text"], "Остановлено")
        self.error.assert_not_called()

    def test_stop_and_restart(self):
        """Отмена отклоняет поздний ответ и допускает новый запуск."""
        self.tab.display_scan_results(self.host)
        previous = self.table.get_children()
        started = Event()
        release = Event()
        self.addCleanup(release.set)

        def late_result(_params, _stop):
            """Задерживает ответ до нажатия «Остановить»."""
            started.set()
            release.wait(2)
            return []

        self.task.side_effect = late_result
        self.tab.start_button.invoke()
        self.assertTrue(started.wait(1))
        stop = self.task.call_args.args[1]
        self.assertFalse(stop.is_set())
        self.tab.stop_button.invoke()
        self.tab.stop_button.invoke()
        self.assertTrue(stop.is_set())
        self.assertTrue(self.tab.stop_button.instate(["disabled"]))
        self.assertTrue(self.tab.start_button.instate(["disabled"]))
        self.assertEqual(self.tab.status_label["text"], "Останавливается…")
        self.tab.start_button.invoke()
        self.tab.start_task(self.task, {})
        self.task.assert_called_once()
        release.set()
        self.wait_for_finish()
        self.assertEqual(self.table.get_children(), previous)
        self.assertEqual(self.tab.status_label["text"], "Остановлено")

        self.task.side_effect = None
        self.tab.start_button.invoke()
        self.wait_for_finish()
        self.assertIsNot(self.task.call_args.args[1], stop)
        self.assertFalse(self.task.call_args.args[1].is_set())
        self.assertEqual(self.tab.status_label["text"], "Завершено")
        self.error.assert_not_called()

    def test_task_error(self):
        """После сбоя таблица сохранена и форма доступна."""
        self.tab.display_scan_results(self.host)
        previous = self.table.get_children()
        self.task.side_effect = OSError("Сбой чтения")
        self.tab.start_button.invoke()
        self.wait_for_finish()
        self.error.assert_called_once()
        self.assertIn("Сбой чтения", self.error.call_args.args[0])
        self.assertEqual(self.tab.status_label["text"], "Ошибка")
        self.assertEqual(self.table.get_children(), previous)

    def test_invalid_result(self):
        """Некорректный узел приводит к ошибке данных."""
        self.task.return_value = [{"status": "Демо"}]
        self.tab.start_button.invoke()
        self.wait_for_finish()
        self.error.assert_called_once()
        self.assertEqual(self.tab.status_label["text"], "Ошибка данных")
        self.assertFalse(self.table.get_children())

    def test_missing_result(self):
        """Отсутствие ответа отличается от пустого списка узлов."""
        self.task.return_value = None
        self.tab.start_button.invoke()
        self.wait_for_finish()
        self.error.assert_called_once()
        self.assertIn("список результатов", self.error.call_args.args[0])
        self.error.reset_mock()
        self.task.return_value = []
        self.tab.start_button.invoke()
        self.wait_for_finish()
        self.error.assert_not_called()
        self.assertEqual(
            self.tab.status_label["text"], "Доступных узлов не найдено"
        )

    def test_thread_start_error(self):
        """Сбой запуска снимает таймер и разблокирует форму."""
        with patch("interface.Thread.start", side_effect=RuntimeError):
            self.tab.start_button.invoke()
        self.task.assert_not_called()
        self.error.assert_called_once()
        self.assertEqual(self.tab.status_label["text"], "Ошибка запуска")
        self.assertIsNone(self.tab.stop_event)
        self.wait_for_finish()

    def test_close_during_task(self):
        """Закрытие окна посылает сигнал и снимает таймер проверки."""
        window = Toplevel(self.window)
        window.withdraw()
        tab = create_scanner_tab(ttk.Notebook(window))
        started = Event()
        stopped = Event()

        def wait_for_stop(_params, stop):
            """Подтверждает выход из ожидания по сигналу отмены."""
            started.set()
            if stop.wait(2):
                stopped.set()
            return []

        tab.start_task(wait_for_stop, {})
        self.assertTrue(started.wait(1))
        timer = tab.poll_id
        self.assertIsNotNone(timer)
        window.tk.call(window.protocol("WM_DELETE_WINDOW"))
        self.assertTrue(stopped.wait(1))
        self.assertIsNone(tab.poll_id)
        self.assertNotIn(timer, self.window.tk.call("after", "info"))
        self.assertFalse(window.winfo_exists())
        self.error.assert_not_called()

    def test_demo_button(self):
        """Демо доступно только без модуля и прерывается кнопкой."""
        self.assertNotIn("demo", self.tab.start_button.master.children)
        tab = create_scanner_tab(ttk.Notebook(self.window))
        demo = tab.start_button.master.children["demo"]
        self.assertIsInstance(demo, ttk.Button)
        demo.invoke()
        self.assertTrue(demo.instate(["disabled"]))
        self.assertIn("Демо без сети", tab.status_label["text"])
        tab.stop_button.invoke()
        self.wait_for_finish(tab)
        self.assertEqual(tab.status_label["text"], "Остановлено")
        self.error.assert_not_called()

    def test_completed_demo(self):
        """После ожидания в таблице появляется учебная строка."""
        tab = create_scanner_tab(ttk.Notebook(self.window))
        demo = tab.start_button.master.children["demo"]
        self.assertIsInstance(demo, ttk.Button)
        stop = Event()
        with patch("interface.Event", return_value=stop), patch.object(
            stop, "wait", return_value=False
        ) as wait:
            demo.invoke()
            self.wait_for_finish(tab)
        wait.assert_called_once_with(5)
        table = next(
            w for w in tab.winfo_children() if isinstance(w, ttk.Treeview)
        )
        row, = table.get_children()
        self.assertEqual(
            table.item(row, "values"), ("10.0.32.1", "80/TCP", "Демо", "HTTP")
        )
        self.assertEqual(tab.status_label["text"], "Завершено")
        self.error.assert_not_called()

    def test_validation_precedes_task(self):
        """Ошибочный адрес не передаётся фоновой задаче."""
        self.field.delete(0, "end")
        self.field.insert(0, "999.0.32.1")
        self.tab.start_button.invoke()
        self.task.assert_not_called()
        self.error.assert_called_once()
        self.assertIsNone(self.tab.stop_event)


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

    def test_reachability_only(self):
        """Журнал отмечает пропуск проверки портов."""
        self.tab.display_scan_results({**self.host, "ports_checked": False})
        self.assertEqual(
            self.output.get("1.0", "end-1c"),
            "10.0.32.1 — up. Порты не проверялись\n",
        )

    def assert_scan_rejected(self, results: Any, message: str = ""):
        """Проверяет, что ошибка не меняет таблицу и журнал сканера.

        Args:
            results: Некорректные данные сканирования.
            message: Ожидаемый фрагмент сообщения об ошибке, если задан.

        Returns:
            None: Сравнивает состояние виджетов до и после вызова.
        """
        self.tab.display_scan_results(self.host)
        rows = self.table.get_children()
        log = self.output.get("1.0", "end-1c")
        self.assertEqual(len(rows), 1)
        values = self.table.item(rows[0], "values")
        self.assertTrue(log)
        with patch("interface.show_error") as error:
            self.assertFalse(self.tab.display_scan_results(results))
        error.assert_called_once()
        if message:
            self.assertIn(message, error.call_args.args[0])
        self.assertEqual(self.table.get_children(), rows)
        self.assertEqual(self.table.item(rows[0], "values"), values)
        self.assertEqual(self.output.get("1.0", "end-1c"), log)

    def test_string_scan_results(self):
        """Даже пустая строка не должна очищать данные сканирования."""
        for text in ("10.0.32.1", ""):
            with self.subTest(text=text):
                self.assert_scan_rejected(
                    text, "Неверный формат результатов сканирования"
                )

    def test_numeric_port_record(self):
        """Число вместо словаря порта отменяет вывод всей группы."""
        other = {**self.host, "ip": "10.0.32.2", "open_ports": [80]}
        self.assert_scan_rejected(
            [self.host, other], "Неверные данные порта у узла 10.0.32.2"
        )

    def test_scan_read_error(self):
        """Обрыв чтения оставляет прежние строки и журнал сканера."""
        other = {**self.host, "ip": "10.0.32.2"}
        for items in ((), (other,)):
            with self.subTest(received=len(items)):
                self.assert_scan_rejected(
                    interrupted_stream(*items), "Связь с модулем потеряна"
                )

    def test_scan_runtime_error(self):
        """Сбой сканера не заменяет прежние результаты неполными."""
        other = {**self.host, "ip": "10.0.32.2"}
        results = interrupted_stream(other, error_type=RuntimeError)
        self.assert_scan_rejected(results, "Связь с модулем потеряна")
        self.assertTrue(self.tab.display_scan_results(other))

    def test_invalid_scan_results(self):
        """Ошибочные данные не затирают результаты сканирования."""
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
                self.assert_scan_rejected(results)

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


class TestCapture(GuiTestCase):
    """Проверяет связь формы с анализатором без работы с реальной сетью.

    Attributes:
        tab: Вкладка анализа трафика.
        table: Таблица принятых пакетов.
        error: Подмена диалога ошибок.
        factory: Подмена AsyncSniffer, которая не открывает адаптер.
        sniffer: Объект текущего тестового захвата.
    """

    def setUp(self):
        """Оставляет настоящие фильтры, статистику и обработчики кнопок."""
        super().setUp()
        self.tab = create_analyzer_tab(ttk.Notebook(self.window))
        self.table = next(
            w for w in self.tab.winfo_children() if isinstance(w, ttk.Treeview)
        )
        self.error = self.enterContext(patch("interface.show_error"))
        self.factory = self.enterContext(patch("analyzer.AsyncSniffer"))
        self.sniffer = self.factory.return_value
        self.sniffer.exception = None
        self.sniffer.running = True
        self.sniffer.start.side_effect = self.signal_start
        self.addCleanup(self.close_capture)

    def signal_start(self):
        """Имитирует подтверждение старта от Scapy."""
        self.factory.call_args.kwargs["started_callback"]()

    def close_capture(self):
        """Завершает фоновую задачу даже при неудачной проверке."""
        session = self.tab.session
        if session is not None:
            session.stop_requested.set()
            session.join(timeout=3)
            self.assertFalse(session.is_alive())

    def wait_until(self, condition):
        """Обрабатывает события окна до выполнения условия.

        Args:
            condition: Проверка ожидаемого состояния вкладки.

        Returns:
            None: По истечении трёх секунд тест завершается ошибкой.
        """
        deadline = monotonic() + 3
        while not condition():
            if monotonic() > deadline:
                self.fail(f"Таймаут вкладки. {self.error.call_args_list}")
            self.window.update()
            sleep(0.005)

    def test_capture_filters_and_restart(self):
        """До таблицы доходят только пакеты нужного протокола и узла."""
        from scapy.all import IP, TCP, UDP

        fields = self.tab.children
        fields["interface"].insert(0, "  Adapter 1 ")
        fields["protocol"].set("UDP")
        fields["ip_filter"].insert(0, "10.0.32.2")
        self.tab.start_button.invoke()
        self.wait_until(lambda: not self.tab.starting)
        self.assertTrue(self.tab.stop_button.instate(["!disabled"]))
        self.assertTrue(fields["protocol"].instate(["disabled"]))
        self.assertTrue(self.tab.save_button.instate(["disabled"]))
        self.tab.start_capture()
        self.factory.assert_called_once()
        options = self.factory.call_args.kwargs
        self.assertEqual(options["iface"], "Adapter 1")
        self.assertFalse(options["promisc"])
        self.assertFalse(options["store"])
        send = options["prn"]
        ip = IP(src="10.0.32.1", dst="10.0.32.2")
        send(ip / TCP(dport=1234))
        send(IP(src="10.0.32.3", dst="10.0.32.4") / UDP(dport=5555))
        send(ip / UDP(sport=1234, dport=5555))
        self.tab.stop_button.invoke()
        self.wait_until(lambda: self.tab.session is None)
        self.sniffer.stop.assert_called_once_with(join=False)
        row, = self.table.get_children()
        self.assertEqual(
            self.table.item(row, "values")[1:4],
            ("10.0.32.1", "10.0.32.2", "UDP"),
        )
        self.assertTrue(fields["protocol"].instate(["readonly"]))
        self.assertTrue(self.tab.json_button.instate(["!disabled"]))

        self.tab.start_button.invoke()
        self.wait_until(lambda: not self.tab.starting)
        self.assertFalse(self.table.get_children())
        send(ip / UDP(sport=1234, dport=5555))
        self.tab.request_stop()
        self.wait_until(lambda: self.tab.session is None)
        self.assertFalse(self.table.get_children())
        self.error.assert_not_called()

    def test_invalid_ip_prevents_capture(self):
        """Ошибочный адрес блокирует вызов анализатора."""
        self.tab.children["ip_filter"].insert(0, "999.0.32.1")
        self.tab.start_button.invoke()
        self.factory.assert_not_called()
        self.error.assert_called_once()
        self.assertIsNone(self.tab.session)

    def test_start_error_preserves_table(self):
        """При отказе адаптера старые данные остаются доступными."""
        row = self.table.insert("", "end", values=("old",))
        self.sniffer.start.side_effect = PermissionError("Нет доступа")
        self.tab.start_button.invoke()
        self.wait_until(lambda: self.tab.session is None)
        self.assertIsNone(self.factory.call_args.kwargs["iface"])
        self.error.assert_called_once()
        self.assertEqual(self.table.get_children(), (row,))
        self.assertTrue(self.tab.start_button.instate(["!disabled"]))
        self.assertTrue(self.tab.stop_button.instate(["disabled"]))

    def test_thread_start_error(self):
        """Сбой запуска потока возвращает форму в исходное состояние."""
        with patch("interface.CaptureSession.start", side_effect=OSError):
            self.tab.start_button.invoke()
        self.error.assert_called_once()
        self.assertIsNone(self.tab.session)
        self.assertTrue(self.tab.start_button.instate(["!disabled"]))

    def test_capture_error_is_reported(self):
        """Сбой декодирования прерывает захват и сообщает причину."""
        self.tab.start_button.invoke()
        self.wait_until(lambda: not self.tab.starting)
        self.factory.call_args.kwargs["prn"](object())
        self.wait_until(lambda: self.tab.session is None)
        self.error.assert_called_once()
        self.assertIn("Неподдерживаемый тип", self.error.call_args.args[0])
        self.sniffer.stop.assert_called_once_with(join=False)

    def test_stop_during_start(self):
        """Остановка во время запуска не блокирует обработку событий."""
        ready, release = Event(), Event()

        def slow_start():
            """Ждёт нажатия кнопки остановки перед подтверждением."""
            ready.set()
            release.wait(2)
            self.signal_start()

        self.sniffer.start.side_effect = slow_start
        self.tab.start_button.invoke()
        try:
            self.assertTrue(ready.wait(1))
            self.tab.stop_button.invoke()
            self.assertTrue(self.tab.stop_button.instate(["disabled"]))
        finally:
            release.set()
        self.wait_until(lambda: self.tab.session is None)
        self.sniffer.stop.assert_called_once_with(join=False)
        self.error.assert_not_called()

    def test_capture_backlog(self):
        """Переполнение очереди прерывает захват с сообщением."""
        from queue import Queue

        from capture_adapter import CaptureSession

        session = CaptureSession("", {})
        session._packets = Queue(maxsize=1)
        session._receive({"protocol": "TCP"})
        session._receive({"protocol": "UDP"})
        self.assertIsInstance(session.error, RuntimeError)
        self.assertTrue(session.stop_requested.is_set())
        self.assertEqual(session.read_batch(), [{"protocol": "TCP"}])
        self.assertEqual(session.read_batch(), [])

    def test_capture_list_is_editable(self):
        """После выбора из списка можно вручную указать другой адаптер."""
        field = self.tab.children["interface"]
        with patch("scapy.all.conf.ifaces", {
            1: MagicMock(), 2: MagicMock(),
        }) as devices:
            devices[1].name = "Ethernet"
            devices[2].name = "Wi-Fi"
            field.tk.call(field.cget("postcommand"))
        self.assertEqual(field["values"], ("Ethernet", "Wi-Fi"))
        field.set("Ethernet 2")
        self.assertEqual(self.tab.get_network_interface(), "Ethernet 2")

    def test_refresh_interfaces_error(self):
        """Сбой Scapy сохраняет список адаптеров и введённое имя."""
        field = self.tab.children["interface"]
        self.assertIsInstance(field, ttk.Combobox)
        field.config(values=("Ethernet", "Wi-Fi"))
        field.set("Ethernet")
        with patch("scapy.all.conf.ifaces") as devices:
            devices.values.side_effect = OSError("Нет доступа")
            field.tk.call(field.cget("postcommand"))

        self.error.assert_called_once_with(
            "Не удалось получить список адаптеров. Нет доступа"
        )
        self.assertEqual(field["values"], ("Ethernet", "Wi-Fi"))
        self.assertEqual(self.tab.get_network_interface(), "Ethernet")
        field.set("Ethernet 2")
        self.assertEqual(self.tab.get_network_interface(), "Ethernet 2")
        self.factory.assert_not_called()

    def test_clear_packets_error(self):
        """Сбой очистки останавливает захват и сохраняет старую сводку."""
        self.tab.display_packets({
            "time": "19.12.2026 10:15",
            "src": "10.0.32.1",
            "dst": "10.0.32.2",
            "protocol": "UDP",
            "size": 64,
        })
        rows = self.table.get_children()
        self.assertEqual(len(rows), 1)
        stats = next(
            w for w in self.tab.winfo_children()
            if isinstance(w, ttk.Label)
            and w["text"].startswith("Всего пакетов")
        )
        with patch.object(
            self.table, "delete", side_effect=TclError("Сбой очистки")
        ):
            self.tab.start_button.invoke()
            session = self.tab.session
            self.assertIsNotNone(session)
            self.wait_until(lambda: self.tab.session is None)
            self.wait_until(lambda: not session.is_alive())

        self.error.assert_called_once_with(
            "Ошибка захвата трафика. Сбой очистки"
        )
        self.sniffer.stop.assert_called_once_with(join=False)
        self.assertEqual(self.table.get_children(), rows)
        self.assertEqual(stats["text"], "Всего пакетов: 1 | UDP: 1")
        self.assertTrue(self.tab.start_button.instate(["!disabled"]))
        self.assertTrue(self.tab.stop_button.instate(["disabled"]))
        self.assertIsNone(self.tab.poll_id)

    def test_close_during_capture(self):
        """Закрытие вкладки останавливает поток и отменяет опрос."""
        self.tab.start_button.invoke()
        self.wait_until(lambda: not self.tab.starting)
        session = self.tab.session
        self.assertIsNotNone(session)
        self.tab.destroy()
        session.join(timeout=2)
        self.assertFalse(session.is_alive())
        self.assertIsNone(self.tab.poll_id)
        self.sniffer.stop.assert_called_once_with(join=False)

    def test_demo_cannot_start_capture(self):
        """В режиме без сети обе кнопки захвата отключены."""
        tab = create_analyzer_tab(ttk.Notebook(self.window), demo=True)
        tab.start_button.invoke()
        self.assertTrue(tab.start_button.instate(["disabled"]))
        self.assertTrue(tab.stop_button.instate(["disabled"]))
        self.factory.assert_not_called()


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
        self.packet: TrafficPacket = {
            "time": "18.12.2026 12:00",
            "protocol": "TCP",
            "src": "10.0.32.1",
            "dst": "10.0.32.2",
            "size": 60,
        }

    def test_display_packets(self):
        """Один словарь и группа пакетов попадают в общую сводку."""
        self.tab.display_packets(self.packet)
        self.tab.display_packets([])
        udp: TrafficPacket = {
            "time": "18.12.2026 12:00",
            "protocol": "UDP",
            "src": "10.0.32.2",
            "dst": "10.0.32.1",
            "size": 72,
        }
        self.tab.display_packets([udp, self.packet])
        first, second, third = self.table.get_children()
        self.assertEqual(
            self.table.item(first, "values"),
            ("18.12.2026 12:00", "10.0.32.1", "10.0.32.2", "TCP", "60"),
        )
        self.assertEqual(
            self.table.item(second, "values"),
            ("18.12.2026 12:00", "10.0.32.2", "10.0.32.1", "UDP", "72"),
        )
        self.assertEqual(self.table.item(third, "values")[3], "TCP")
        self.assertEqual(
            self.stats["text"], "Всего пакетов: 3 | TCP: 2 | UDP: 1"
        )

    def test_packet_json(self):
        """Экспорт анализатора сохраняет формат словаря и числовой размер."""
        self.tab.display_packets(self.packet)
        with TemporaryDirectory() as folder:
            path = Path(folder) / "пакеты.json"
            with patch(
                "interface.filedialog.asksaveasfilename",
                return_value=str(path),
            ):
                self.tab.json_button.invoke()
            records = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(records, [self.packet])

    def test_json_export_error(self):
        """При ошибке анализатора исходный JSON не меняется."""
        self.tab.display_packets(self.packet)
        with TemporaryDirectory() as folder:
            path = Path(folder) / "пакеты.json"
            path.write_text("[]", encoding="utf-8")
            with (
                patch("interface.show_error") as error,
                patch("analyzer.export_packets", side_effect=OSError("Сбой")),
            ):
                export_results(self.table, path, packet_json=True)
            error.assert_called_once_with("Сбой")
            self.assertEqual(path.read_text(encoding="utf-8"), "[]")
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_packet_time_in_csv(self):
        """В таблице и CSV время из datetime выводится без секунд."""
        timestamp = datetime(2024, 2, 29, 9, 5, 59)
        self.packet["time"] = timestamp
        self.packet["size"] = 0
        with TemporaryDirectory() as folder:
            path = Path(folder) / "пакеты.csv"
            with (
                patch("interface.show_error") as error,
                patch(
                    "interface.filedialog.asksaveasfilename",
                    return_value=str(path),
                ),
            ):
                self.tab.display_packets(self.packet)
                self.tab.save_button.invoke()
            error.assert_not_called()
            with path.open(encoding="utf-8-sig", newline="") as file:
                header, row = csv.reader(file, delimiter=";")

        self.assertEqual(
            header,
            ["Время", "Отправитель", "Получатель", "Протокол", "Размер, байт"],
        )
        self.assertEqual(
            row, ["29.02.2024 09:05", "10.0.32.1", "10.0.32.2", "TCP", "0"]
        )
        item, = self.table.get_children()
        self.assertEqual(self.table.item(item, "values"), tuple(row))
        self.assertIs(self.packet["time"], timestamp)

    def assert_invalid_packets(self, packets: Any, message: str = ""):
        """Проверяет реакцию на ошибку при получении пакетов.

        Args:
            packets: Значение произвольного типа для проверки отказа.
            message: Ожидаемый фрагмент сообщения об ошибке, если задан.

        Returns:
            None: Таблица и статистика должны остаться прежними.
        """
        rows = self.table.get_children()
        stats = self.stats["text"]
        with patch("interface.show_error") as error:
            self.tab.display_packets(packets)
        error.assert_called_once()
        if message:
            self.assertIn(message, error.call_args.args[0])
        self.assertEqual(self.table.get_children(), rows)
        self.assertEqual(self.stats["text"], stats)

    def test_packet_read_error(self):
        """После обрыва счётчик учитывает только принятые группы."""
        self.tab.display_packets(self.packet)
        for items in ((), (self.packet,)):
            with self.subTest(received=len(items)):
                self.assert_invalid_packets(
                    interrupted_stream(*items), "Связь с модулем потеряна"
                )

        self.tab.display_packets(self.packet)
        self.assertEqual(len(self.table.get_children()), 2)
        self.assertEqual(self.stats["text"], "Всего пакетов: 2 | TCP: 2")

    def test_packet_runtime_error(self):
        """Пакет из прерванной группы не попадает в таблицу и сводку."""
        self.tab.display_packets(self.packet)
        udp = {**self.packet, "protocol": "UDP"}
        packets = interrupted_stream(udp, error_type=RuntimeError)
        self.assert_invalid_packets(packets, "Связь с модулем потеряна")

        self.tab.display_packets(self.packet)
        self.assertEqual(len(self.table.get_children()), 2)
        self.assertEqual(self.stats["text"], "Всего пакетов: 2 | TCP: 2")

    def test_invalid_packet_time(self):
        """Неверные дата, время и тип поля отклоняются до вставки."""
        for value in (
            "12:00", "29.02.2025 09:05", "18.12.2026 24:00",
            "18.12.2026 09:60", "18.12.2026 9:05", "18.12.2026 09:05:01",
            123, None,
        ):
            with self.subTest(value=value):
                self.assert_invalid_packets({**self.packet, "time": value})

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
        self.assertEqual(self.stats["text"], "Всего пакетов: 1 | TCP: 1")

    def test_invalid_packets(self):
        """Один неверный пакет отменяет добавление всей группы."""
        self.tab.display_packets([self.packet])
        missing = dict(self.packet)
        del missing["dst"]
        invalid = [
            [self.packet, missing],
            [None],
            None,
            {},
            "TCP",
            [{**self.packet, "src": ""}],
            [{**self.packet, "src": 123}],
            [{**self.packet, "dst": b"10.0.32.2"}],
            [{**self.packet, "protocol": "  "}],
            [{**self.packet, "protocol": 6}],
            [{**self.packet, "size": -1}],
            [{**self.packet, "size": True}],
            [{**self.packet, "size": "60"}],
            [{**self.packet, "size": 60.5}],
        ]
        for packets in invalid:
            with self.subTest(packets=packets):
                self.assert_invalid_packets(packets)

    def test_statistics_after_snapshot(self):
        """Сводка заменяет счётчики, новые пакеты прибавляются к ней."""
        self.tab.display_packets(self.packet)
        snapshot = {"TCP": 3, "UDP": 2}
        self.tab.update_statistics(snapshot)
        self.tab.display_packets(self.packet)
        self.assertEqual(
            self.stats["text"], "Всего пакетов: 6 | TCP: 4 | UDP: 2"
        )
        self.assertEqual(snapshot, {"TCP": 3, "UDP": 2})
        self.tab.update_statistics({})
        self.tab.display_packets(self.packet)
        self.assertEqual(self.stats["text"], "Всего пакетов: 1 | TCP: 1")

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
