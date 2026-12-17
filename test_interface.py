import unittest
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
from tkinter import Tk, ttk
from unittest.mock import patch

from interface import (
    create_analyzer_tab,
    create_main_window,
    create_scan_table,
    export_results,
    valid_ports,
)


class TestBackground(unittest.TestCase):
    def test_default_background(self):
        """Проверяет загрузку стандартного фона из папки проекта."""
        with patch("interface.show_error") as error:
            window = create_main_window()
        self.addCleanup(window.destroy)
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
            self.addCleanup(window.destroy)
            error.assert_not_called()
            self.assertEqual(Path(window.rebecca["file"]), path)

    def test_missing_background(self):
        """Проверяет, что без картинки окно остаётся доступным."""
        with TemporaryDirectory() as folder:
            path = Path(folder) / "missing.png"
            with patch("interface.show_error") as error:
                window = create_main_window(path)
            self.addCleanup(window.destroy)
            error.assert_called_once()
            self.assertIn(path.as_posix(), error.call_args.args[0])
            self.assertTrue(window.winfo_exists())


class TestPorts(unittest.TestCase):
    def test_correct_port(self):
        """Проверяет, что ``valid_ports`` принимает одиночный номер порта.

        Передаёт в ``valid_ports`` строку ``"80"`` в том же виде, в каком её
        возвращает поле ввода. Номер 80 входит в диапазон от 1 до 65535,
        поэтому ожидается ``True``.
        """
        self.assertTrue(valid_ports("80"))

    def test_wrong_port(self):
        """Проверяет, что ``valid_ports`` отклоняет номер порта больше 65535.

        Строка ``"99999"`` состоит из пяти цифр и укладывается в ограничение
        по длине. Тест ожидает ``False``, поскольку числовое значение превышает
        верхнюю границу допустимого диапазона.
        """
        self.assertFalse(valid_ports("99999"))

class TestGUI(unittest.TestCase):

    def setUp(self):
        """Подготавливает отдельное окно Tkinter для каждого теста класса ``TestGUI``.

        Сохраняет корневое окно в ``self.window`` и скрывает его с помощью
        ``withdraw()``. В этом окне тесты создают вкладку анализа трафика
        и работают с её полями без показа интерфейса на экране.

        Регистрирует ``self.window.destroy`` через ``addCleanup``, чтобы
        ``unittest`` уничтожил окно и его дочерние виджеты после теста,
        даже если проверка завершится ошибкой.
        """
        self.window = Tk()
        self.window.withdraw()
        self.addCleanup(self.window.destroy)

    def test_empty_filters(self):
        """Проверяет значения фильтров сразу после создания вкладки анализа.

        По умолчанию в списке протоколов выбрано «Все», а поле IP-адреса
        пусто. Метод ``get_packet_filters()`` должен вернуть словарь, где
        значения ключей ``protocol`` и ``ip_address`` равны ``None``.
        Так вкладка сообщает, что ограничений на отбор пакетов нет.
        """
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        result = tab.get_packet_filters()
        self.assertEqual(result, {"protocol": None, "ip_address": None})

    def test_filled_filters(self):
        """Проверяет одновременное чтение фильтров по протоколу и IP-адресу.

        Выбирает ``TCP`` в списке протоколов и вводит ``10.0.32.2`` в поле
        адреса. Затем проверяет, что ``get_packet_filters()`` возвращает
        словарь со значением ``TCP`` по ключу ``protocol`` и значением
        ``10.0.32.2`` по ключу ``ip_address``.
        """
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        tab.children["protocol"].set("TCP")
        tab.children["ip_filter"].insert(0, "10.0.32.2")
        result = tab.get_packet_filters()
        self.assertEqual(result, {"protocol": "TCP", "ip_address": "10.0.32.2"})

    def test_wrong_ip(self):
        """Проверяет реакцию вкладки на некорректный IPv4-адрес.

        Вводит адрес ``999.1.1.1``, в котором первый октет превышает 255.
        На время проверки ``patch`` подменяет ``interface.show_error``,
        чтобы посчитать вызовы функции без открытия модального окна.

        Ожидается, что ``get_packet_filters()`` вернёт ``None`` и вызовет
        ``show_error`` ровно один раз.
        """
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        tab.children["ip_filter"].insert(0, "999.1.1.1")
        with patch("interface.show_error") as error:
            self.assertIsNone(tab.get_packet_filters())
            error.assert_called_once()

class TestExport(unittest.TestCase):

    def test_export_csv(self):
        """Проверяет заголовки и порядок данных при экспорте таблицы в CSV.

        Создаёт таблицу в скрытом окне и добавляет одну запись об открытом
        порте 80 со службой HTTP на узле ``10.0.32.2``. Вызов функции
        ``export_results`` с путём к временному файлу позволяет сохранить
        таблицу без диалога выбора файла.

        Читает файл в кодировке ``utf-8-sig`` и сравнивает его содержимое
        с двумя ожидаемыми строками. Первая должна содержать русские
        заголовки, вторая — значения в том же порядке. В обеих строках
        поля должны разделяться точкой с запятой.
        """
        window = Tk()
        window.withdraw()
        self.addCleanup(window.destroy)

        table = create_scan_table(window)
        table.insert("", "end", values=("10.0.32.2", 80, "open", "HTTP"))

        with TemporaryDirectory() as folder:
            path = Path(folder) / "results.csv"
            export_results(table, path)
            lines = path.read_text(encoding="utf-8-sig").splitlines()

        self.assertEqual(lines, [
            "IP-адрес;Порт;Состояние;Служба",
            "10.0.32.2;80;open;HTTP"
        ])


if __name__ == '__main__':
    unittest.main()
