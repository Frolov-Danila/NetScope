import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from tkinter import Tk, ttk
from unittest.mock import patch
from interface import valid_ports, create_analyzer_tab, create_scan_table, export_results
class TestPorts(unittest.TestCase):
    def test_correct_port(self):
        self.assertTrue(valid_ports("80"))

    def test_wrong_port(self):
        self.assertFalse(valid_ports("99999"))

class TestGUI(unittest.TestCase):

    def setUp(self):
        self.window = Tk()
        self.window.withdraw()
        self.addCleanup(self.window.destroy)

    def test_empty_filters(self):
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        result = tab.get_packet_filters()
        self.assertEqual(result, {"protocol": None, "ip_address": None})

    def test_filled_filters(self):
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        tab.children["protocol"].set("TCP")
        tab.children["ip_filter"].insert(0, "10.0.32.2")
        result = tab.get_packet_filters()
        self.assertEqual(result, {"protocol": "TCP", "ip_address": "10.0.32.2"})

    def test_wrong_ip(self):
        tab = create_analyzer_tab(ttk.Notebook(self.window))
        tab.children["ip_filter"].insert(0, "999.1.1.1")
        with patch("interface.show_error") as error:
            self.assertIsNone(tab.get_packet_filters())
            error.assert_called_once()

class TestExport(unittest.TestCase):

    def test_export_csv(self):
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
