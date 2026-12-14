import unittest
from tkinter import Tk, ttk
from unittest.mock import patch
from interface import valid_ports, create_analyzer_tab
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

if __name__ == '__main__':
    unittest.main()
