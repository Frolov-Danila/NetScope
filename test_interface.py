import unittest
from interface import valid_ports

class TestPorts(unittest.TestCase):

    def test_correct_port(self):
        self.assertTrue(valid_ports("80"))

    def test_wrong_port(self):
        self.assertFalse(valid_ports("99999"))
Ы
if __name__ == '__main__':
    unittest.main()
