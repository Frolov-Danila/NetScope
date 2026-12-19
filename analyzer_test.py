import unittest
from unittest.mock import MagicMock, patch

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, IPv6, Raw, TCP, UDP

import analyzer


class TestAnalyzer(unittest.TestCase):
    """Проверяет публичные функции анализатора на локальных данных."""

    def setUp(self):
        """Создаёт пакеты Scapy без обращения к реальному адаптеру."""
        analyzer._sniffer = None

        self.pkt_tcp = IP(src="10.0.32.1", dst="10.0.32.2") / TCP(
            sport=1234, dport=8080
        )
        self.pkt_http = IP(src="192.168.1.10", dst="93.184.216.32") / TCP(
            sport=54321, dport=80
        )
        self.pkt_dns = (
            IP(src="192.168.1.10", dst="8.8.8.8")
            / UDP(sport=12345, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="example.com"))
        )
        self.pkt_arp = ARP(
            psrc="192.168.1.1", pdst="192.168.1.10", hwsrc="02:00:00:00:00:01"
        )
        self.pkt_ipv6 = IPv6(src="2001:db8::1", dst="2001:db8::2") / ICMP()

    def tearDown(self):
        """Убирает ссылку на тестовый объект захвата."""
        analyzer._sniffer = None

    @patch("analyzer.AsyncSniffer")
    def test_start_capture_success(self, mock_sniffer_cls):
        """Проверяет словарь пакета, переданный в callback.

        Args:
            mock_sniffer_cls: Подмена конструктора AsyncSniffer.
        """
        mock_instance = MagicMock()
        mock_instance.running = True
        mock_instance.exception = None
        mock_instance.start.side_effect = (
            lambda: mock_sniffer_cls.call_args.kwargs["started_callback"]()
        )
        mock_sniffer_cls.return_value = mock_instance

        received = []
        sniffer = analyzer.start_capture("eth0", received.append)

        self.assertIs(sniffer, mock_instance)
        prn = mock_sniffer_cls.call_args.kwargs["prn"]
        prn(self.pkt_tcp)

        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["protocol"], "TCP")
        self.assertEqual(received[0]["src"], "10.0.32.1")

    @patch("analyzer.AsyncSniffer")
    def test_start_capture_running(self, mock_sniffer_cls):
        """Запрещает повторный захват до остановки текущего.

        Args:
            mock_sniffer_cls: Подмена конструктора AsyncSniffer.
        """
        mock_instance = MagicMock()
        mock_instance.running = True
        mock_instance.exception = None
        mock_instance.start.side_effect = (
            lambda: mock_sniffer_cls.call_args.kwargs["started_callback"]()
        )
        mock_sniffer_cls.return_value = mock_instance

        analyzer.start_capture("eth0", lambda x: None)
        with self.assertRaises(RuntimeError):
            analyzer.start_capture("eth0", lambda x: None)

    @patch("analyzer.AsyncSniffer")
    def test_start_capture_exception(self, mock_sniffer_cls):
        """Ошибка запуска освобождает текущий сеанс.

        Args:
            mock_sniffer_cls: Подмена конструктора AsyncSniffer.
        """
        mock_instance = MagicMock()
        mock_instance.running = True
        mock_instance.exception = PermissionError("Нет прав")
        mock_instance.start.side_effect = (
            lambda: mock_sniffer_cls.call_args.kwargs["started_callback"]()
        )
        mock_sniffer_cls.return_value = mock_instance

        with self.assertRaises(RuntimeError):
            analyzer.start_capture("eth0", lambda x: None)
        self.assertIsNone(analyzer._sniffer)

    @patch("analyzer.AsyncSniffer")
    def test_capture_starts_after_timeout(self, mock_sniffer_cls):
        """Адаптер, открытый после таймаута, сразу освобождается.

        Args:
            mock_sniffer_cls: Подмена конструктора AsyncSniffer.
        """
        sniffer = mock_sniffer_cls.return_value
        sniffer.exception = None
        with patch("analyzer.threading.Event.wait", return_value=False):
            with self.assertRaises(TimeoutError):
                analyzer.start_capture(None, MagicMock())
        self.assertIsNone(analyzer._sniffer)
        mock_sniffer_cls.call_args.kwargs["started_callback"]()
        sniffer.stop.assert_called_once_with(join=False)

    def test_stop_capture_not_running(self):
        """Без активного захвата остановка возвращает False."""
        self.assertFalse(analyzer.stop_capture())

    def test_stop_capture_running(self):
        """Остановка дожидается завершения потока захвата."""
        mock_sniffer = MagicMock()
        mock_sniffer.running = True
        mock_sniffer.thread.is_alive.return_value = True
        analyzer._sniffer = mock_sniffer

        result = analyzer.stop_capture()

        self.assertTrue(result)
        mock_sniffer.stop.assert_called_once_with(join=False)
        mock_sniffer.thread.join.assert_called_once_with(timeout=2.0)
        self.assertIsNone(analyzer._sniffer)

    def test_stop_capture_thread_finished(self):
        """Уже завершённый поток не останавливается повторно."""
        mock_sniffer = MagicMock()
        mock_sniffer.running = False
        mock_sniffer.thread.is_alive.return_value = False
        analyzer._sniffer = mock_sniffer

        result = analyzer.stop_capture()

        self.assertFalse(result)
        mock_sniffer.stop.assert_not_called()
        self.assertIsNone(analyzer._sniffer)

    def test_process_packet_from_scapy(self):
        """Проверяет распознавание DNS и адрес назначения."""
        res = analyzer.process_packet(self.pkt_dns)
        self.assertIsInstance(res, dict)
        self.assertEqual(res["protocol"], "DNS")
        self.assertEqual(res["dst"], "8.8.8.8")

    def test_process_packet_from_dict(self):
        """Готовый словарь пакета возвращается без изменений."""
        sample = {
            "time": "11.09.2014 06:07",
            "protocol": "TCP",
            "src": "10.0.32.1",
            "dst": "10.0.32.2",
            "size": 128,
        }
        res = analyzer.process_packet(sample)
        self.assertIs(res, sample)

    def test_process_packet_invalid(self):
        """Вместо пакета нельзя передавать строку."""
        with self.assertRaises(TypeError):
            analyzer.process_packet("invalid packet")

    def test_filter_packets_by_protocol(self):
        """Регистр и пробелы не влияют на выбор протокола."""
        packets = [self.pkt_tcp, self.pkt_dns, self.pkt_arp]
        filtered = analyzer.filter_packets(packets, protocol=" dns ")

        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["protocol"], "DNS")

    def test_filter_packets_by_ip(self):
        """IP-фильтр применяется к отправителю и получателю."""
        packets = [self.pkt_tcp, self.pkt_dns, self.pkt_arp]
        filtered = analyzer.filter_packets(packets, ip_address="192.168.1.10")

        self.assertEqual(len(filtered), 2)

    def test_filter_packets_combined_empty(self):
        """Проверяет отсутствие фильтров и совместный выбор IP и протокола."""
        packets = [self.pkt_http, self.pkt_dns]

        all_pkts = analyzer.filter_packets(packets)
        self.assertEqual(len(all_pkts), 2)

        combined = analyzer.filter_packets(
            packets, protocol="HTTP", ip_address="93.184.216.32"
        )
        self.assertEqual(len(combined), 1)
        self.assertEqual(combined[0]["protocol"], "HTTP")

    def test_get_packet_info_http_ipv4(self):
        """Извлечение полей из IPv4 HTTP-пакета и проверка."""
        info = analyzer.get_packet_info(self.pkt_http)

        self.assertEqual(info["protocol"], "HTTP")
        self.assertEqual(info["src"], "192.168.1.10")
        self.assertEqual(info["dst"], "93.184.216.32")
        self.assertEqual(info["size"], len(self.pkt_http))

    def test_get_packet_info_arp(self):
        """Извлечение адресов и протокола из ARP-пакета."""
        info = analyzer.get_packet_info(self.pkt_arp)

        self.assertEqual(info["protocol"], "ARP")
        self.assertEqual(info["src"], "192.168.1.1")
        self.assertEqual(info["dst"], "192.168.1.10")

    def test_get_packet_info_ipv6_layer(self):
        """Извлечение IPv6-адресов и пакет без сетевого уровня"""
        info_v6 = analyzer.get_packet_info(self.pkt_ipv6)
        self.assertEqual(info_v6["src"], "2001:db8::1")
        self.assertEqual(info_v6["dst"], "2001:db8::2")
        self.assertEqual(info_v6["protocol"], "ICMP")

        raw_only = Raw(load=b"bebebe")
        info_other = analyzer.get_packet_info(raw_only)
        self.assertEqual(info_other["src"], "N/A")
        self.assertEqual(info_other["protocol"], "OTHER")

    def test_get_protocol_statistics_mixed(self):
        """Статистика по смешанному списку пакетов и словарей."""
        cdict = {"protocol": "TCP"}
        packets = [self.pkt_tcp, cdict, self.pkt_dns, self.pkt_arp]
        stats = analyzer.get_protocol_statistics(packets)

        self.assertEqual(stats, {"TCP": 2, "DNS": 1, "ARP": 1})

    def test_get_protocol_statistics_empty(self):
        """Статистика по пустому списку"""
        self.assertEqual(analyzer.get_protocol_statistics([]), {})

    def test_get_protocol_statistics_invalid(self):
        """Некорректный элемент выбрасывает TypeError"""
        with self.assertRaises(TypeError):
            analyzer.get_protocol_statistics([self.pkt_tcp, 12345])
