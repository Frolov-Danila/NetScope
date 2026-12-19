Анализатор пакетов
===================

.. py:module:: analyzer

Модуль извлекает время, протокол, адреса и размер пакета.
:class:`capture_adapter.CaptureSession` передаёт записи в окно.
Для расчёта статистики и проверки фильтров подходят готовые словари
из раздела :doc:`data`.

Управление захватом
--------------------

.. netscope:: start_capture stop_capture

Преобразование пакетов
-----------------------

.. netscope:: get_packet_info process_packet

Отбор и подсчёт
----------------

.. netscope:: filter_packets get_protocol_statistics

Сохранение JSON
----------------

.. netscope:: export_packets
