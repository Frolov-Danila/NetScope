Интерфейс Tkinter
==================

.. py:module:: interface

Модуль создаёт окно и обе вкладки. Только главный поток работает с виджетами.
Задачи передают результаты через очереди, которые опрашивает цикл событий Tk.
Имена вида ``create_analyzer_tab.display_packets`` обозначают вложенные
функции. Они создаются вместе с вкладкой и используют её виджеты.

Запуск и оформление
--------------------

.. netscope:: run_app create_main_window _apply_dark_theme _color_title_bar show_error

Общее состояние вкладок
------------------------

.. netscope:: _ActivityTab _set_activity

Сканирование и отмена
----------------------

.. py:data:: ScanTask
   :type: Callable[[dict[str, str], Event], list[dict]]

   Функция получает снимок полей формы и сигнал остановки. Обычная
   реализация — :func:`scan_adapter.scan_from_form`.

.. netscope:: create_scanner_tab _ScannerTab _run_task _demo_results

Проверка полей
---------------

.. netscope:: valid_ports _validate_ip _validate_scan_input

Пакеты и статистика
--------------------

.. netscope:: TrafficPacket create_analyzer_tab _AnalyzerTab _format_packet_time

Таблицы и журнал
-----------------

.. netscope:: create_scan_table create_output_box append_result clear_results _update_table

Сохранение результатов
-----------------------

.. netscope:: export_results
