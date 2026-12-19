Документация NetScope
======================

NetScope показывает доступные узлы локальной сети и открытые TCP-порты,
а на второй вкладке выводит сведения о сетевых пакетах и статистику по протоколам.
Здесь собраны описания модулей, сигнатуры функций и примеры данных, которые
передаются между частями приложения.

.. raw:: html

   <div class="routes">
     <a href="interface.html"><small>01 &nbsp; / &nbsp; Tkinter</small><strong>Интерфейс</strong><span>Окно, вкладки, обработчики событий и экспорт</span></a>
     <a href="scanner.html"><small>02 &nbsp; / &nbsp; TCP</small><strong>Сканирование</strong><span>Узлы, порты и названия сетевых служб</span></a>
     <a href="analyzer.html"><small>03 &nbsp; / &nbsp; Scapy</small><strong>Анализ трафика</strong><span>Записи пакетов, фильтры и статистика</span></a>
   </div>

Как связаны модули
-------------------

.. list-table::
   :widths: 28 72
   :header-rows: 1

   * - Этап
     - Вызовы и результат
   * - Запуск
     - :mod:`main` передаёт управление :func:`interface.run_app`. Tkinter
       создаёт окно, обе вкладки и запускает цикл обработки событий.
   * - Поиск узлов
     - :mod:`scan_adapter` проверяет параметры формы и запускает задачу
       в отдельном процессе. :mod:`scanner` возвращает список узлов.
   * - Справочник служб
     - :mod:`ports` хранит названия служб. Для обновления справочника
       отдельно используется :mod:`ports_parser`.
   * - Приём пакетов
     - :class:`capture_adapter.CaptureSession` получает записи от :mod:`analyzer`
       и помещает подходящие в очередь. Интерфейс читает их порциями.
   * - Сохранение
     - :func:`interface.export_results` выгружает таблицы в CSV. Для пакетов
       также доступен JSON через :func:`analyzer.export_packets`.

С чего начать
-------------

* Для запуска без сетевых операций см. :doc:`main`.
* Примеры словарей и различия между форматами описаны в разделе :doc:`data`.
* Все имена классов и функций собраны в :ref:`предметном указателе <genindex>`.
* Для проверки изменений откройте :doc:`tests` и :doc:`build`.

.. toctree::
   :hidden:
   :caption: Приложение

   main
   interface
   data

.. toctree::
   :hidden:
   :caption: Сканирование

   scan_adapter
   scanner
   ports
   ports_parser

.. toctree::
   :hidden:
   :caption: Анализ трафика

   capture_adapter
   analyzer

.. toctree::
   :hidden:
   :caption: Разработка

   tests
   build
