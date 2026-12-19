Справочник портов
==================

.. py:module:: ports

Сгенерированный модуль хранит названия служб. Приложение читает данные
локально. Обновление из реестра выполняется отдельно через :mod:`ports_parser`.

.. netscope:: counts

Структура данных
-----------------

.. py:data:: TCP_PORTS
   :type: dict[int, str]

   Номер TCP-порта и соответствующее имя службы с описанием.
   Используется в :func:`scan_adapter._scan_options`.

.. py:data:: UDP_PORTS
   :type: dict[int, str]

   Номер UDP-порта и имя службы. Запись в справочнике сама по себе
   не означает, что служба доступна на каком-либо узле.

.. py:data:: PORTS_DB
   :type: dict[str, dict[int, str]]

   Общий словарь с двумя ключами ``"tcp"`` и ``"udp"``. Значения
   ссылаются на соответствующие словари выше.

Пример чтения
--------------

.. code-block:: python

   from ports import PORTS_DB

   name = PORTS_DB["tcp"].get(80, "unknown")
   print(name)

Чтобы посмотреть, как сканер выбирает имя при отсутствии записи,
см. :func:`scanner.get_service_name`.
