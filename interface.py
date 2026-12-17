import argparse
import csv
import ipaddress
import sys
import tkinter as tk
from collections.abc import Callable, Mapping
from contextlib import suppress
from pathlib import Path
from tempfile import TemporaryDirectory
from tkinter import filedialog, messagebox, ttk


class _ActivityTab(ttk.Frame):
    """Общие кнопки и строка состояния сканера и анализатора.

    Attributes:
        start_button: Запуск сканирования или захвата пакетов.
        stop_button: Остановка текущей операции.
        status_label: Текущее состояние вкладки.
        save_button: Сохранение строк таблицы в CSV.
    """

    start_button: ttk.Button
    stop_button: ttk.Button
    status_label: ttk.Label
    save_button: ttk.Button


class _ScannerTab(_ActivityTab):
    """Вкладка сканера с таблицей портов и журналом по узлам.

    Attributes:
        set_scan_active: Переключает кнопки и статус сканирования.
        display_scan_results: Заменяет данные в таблице и журнале по
            результатам одного или нескольких узлов.
    """

    set_scan_active: Callable[[bool], None]
    display_scan_results: Callable[[object], None]


class _AnalyzerTab(_ActivityTab):
    """Вкладка анализа трафика с фильтрами и счётчиками пакетов.

    Attributes:
        get_packet_filters: Читает протокол и IP-адрес. При ошибке
            возвращает ``None``.
        set_capture_active: Переключает кнопки и статус захвата.
        display_packets: Добавляет пакеты в таблицу.
        update_statistics: Обновляет общее число пакетов и разбивку по
            протоколам.
    """

    get_packet_filters: Callable[[], dict[str, str | None] | None]
    set_capture_active: Callable[[bool], None]
    display_packets: Callable[[object], None]
    update_statistics: Callable[[object], None]


def show_error(message):
    """Показывает диалог «Ошибка».

    Args:
        message (str): Текст сообщения для пользователя.

    Returns:
        None: Если диалог недоступен, сообщение выводится в stderr.
    """
    try:
        messagebox.showerror("Ошибка", message)
    except tk.TclError:
        print(f"Ошибка: {message}", file=sys.stderr)


def export_results(
    data: ttk.Treeview, filename=None, *, confirm_overwrite=False
):
    """Сохраняет таблицу в CSV с разделителем «точка с запятой».

    В файл попадают заголовки и все строки верхнего уровня независимо от
    выделения. У пустой таблицы сохраняются только заголовки. Кодировка
    файла — UTF-8 с BOM.

    Сначала данные записываются во временный файл. Если запись
    прервётся, предыдущая версия CSV останется на месте.

    Args:
        data: Таблица для экспорта
        filename (str | Path | None): Путь к файлу, ``None`` для выбора
            в диалоге или пустая строка для отмены
        confirm_overwrite (bool): Запрашивать ли подтверждение замены
            файла, если путь передан явно.

    Returns:
        None: При отмене файл не создаётся. При ошибке вызывается
            ``show_error``.
    """
    try:
        if filename is None:
            filename = filedialog.asksaveasfilename(
                parent=data,
                defaultextension=".csv",
                filetypes=[("CSV", "*.csv")],
            )
            # Диалог сохранения сам спрашивает о замене файла.
            confirm_overwrite = False

        if not filename:
            return

        target = Path(filename)
        if confirm_overwrite and target.is_file():
            confirmed = messagebox.askyesno(
                "Замена файла",
                f"Заменить файл «{target.as_posix()}»?",
                parent=data,
            )
            if not confirmed:
                return

        target.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=target.parent) as folder:
            temp_path = Path(folder) / "results.csv"
            with open(temp_path, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.writer(f, delimiter=";")
                columns = data["columns"]
                headers = [data.heading(key, "text") for key in columns]
                writer.writerow(headers)
                for row in data.get_children():
                    writer.writerow(data.item(row, "values"))

            temp_path.replace(target)
    except (OSError, csv.Error, tk.TclError, ValueError, TypeError) as error:
        show_error(str(error))


def create_main_window(background=None):
    """Создаёт главное окно NetScope размером 1170 × 550 пикселей.

    Фон расположен справа. Ссылка ``window.rebecca`` нужна, чтобы
    изображение оставалось в памяти, пока открыто окно.

    Args:
        background (str | Path | None): Путь к фону. По умолчанию
            берётся файл ``background.png`` рядом с модулем.

    Returns:
        tk.Tk: Окно, в которое ``run_app`` добавит вкладки. Если
            картинка не загрузилась, окно откроется без неё.

    Raises:
        tk.TclError: Не удалось запустить Tk или создать окно.
    """
    window = tk.Tk()
    window.title("NetScope")
    window.geometry("1170x550")

    if background is None:
        background = Path(__file__).with_name("background.png")
    path = Path(background).as_posix()
    try:
        image = tk.PhotoImage(master=window, file=path)
    except tk.TclError as error:
        show_error(
            f"Не удалось загрузить изображение «{path}».\n"
            f"NetScope продолжит работу без фона.\n{error}",
        )
        return window

    panel = tk.Frame(window, width=350, bg="#101e39")
    panel.pack(side="right", fill="y")
    setattr(window, "rebecca", image)
    picture = tk.Label(panel, image=image, bd=0)
    picture.place(relx=1, rely=0.5, anchor="e")
    return window


def create_output_box(tab) -> tk.Text:
    """Создаёт журнал под заголовком «Результаты».

    Args:
        tab (Misc): Вкладка сканера.

    Returns:
        tk.Text: Пустое поле высотой в восемь строк. Пользователю
            доступно только чтение.

    Raises:
        tk.TclError: Вкладка закрыта или Tk не смог создать журнал.
    """
    ttk.Label(tab, text="Результаты").pack(anchor="w")
    output = tk.Text(tab, height=8, state="disabled")
    output.pack(fill="both", expand=True)
    return output


def append_result(output, message):
    """Добавляет запись в журнал и прокручивает его до конца.

    Args:
        output (Text): Журнал сканера
        message (str): Текст записи без завершающего перевода строки.

    Returns:
        None: После записи поле снова доступно только для чтения.

    Raises:
        tk.TclError: Не удалось записать сообщение или изменить
            состояние поля.
    """
    output.configure(state="normal")
    try:
        output.insert("end", message + "\n")
        output.see("end")
    finally:
        output.configure(state="disabled")


def clear_results(output):
    """Очищает журнал, сохраняя строки в таблице сканирования.

    Args:
        output (Text): Журнал сканера.

    Returns:
        None: Поле остаётся доступным только для чтения.

    Raises:
        tk.TclError: Не удалось очистить журнал или изменить его
            состояние.
    """
    output.configure(state="normal")
    try:
        output.delete("1.0", "end")
    finally:
        output.configure(state="disabled")


def _update_table(
    table: ttk.Treeview, rows, output: tk.Text | None = None, messages=()
):
    """Добавляет пакеты или заменяет результаты сканирования.

    У сканера таблица и журнал должны описывать одни и те же узлы.
    Поэтому старые строки удаляются только после обновления журнала. При
    сбое Tk код пытается восстановить прежние данные.

    Args:
        table: Таблица сканера или анализатора
        rows (Iterable): Строки со значениями в порядке столбцов
        output: Журнал сканера или ``None`` для добавления пакетов
        messages (Iterable[str]): Сводки по узлам для журнала сканера.

    Returns:
        None: Ошибки Tk выводятся через ``show_error``.
    """
    added = []
    old_log = None
    try:
        old_rows = table.get_children() if output is not None else ()

        # При сбое записи в журнал оставляем прежние строки.
        for values in rows:
            row_id = table.insert("", "end", values=values)
            added.append(row_id)

        if output is None:
            return

        old_log = output.get("1.0", "end-1c")
        clear_results(output)
        if messages:
            append_result(output, "\n".join(messages))
        if old_rows:
            table.delete(*old_rows)
    except tk.TclError as error:
        # При закрытии окна виджеты могут быть уже недоступны.
        if added:
            with suppress(tk.TclError):
                table.detach(*added)
                table.delete(*added)
        if output is not None and old_log is not None:
            with suppress(tk.TclError):
                output.configure(state="normal")
                try:
                    output.replace("1.0", "end", old_log)
                finally:
                    output.configure(state="disabled")
        show_error(f"Не удалось обновить результаты. {error}")


def _set_activity(tab: _ActivityTab, active, running_text, ready_text):
    """Переключает кнопки и обновляет строку состояния вкладки.

    Args:
        tab: Вкладка сканера или анализатора
        active (bool): При ``True`` доступна остановка, при ``False``
            доступен запуск
        running_text (str): Подпись во время работы
        ready_text (str): Подпись после остановки.

    Returns:
        None: При ошибке функция пытается вернуть прежние настройки и
            показывает сообщение.
    """
    changed = []
    try:
        if not isinstance(active, bool):
            raise TypeError("Состояние должно быть True или False.")

        changes = (
            (tab.start_button, "state", "disabled" if active else "normal"),
            (tab.stop_button, "state", "normal" if active else "disabled"),
            (tab.status_label, "text", running_text if active else ready_text),
        )
        for widget, option, value in changes:
            previous = widget[option]
            widget.config(**{option: value})
            changed.append((widget, option, previous))
    except (TypeError, tk.TclError) as error:
        for widget, option, previous in reversed(changed):
            with suppress(tk.TclError):
                widget.config(**{option: previous})
        show_error(f"Не удалось изменить состояние вкладки. {error}")


def create_scan_table(tab) -> ttk.Treeview:
    """Создаёт таблицу открытых портов на четыре видимые строки.

    Args:
        tab (Misc): Вкладка сканера.

    Returns:
        ttk.Treeview: Пустая таблица со столбцами ``ip``, ``port``,
            ``status`` и ``service`` в указанном порядке.

    Raises:
        tk.TclError: Вкладка закрыта или Tk не смог создать таблицу.
    """
    titles = {
        "ip": "IP-адрес",
        "port": "Порт",
        "status": "Состояние",
        "service": "Служба",
    }
    table = ttk.Treeview(tab, columns=tuple(titles), show="headings", height=4)
    for key, title in titles.items():
        table.heading(key, text=title)

    table.pack(fill="x", pady=(0, 10))
    return table


def valid_ports(ports):
    """Проверяет список TCP-портов и диапазонов.

    Args:
        ports (str): Список портов, например ``"53, 80, 8000-8010"``.

    Returns:
        bool: ``True``, если каждый номер состоит из 1–5 цифр и лежит в
            пределах от 1 до 65535. Пустая строка, пропуск номера и
            диапазон вида ``90-80`` дают ``False``. Границы диапазона
            включаются. Пробелы вокруг чисел допустимы.
    """
    for item in ports.split(","):
        parts = item.split("-")
        if len(parts) > 2:
            return False

        for part in parts:
            number = part.strip()
            if not number.isdecimal() or len(number) > 5:
                return False

        start = int(parts[0])
        end = int(parts[-1])
        if not 1 <= start <= end <= 65535:
            return False

    return True


def _validate_ip(address):
    """Проверяет, что адрес соответствует формату IPv4 или IPv6.

    Args:
        address (str): Адрес узла без маски сети, например
            ``10.0.32.2``.

    Returns:
        None: Проверка завершилась успешно.

    Raises:
        ValueError: Адрес не удалось разобрать как IPv4 или IPv6.
    """
    try:
        ipaddress.ip_address(str(address))
    except ValueError as error:
        raise ValueError("Проверь IP-адрес. Пример: 10.0.32.2") from error


def _validate_scan_input(host, network, ports):
    """Проверяет поля формы сканирования перед обработкой запроса.

    Достаточно указать узел или подсеть. Если заполнены оба поля, каждое
    проверяется отдельно. Для подсети требуется адрес сети без
    установленных битов узла.

    Args:
        host (str): IP-адрес одного узла или пустая строка
        network (str): Подсеть, например ``10.0.32.0/24``, или пустая
            строка
        ports (str): Порты и диапазоны через запятую. Пустая строка
            разрешена и пропускает проверку портов.

    Returns:
        None: Все заполненные поля прошли проверку.

    Raises:
        ValueError: Оба поля адреса пусты или одно из заполненных полей
            содержит ошибку.
    """
    if not host and not network:
        raise ValueError("Введите IP-адрес или подсеть")
    if host:
        _validate_ip(host)
    if network:
        try:
            ipaddress.ip_network(network)
        except ValueError as error:
            raise ValueError(
                "Проверь адрес сети и маску. Пример: 10.0.32.0/24"
            ) from error
    if ports and not valid_ports(ports):
        raise ValueError(
            "Проверь порты и диапазоны от 1 до 65535. Пример: 80, 443-445"
        )


def create_scanner_tab(notebook, output_path=None):
    """Создаёт форму сканирования, таблицу портов и журнал.

    Кнопка «Сканировать» пока проверяет ввод и показывает параметры.
    Очистка затрагивает таблицу и журнал, а в CSV попадает только
    таблица.

    Args:
        notebook (Notebook): Контейнер вкладок
        output_path (str | Path | None): Путь к CSV. При ``None`` файл
            выбирают во время сохранения.

    Returns:
        _ScannerTab: Вкладка с обработчиками ``set_scan_active`` и
            ``display_scan_results``.

    Raises:
        tk.TclError: Не удалось создать вкладку или её виджеты.
    """
    tab = _ScannerTab(notebook, padding=12)
    notebook.add(tab, text="Сканирование сети")
    fields = [
        ("host", "IP-адрес узла"),
        ("network", "Подсеть (например: 10.0.32.0/24)"),
        ("ports", "TCP-порты (например: 53, 80, 443)"),
    ]
    entries: dict[str, ttk.Entry] = {}
    for name, label in fields:
        ttk.Label(tab, text=label).pack(anchor="w")
        entry = ttk.Entry(tab, name=name)
        entry.pack(fill="x", pady=(0, 10))
        entries[name] = entry

    def on_scan_click():
        """Проверяет адрес, подсеть и порты при нажатии «Сканировать».

        Returns:
            None: Диалог показывает введённые параметры или первую
                ошибку. Сетевые запросы не отправляются.
        """
        try:
            host = entries["host"].get().strip()
            network = entries["network"].get().strip()
            ports = entries["ports"].get().strip()
            _validate_scan_input(host, network, ports)
            messagebox.showinfo(
                "Параметры сканирования",
                f"IP: {host}\nПодсеть: {network}\nПорты: {ports}",
            )
        except (ValueError, tk.TclError) as error:
            show_error(str(error))

    controls = ttk.Frame(tab)
    controls.pack(fill="x", pady=(0, 8))

    tab.start_button = ttk.Button(
        controls,
        text="Сканировать",
        command=on_scan_click,
    )
    tab.start_button.pack(side="left")

    tab.stop_button = ttk.Button(
        controls,
        text="Остановить",
        state="disabled",
    )
    tab.stop_button.pack(side="left", padx=8)

    tab.status_label = ttk.Label(
        tab,
        text="Сканер не подключён. Доступна проверка ввода.",
    )
    tab.status_label.pack(anchor="w", pady=(0, 6))

    def set_scan_active(active):
        """Отображает состояние сканера на вкладке.

        Args:
            active (bool): ``True`` во время сканирования, ``False``
                после остановки.

        Returns:
            None: Меняются кнопки и статус. Результаты остаются на
                экране.
        """
        _set_activity(
            tab, active, "Идёт сканирование", "Готово к сканированию"
        )

    tab.set_scan_active = set_scan_active

    table = create_scan_table(tab)
    output = create_output_box(tab)

    def display_scan_results(results):
        """Заменяет результаты сканирования в таблице и журнале.

        В журнал попадает одна сводка на узел, а в таблицу одна строка
        на каждый открытый порт. Номер и протокол отображаются вместе,
        например ``80/TCP``. Если у узла нет открытых портов или служба
        неизвестна, соответствующие ячейки содержат прочерк.

        Args:
            results (dict | Iterable[dict]): Один узел или
                последовательность узлов. Для каждого узла нужны адрес
                ``ip``, непустое состояние ``status`` и список или
                кортеж ``open_ports``. Запись порта содержит номер
                ``port``, протокол ``protocol`` и необязательное
                название службы ``service``. Пустой список узлов очищает
                таблицу и журнал.

        Returns:
            None: При ошибке в данных функция показывает сообщение и
                сохраняет результаты предыдущего сканирования.
        """
        if isinstance(results, dict):
            results = [results]

        rows = []
        messages = []
        try:
            if isinstance(results, (str, bytes)):
                raise TypeError("Ожидались данные узлов")
            for host in results:
                ip = host["ip"]
                state = host["status"]
                ports = host["open_ports"]
                _validate_ip(ip)
                if not isinstance(state, str) or not state.strip():
                    raise ValueError(f"Не указано состояние узла {ip}.")
                if not isinstance(ports, (list, tuple)):
                    raise TypeError("Ожидался список портов")

                messages.append(
                    f"{ip} — {state}. Открытых портов: {len(ports)}"
                )
                if not ports:
                    rows.append((ip, "—", state, "—"))

                for port in ports:
                    if not isinstance(port, Mapping):
                        raise ValueError(f"Неверные данные порта у узла {ip}.")
                    number = str(port["port"]).strip()
                    protocol = port["protocol"]
                    if not number.isdecimal() or not valid_ports(number):
                        raise ValueError(f"Неверный номер порта у узла {ip}.")
                    if not isinstance(protocol, str) or not protocol.strip():
                        raise ValueError(f"Не указан протокол у узла {ip}.")
                    service = port.get("service") or "—"
                    port_label = f"{number}/{protocol}"
                    rows.append((ip, port_label, state, service))
        except KeyError as error:
            show_error(f"В результатах сканирования нет поля {error}.")
        except TypeError:
            show_error("Неверный формат результатов сканирования.")
        except ValueError as error:
            show_error(str(error))
        else:
            _update_table(table, rows, output, messages)

    ttk.Button(
        controls,
        text="Очистить результаты",
        command=lambda: display_scan_results([]),
    ).pack(side="left")

    tab.save_button = ttk.Button(
        controls,
        text="Сохранить CSV",
        command=lambda: export_results(
            table, output_path, confirm_overwrite=True
        ),
    )
    tab.save_button.pack(side="right")
    tab.display_scan_results = display_scan_results
    return tab


def create_analyzer_tab(notebook, output_path=None):
    """Создаёт вкладку анализа трафика с фильтрами и таблицей пакетов.

    При открытии счётчики равны нулю, обе кнопки захвата отключены.

    Args:
        notebook (Notebook): Контейнер вкладок
        output_path (str | Path | None): Путь к CSV. При ``None`` файл
            выбирают во время сохранения.

    Returns:
        _AnalyzerTab: Вкладка с фильтрами, кнопками захвата, таблицей и
            статистикой.

    Raises:
        tk.TclError: Не удалось создать вкладку или её виджеты.
    """
    tab = _AnalyzerTab(notebook, padding=12)
    notebook.add(tab, text="анализ трафика")

    ttk.Label(tab, text="Сетевой интерфейс").pack(anchor="w")
    ttk.Entry(tab, name="interface").pack(fill="x", pady=(0, 10))

    ttk.Label(tab, text="Фильтр по протоколу").pack(anchor="w")
    protocol_filter = ttk.Combobox(
        tab,
        name="protocol",
        values=["Все", "TCP", "UDP", "ICMP"],
        state="readonly",
    )
    protocol_filter.current(0)
    protocol_filter.pack(anchor="w", pady=(0, 10))

    ttk.Label(tab, text="Фильтр по IP-адресу").pack(anchor="w")
    ip_filter = ttk.Entry(tab, name="ip_filter")
    ip_filter.pack(fill="x", pady=(0, 10))

    def get_packet_filters(event=None):
        """Читает протокол и проверяет IP-адрес в фильтре.

        Args:
            event (Event | None): Событие нажатия Enter в поле адреса.
                При прямом вызове можно опустить.

        Returns:
            dict | None: Словарь с ключами ``protocol`` и
                ``ip_address``. Если фильтр не задан, его значение
                равно ``None``. При ошибке ввода или чтения полей
                функция возвращает ``None`` вместо словаря.
        """
        try:
            protocol = protocol_filter.get()
            if protocol == "Все":
                protocol = None

            ip_address = ip_filter.get().strip() or None
            if ip_address:
                _validate_ip(ip_address)
        except ValueError as error:
            show_error(str(error))
            if getattr(event, "widget", None) is not ip_filter:
                with suppress(tk.TclError):
                    ip_filter.focus_set()
            return None
        except tk.TclError as error:
            show_error(f"Не удалось прочитать фильтры. {error}")
            return None

        return {"protocol": protocol, "ip_address": ip_address}

    tab.get_packet_filters = get_packet_filters
    ip_filter.bind("<Return>", get_packet_filters)

    controls = ttk.Frame(tab, name="controls")
    controls.pack(anchor="w")

    tab.start_button = ttk.Button(
        controls,
        name="start",
        text="Начать захват",
        state="disabled",
    )
    tab.start_button.pack(side="left")

    tab.stop_button = ttk.Button(
        controls,
        name="stop",
        text="Остановить",
        state="disabled",
    )
    tab.stop_button.pack(side="left", padx=10)

    tab.status_label = ttk.Label(controls, text="Захват не подключён")
    tab.status_label.pack(side="left")

    def set_capture_active(active):
        """Отображает состояние захвата пакетов на вкладке.

        Args:
            active (bool): ``True`` во время захвата, ``False`` после
                остановки.

        Returns:
            None: Меняются только кнопки и статус. Самим захватом
                управляет вызывающий код.
        """
        _set_activity(tab, active, "Идёт захват", "Готово к захвату")

    tab.set_capture_active = set_capture_active

    titles = {
        "time": "Время",
        "src": "Отправитель",
        "dst": "Получатель",
        "protocol": "Протокол",
        "size": "Размер, байт",
    }
    table = ttk.Treeview(tab, columns=tuple(titles), show="headings", height=5)
    for key, title in titles.items():
        table.heading(key, text=title)
        table.column(key, width=140)

    table.pack(fill="both", expand=True, pady=(10, 0))

    def display_packets(packets):
        """Добавляет пакеты в таблицу в порядке поступления.

        Сначала проверяется вся группа. При пропущенном или неверном
        поле функция показывает сообщение и отклоняет всю группу. Пустая
        последовательность оставляет таблицу без изменений.

        Args:
            packets (Iterable[dict]): Словари пакетов с полями ``time``
                (время), ``src`` (отправитель), ``dst`` (получатель),
                ``protocol`` (протокол) и ``size`` (размер в байтах).
                Все поля обязательны. Размер должен быть целым
                неотрицательным числом. Логические значения недопустимы.

        Returns:
            None: Строки добавляются в таблицу. Для обновления счётчиков
                отдельно вызывается ``update_statistics``.
        """
        rows = []
        try:
            if isinstance(packets, (str, bytes, dict)):
                raise ValueError("Ожидалась последовательность пакетов.")

            for index, packet in enumerate(packets, start=1):
                if not isinstance(packet, dict):
                    raise ValueError(f"Пакет №{index} должен быть словарём.")

                row = []
                for field in titles:
                    value = packet[field]
                    if value is None or not str(value).strip():
                        raise ValueError(
                            f"В пакете №{index} пустое поле «{field}»."
                        )
                    row.append(value)

                size = packet["size"]
                if (
                    not isinstance(size, int)
                    or isinstance(size, bool)
                    or size < 0
                ):
                    raise ValueError(
                        f"Размер пакета №{index} должен быть целым "
                        "неотрицательным числом байт."
                    )
                rows.append(row)
        except KeyError as error:
            show_error(f"В пакете №{len(rows) + 1} нет поля {error}.")
        except TypeError:
            show_error("Ожидалась последовательность пакетов.")
        except ValueError as error:
            show_error(str(error))
        else:
            _update_table(table, rows)

    tab.display_packets = display_packets

    stats_label = ttk.Label(tab)
    stats_label.pack(anchor="w")

    def update_statistics(statistics: object) -> None:
        """Показывает общее число пакетов и разбивку по протоколам.

        Args:
            statistics: Словарь вида ``{"TCP": 3, "UDP": 2}``. Имена
                протоколов должны быть непустыми строками, а счётчики —
                целыми числами от нуля. Логические значения недопустимы.

        Returns:
            None: Пустой словарь сбрасывает счётчики. При ошибке прежняя
                сводка остаётся на экране.
        """
        try:
            if not isinstance(statistics, dict):
                raise TypeError("Ожидался словарь статистики по протоколам.")

            total = 0
            details = []
            for name, count in statistics.items():
                if not isinstance(name, str) or not name.strip():
                    raise ValueError("Укажите название протокола.")
                if (
                    not isinstance(count, int)
                    or isinstance(count, bool)
                    or count < 0
                ):
                    raise ValueError(
                        f"Количество пакетов {name} должно быть целым "
                        "неотрицательным числом."
                    )
                total += count
                details.append(f"{name}: {count}")

            text = " | ".join([f"Всего пакетов: {total}", *details])
            stats_label.config(text=text)
        except (TypeError, ValueError, tk.TclError) as error:
            show_error(str(error))

    tab.update_statistics = update_statistics
    update_statistics({})

    tab.save_button = ttk.Button(
        tab,
        text="Сохранить CSV",
        command=lambda: export_results(
            table, output_path, confirm_overwrite=True
        ),
    )
    tab.save_button.pack(anchor="w")
    return tab


def run_app():
    """Создаёт обе вкладки и запускает цикл событий Tkinter.

    Аргумент ``--background`` задаёт путь к фону. Путь из ``--output``
    используется на обеих вкладках при нажатии «Сохранить CSV».

    Returns:
        None: Управление возвращается после закрытия окна.

    Raises:
        SystemExit: Код 0 при выводе справки, 2 при ошибке в аргументах
            командной строки и 1 при сбое запуска Tk.
    """
    parser = argparse.ArgumentParser(description="NetScope")
    parser.add_argument(
        "--background",
        type=Path,
        metavar="PATH",
        help="Путь к фоновой картинке (по умолчанию background.png)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        metavar="CSV",
        help="Путь для кнопки «Сохранить CSV» на обеих вкладках",
    )
    args = parser.parse_args()
    try:
        window = create_main_window(args.background)
        notebook = ttk.Notebook(window)
        notebook.pack(fill="both", expand=True)
        create_scanner_tab(notebook, output_path=args.output)
        create_analyzer_tab(notebook, output_path=args.output)
        window.mainloop()
    except tk.TclError as error:
        parser.exit(1, f"Ошибка интерфейса NetScope: {error}\n")


if __name__ == "__main__":
    run_app()
