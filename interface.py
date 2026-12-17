import argparse
import csv
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from pathlib import Path
import ipaddress


def show_error(message):
    """Показывает модальное окно «Ошибка» с текстом сообщения.

    Текст ``message`` отображается без изменений. Пока пользователь
    не закроет окно, выполнение вызвавшей функции приостановлено.
    После закрытия окна функция возвращает ``None``.
    """
    messagebox.showerror("Ошибка", message)


def export_results(data, filename=None):
    """Сохраняет заголовки и строки таблицы в CSV-файл.

    Из таблицы ``data`` типа ``ttk.Treeview`` сначала считываются названия
    столбцов в порядке ``data["columns"]``, затем значения всех строк
    верхнего уровня. Выделение строк на результат не влияет. Если таблица
    пуста, файл содержит только заголовки.

    Параметр ``filename`` принимает строку пути или объект ``Path``.
    При значении ``None`` открывается диалог выбора файла. Если пользователь
    отменил выбор или передал пустое имя, запись не выполняется.

    Существующий файл перезаписывается в кодировке UTF-8 с меткой BOM.
    Поля разделяются точкой с запятой. При ошибке ввода-вывода
    (``OSError``) функция показывает её текст через ``show_error``.
    Функция возвращает ``None`` и при успешной записи, и при отмене или ошибке.
    """
    if filename is None:
        filename = filedialog.asksaveasfilename(
            parent=data,
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv")],
        )

    if not filename:
        return

    try:
        with open(filename, "w", newline="", encoding="utf-8-sig") as file:
            writer = csv.writer(file, delimiter=";")

            headers = []
            for column in data["columns"]:
                title = data.heading(column, "text")
                headers.append(title)
            writer.writerow(headers)

            for row in data.get_children():
                values = data.item(row, "values")
                writer.writerow(values)

    except OSError as error:
        show_error(str(error))


def create_main_window(background=None):
    """Создаёт и возвращает главное окно NetScope типа ``tk.Tk``.

    Задаёт начальный размер окна 1170 × 550 пикселей. Справа размещает
    изображение по пути ``background``. По умолчанию загружает файл
    ``background.png`` из папки модуля.
    Ссылка на изображение хранится в ``window.rebecca``, чтобы Python
    не удалил его после выхода из функции.

    Вкладки добавляет функция ``run_app``. Она же запускает цикл событий.
    При ошибке загрузки показывает сообщение и возвращает окно без фона.
    """
    window = tk.Tk()
    window.title("NetScope")
    window.geometry("1170x550")

    if background is None:
        background = Path(__file__).with_name("background.png")
    path = Path(background).as_posix()
    try:
        window.rebecca = tk.PhotoImage(master=window, file=path)
    except tk.TclError as error:
        show_error(
            f"Не удалось загрузить изображение «{path}».\n"
            f"NetScope продолжит работу без фона.\n{error}",
        )
        return window

    panel = tk.Frame(window, width=350, bg="#101e39")
    panel.pack(side="right", fill="y")
    picture = tk.Label(panel, image=window.rebecca, bd=0)
    picture.place(relx=1, rely=0.5, anchor="e")
    return window


def create_output_box(tab):
    """Создаёт на вкладке ``tab`` поле для текстовых результатов.

    Под заголовком «Результаты» размещает виджет ``tk.Text`` с начальной
    высотой в восемь строк. Поле расширяется вместе с вкладкой.

    Возвращает поле в режиме только для чтения. Для добавления и удаления
    сообщений его можно передать в ``append_result`` и ``clear_results``.
    """
    ttk.Label(tab, text="Результаты").pack(anchor="w")
    output = tk.Text(tab, height=8, state="disabled")
    output.pack(fill="both", expand=True)
    return output


def append_result(output, message):
    """Добавляет сообщение в конец журнала и прокручивает его вниз.

    Временно разрешает редактирование поля ``output`` типа ``tk.Text``,
    добавляет текст ``message`` и символ перевода строки. Затем прокручивает
    поле до последней записи и возвращает его в режим только для чтения.
    Предыдущие сообщения сохраняются.
    """
    output.configure(state="normal")
    output.insert("end", message + "\n")
    output.see("end")
    output.configure(state="disabled")


def clear_results(output):
    """Удаляет все сообщения из текстового поля ``output`` типа ``tk.Text``.

    Функция временно разрешает редактирование, удаляет текст с первого
    символа первой строки до конца поля и переводит поле в режим только
    для чтения. Строки таблицы результатов при этом сохраняются.
    """
    output.configure(state="normal")
    output.delete("1.0", "end")
    output.configure(state="disabled")


def create_scan_table(tab):
    """Создаёт на вкладке ``tab`` пустую таблицу результатов сканирования.

    Возвращает виджет ``ttk.Treeview`` с четырьмя столбцами. Значения
    в каждой строке идут в порядке ``ip``, ``port``, ``status``, ``service``.
    Для записи данных в этом порядке используется ``display_scan_results``.

    Начальная высота рассчитана на четыре видимые строки. Добавлять
    в таблицу можно и больше строк.
    """
    columns = ("ip", "port", "status", "service")
    table = ttk.Treeview(tab, columns=columns, show="headings", height=4)

    table.heading("ip", text="IP-адрес")
    table.heading("port", text="Порт")
    table.heading("status", text="Состояние")
    table.heading("service", text="Служба")

    table.pack(fill="x", pady=(0, 10))
    return table


def valid_ports(ports):
    """Проверяет строку ``ports`` со списком портов и диапазонов.

    Элементы разделяются запятыми. Каждый элемент задаёт один порт
    или диапазон с включёнными границами, например ``"53, 80, 8000-8010"``.
    Пробелы по краям чисел допускаются. Каждое число должно состоять
    из 1–5 десятичных цифр и находиться в пределах от 1 до 65535.
    Начало диапазона может совпадать с концом.

    Возвращает ``True``, если все элементы допустимы. Пустая строка,
    пропущенное число и обратный диапазон дают ``False``.
    Например, ``"80,"`` и ``"90-80"`` не пройдут проверку.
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


def create_scanner_tab(notebook):
    """Добавляет вкладку «Сканирование сети» в ``notebook`` (``ttk.Notebook``).

    Размещает поля для адреса узла, подсети и TCP-портов, кнопки управления,
    строку состояния, таблицу и журнал. Кнопка «Сканировать» проверяет ввод
    и показывает параметры. Само сканирование пока не подключено.

    Возвращает вкладку ``ttk.Frame``. Через её метод ``set_scan_active``
    можно переключать кнопки и менять статус, а через ``display_scan_results``
    выводить результаты. Очистка затрагивает таблицу и журнал, экспорт в CSV
    сохраняет только содержимое таблицы.
    """
    tab = ttk.Frame(notebook, padding=12)
    notebook.add(tab, text="Сканирование сети")
    fields = [
        ("host", "IP-адрес узла"), ("network", "Подсеть (например: 10.0.32.0/24)"),
        ("ports", "TCP-порты (например: 53, 80, 443)"),
    ]
    for name, label in fields:
        ttk.Label(tab, text=label).pack(anchor="w")  # w - типо west якорь
        ttk.Entry(tab, name=name).pack(fill="x", pady=(0, 10))

    def on_scan_click():
        """Проверяет параметры при нажатии кнопки «Сканировать».

        Убирает пробелы по краям значений и проверяет, указан ли адрес
        узла или подсеть. Можно заполнить оба поля. В этом случае каждый
        адрес проверяется отдельно. Допускаются IPv4 и IPv6. Для подсети нужен адрес
        самой сети, например ``10.0.32.0/24``. Поле портов можно оставить
        пустым, иначе его содержимое проверяет ``valid_ports``.

        При первой ошибке показывает подсказку и завершает обработку.
        Если все проверки пройдены, выводит введённые параметры в диалоге.
        Сетевые запросы при этом не отправляются.
        """
        host = tab.children["host"].get().strip()
        network = tab.children["network"].get().strip()
        ports = tab.children["ports"].get().strip()

        if not host and not network:
            show_error("Введите IP-адрес или подсеть")
            return
        if host:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                show_error("Проверь IP-адрес. Пример: 10.0.32.2")
                return

        if network:
            try:
                ipaddress.ip_network(network)
            except ValueError:
                show_error("Проверь адрес сети и маску. Пример: 10.0.32.0/24")
                return
        if ports and not valid_ports(ports):
            show_error("Введите порты от 1 до 65535")
            return
        messagebox.showinfo(
            "Параметры сканирования",
            f"IP: {host}\nПодсеть: {network}\nПорты: {ports}",
        )

    controls = ttk.Frame(tab)
    controls.pack(fill="x", pady=(0, 8))

    tab.start_button = ttk.Button(controls, text="Сканировать", command=on_scan_click)
    tab.start_button.pack(side="left")

    tab.stop_button = ttk.Button(controls, text="Остановить", state="disabled")
    tab.stop_button.pack(side="left", padx=8)
    status = ttk.Label(tab, text="Сканер не подключён. Доступна проверка ввода.")
    status.pack(anchor="w", pady=(0, 6))

    def set_scan_active(active):
        """Переключает кнопки и строку состояния на вкладке сканирования.

        При ``active=True`` блокирует повторный запуск, разрешает остановку
        и показывает «Идёт сканирование». При ``active=False`` снова разрешает
        запуск, блокирует остановку и показывает «Готово к сканированию».

        Вызов меняет только интерфейс. Таблица и журнал сохраняют содержимое.
        """
        if active:
            tab.start_button.config(state="disabled")
            tab.stop_button.config(state="normal")
            status.config(text="Идёт сканирование")
        else:
            tab.start_button.config(state="normal")
            tab.stop_button.config(state="disabled")
            status.config(text="Готово к сканированию")

    tab.set_scan_active = set_scan_active

    table = create_scan_table(tab)
    output = create_output_box(tab)

    def display_scan_results(results):
        """Заменяет содержимое таблицы и журнала результатами сканирования.

        Параметр ``results`` принимает словарь одного узла или последовательность
        таких словарей. Для каждого узла нужны адрес ``ip``, состояние ``status``
        и список ``open_ports``. Каждый порт задаётся словарём с номером ``port``,
        протоколом ``protocol`` и необязательным названием службы ``service``.

        В журнал попадает одна сводка на узел, а в таблицу — строка на каждый
        открытый порт. Номер и протокол отображаются вместе, например ``80/TCP``.
        Вместо неизвестной службы выводится прочерк. Для узла без открытых
        портов создаётся одна строка с прочерками в столбцах порта и службы.

        Перед выводом прежние данные удаляются. Вызов с пустым списком
        очищает и таблицу, и журнал.
        """
        if isinstance(results, dict):
            results = [results]

        clear_results(output)
        for row in table.get_children():
            table.delete(row)

        for host in results:
            ip = host["ip"]
            state = host["status"]
            ports = host["open_ports"]

            append_result(output, f"{ip} — {state}. Открытых портов: {len(ports)}")

            if not ports:
                table.insert("", "end", values=(ip, "—", state, "—"))
                continue

            for port in ports:
                number = f"{port['port']}/{port['protocol']}"
                service = port.get("service") or "—"
                table.insert("", "end", values=(ip, number, state, service))

    ttk.Button(
        controls,
        text="Очистить результаты",
        command=lambda: display_scan_results([]),
    ).pack(side="left")

    ttk.Button(
        controls,
        text="Сохранить CSV",
        command=lambda: export_results(table),
    ).pack(side="right")
    tab.display_scan_results = display_scan_results
    return tab


def create_analyzer_tab(notebook):
    """Добавляет вкладку анализа трафика в ``notebook`` (``ttk.Notebook``).

    Создаёт поле сетевого интерфейса, фильтры по протоколу и IP-адресу,
    кнопки управления, таблицу пакетов и строку статистики. При создании
    обе кнопки захвата отключены, а счётчик пакетов равен нулю.

    Возвращает вкладку ``ttk.Frame``. Метод ``get_packet_filters`` читает
    фильтры, ``set_capture_active`` меняет состояние элементов управления,
    ``display_packets`` добавляет пакеты, а ``update_statistics`` обновляет
    счётчики. Кнопка «Сохранить CSV» экспортирует строки таблицы.
    """
    tab = ttk.Frame(notebook, padding=12)
    notebook.add(tab, text="анализ трафика")
    ttk.Label(tab, text="Сетевой интерфейс").pack(anchor="w")

    ttk.Entry(tab, name="interface").pack(fill="x", pady=(0, 10))
    ttk.Label(tab, text="Фильтр по протоколу").pack(anchor="w")

    protocol = ttk.Combobox(
        tab,
        name="protocol",
        values=["Все", "TCP", "UDP", "ICMP"],
        state="readonly",
    )
    protocol.current(0)
    protocol.pack(anchor="w", pady=(0, 10))

    ttk.Label(tab, text="Фильтр по IP-адресу").pack(anchor="w")
    ip_filter = ttk.Entry(tab, name="ip_filter")
    ip_filter.pack(fill="x", pady=(0, 10))

    def get_packet_filters(event=None):
        """Читает фильтры по протоколу и IP-адресу и проверяет адрес.

        Функцию можно вызвать напрямую или нажать Enter в поле IP-адреса.
        Во втором случае Tkinter передаёт событие ``event``, которое функция
        не использует.

        Возвращает словарь с ключами ``protocol`` и ``ip_address``. Выбор «Все»
        и пустое поле адреса дают ``None`` в соответствующих полях словаря.
        Указанный адрес IPv4 или IPv6 возвращается строкой без крайних пробелов.

        Если адрес неверен, показывает ошибку, возвращает фокус в поле ввода
        и вместо словаря возвращает ``None``.
        """
        selected_protocol = protocol.get()
        if selected_protocol == "Все":
            selected_protocol = None

        ip_address = ip_filter.get().strip() or None
        if ip_address:
            try:
                ipaddress.ip_address(ip_address)
            except ValueError:
                show_error("Проверь IP-адрес. Пример: 10.0.32.2")
                ip_filter.focus_set()
                return None

        return {"protocol": selected_protocol, "ip_address": ip_address}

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

    status = ttk.Label(controls, text="Захват не подключён")
    status.pack(side="left")

    def set_capture_active(active):
        """Обновляет кнопки и статус на вкладке анализа трафика.

        При ``active=True`` блокирует запуск, разрешает остановку и показывает
        «Идёт захват». При ``active=False`` разрешает запуск, блокирует
        остановку и показывает «Готово к захвату».

        Функция отражает состояние захвата в интерфейсе. Запуск и остановку
        получения пакетов должен выполнять вызывающий код.
        """
        if active:
            tab.start_button.config(state="disabled")
            tab.stop_button.config(state="normal")
            status.config(text="Идёт захват")
        else:
            tab.start_button.config(state="normal")
            tab.stop_button.config(state="disabled")
            status.config(text="Готово к захвату")

    tab.set_capture_active = set_capture_active

    columns = ("time", "src", "dst", "protocol", "size")
    table = ttk.Treeview(tab, columns=columns, show="headings", height=5)

    table.heading("time", text="Время")
    table.heading("src", text="Отправитель")
    table.heading("dst", text="Получатель")
    table.heading("protocol", text="Протокол")
    table.heading("size", text="Размер, байт")

    for column in columns:
        table.column(column, width=140)

    table.pack(fill="both", expand=True, pady=(10, 0))

    def display_packets(packets):
        """Добавляет пакеты в конец таблицы в порядке их поступления.

        Параметр ``packets`` — последовательность словарей. Из каждого словаря
        берутся время ``time``, отправитель ``src``, получатель ``dst``,
        протокол ``protocol`` и размер в байтах ``size``. Все пять ключей обязательны.

        Ранее добавленные строки сохраняются. Пустая последовательность
        оставляет таблицу без изменений. Для обновления счётчиков нужно
        отдельно вызвать ``update_statistics``.
        """
        for packet in packets:
            values = (
                packet["time"],
                packet["src"],
                packet["dst"],
                packet["protocol"],
                packet["size"],
            )
            table.insert("", "end", values=values)

    tab.display_packets = display_packets
    label = ttk.Label(tab)
    label.pack(anchor="w")

    def update_statistics(statistics):
        """Показывает общее число пакетов и их количество по протоколам.

        Словарь ``statistics`` сопоставляет названия протоколов с количеством
        пакетов. Функция суммирует значения и выводит счётчики в порядке
        следования ключей. Например, для ``{"TCP": 3, "UDP": 2}`` общее
        число пакетов равно пяти.

        Каждый вызов полностью заменяет предыдущую сводку. Пустой словарь
        сбрасывает общее число пакетов до нуля и убирает разбивку по протоколам.
        """
        text = f"Всего пакетов: {sum(statistics.values())}"
        for protocol, count in statistics.items():
            text += f" | {protocol}: {count}"
        label.config(text=text)

    tab.update_statistics = update_statistics
    update_statistics({})
    ttk.Button(tab, text="Сохранить CSV", command=lambda: export_results(table)).pack(
        anchor="w",
    )
    return tab


def run_app():
    """Собирает интерфейс NetScope и запускает цикл событий Tkinter.

    Создаёт главное окно и размещает в нём контейнер ``ttk.Notebook``
    с вкладками сканирования сети и анализа трафика. Затем передаёт
    управление циклу ``mainloop``, который обрабатывает действия пользователя.

    Выполнение вызывающего кода продолжается после выхода из цикла,
    обычно при закрытии главного окна. Функция возвращает ``None``.
    """
    parser = argparse.ArgumentParser(description="NetScope")
    parser.add_argument(
        "--background",
        type=Path,
        metavar="PATH",
        help="Путь к фоновой картинке (по умолчанию background.png)",
    )
    args = parser.parse_args()
    window = create_main_window(args.background)
    notebook = ttk.Notebook(window)
    notebook.pack(fill="both", expand=True)
    create_scanner_tab(notebook)
    create_analyzer_tab(notebook)
    window.mainloop()


if __name__ == "__main__":
    run_app()
