import argparse
import csv
import ctypes
import ipaddress
import sys
import tkinter as tk
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from datetime import datetime
from pathlib import Path
from queue import Empty, SimpleQueue
from tempfile import TemporaryDirectory
from threading import Event, Thread
from tkinter import filedialog, messagebox, ttk
from typing import TypedDict

from PIL import Image, ImageOps, ImageTk

from capture_adapter import CaptureSession
from scan_adapter import MAX_PORTS, parse_ports, scan_from_form


ScanTask = Callable[[dict[str, str], Event], list[dict]]


class TrafficPacket(TypedDict):
    """Данные одного пакета, которые анализатор передаёт интерфейсу.

    Attributes:
        time: Время получения пакета в виде объекта ``datetime`` или
            строки формата ``ДД.ММ.ГГГГ ЧЧ:ММ``.
        protocol: Название протокола, например ``TCP``.
        src: Адрес отправителя.
        dst: Адрес получателя.
        size: Размер пакета в байтах, целое число от нуля.
    """

    time: datetime | str
    protocol: str
    src: str
    dst: str
    size: int


class _ActivityTab(ttk.Frame):
    """Общие кнопки и строка состояния сканера и анализатора.

    Attributes:
        start_button: Запуск сканирования или захвата пакетов.
        stop_button: Остановка текущей операции.
        status_label: Текущее состояние вкладки.
        save_button: Сохранение строк таблицы в CSV.
        locked_controls: Виджеты, недоступные до завершения операции.
    """

    start_button: ttk.Button
    stop_button: ttk.Button
    status_label: ttk.Label
    save_button: ttk.Button
    locked_controls: tuple[ttk.Widget, ...] = ()


class _ScannerTab(_ActivityTab):
    """Вкладка сканера с таблицей портов и журналом по узлам.

    Attributes:
        set_scan_active: Переключает кнопки и статус сканирования.
        display_scan_results: Заменяет данные в таблице и журнале по
            результатам одного или нескольких узлов. Возвращает
            ``True``, если обновление прошло успешно.
        stop_event: Сигнал отмены или ``None``, если задачи нет.
        poll_id: Идентификатор отложенной проверки результата в Tk.
    """

    set_scan_active: Callable[[bool], None]
    display_scan_results: Callable[[dict | Iterable[dict]], bool]
    stop_event: Event | None = None
    poll_id: str | None = None

    def start_task(self, task: ScanTask, params: dict[str, str]) -> None:
        """Запускает одну задачу и оставляет обработку событий в Tk.

        Args:
            task: Функция, получающая параметры формы и сигнал отмены.
            params: Значения полей на момент запуска.

        Returns:
            None: Повторный запуск до завершения задачи игнорируется.
        """
        if self.stop_event is not None:
            return
        status = "Выполняется…"
        if task is _demo_results:
            status = "Выполняется… Демо без сети, 5 секунд."
        if not _set_activity(self, True, status, ""):
            return

        stop = Event()
        self.stop_event = stop
        replies = SimpleQueue()
        try:
            self.poll_id = self.after(40, self._poll, replies)
            worker = Thread(
                target=_run_task,
                args=(task, params.copy(), stop, replies),
                daemon=True,
            )
            worker.start()
        except (RuntimeError, OSError, tk.TclError) as error:
            self._cancel_poll()
            self.stop_event = None
            _set_activity(self, False, "", "Ошибка запуска")
            show_error(f"Не удалось запустить задачу. {error}")

    def request_stop(self) -> None:
        """Просит задачу завершиться и блокирует повторную остановку.

        Returns:
            None: Запуск станет доступен после ответа рабочего потока.
        """
        if self.stop_event is None or self.stop_event.is_set():
            return
        self.stop_event.set()
        try:
            self.stop_button.config(state="disabled")
            self.status_label.config(text="Останавливается…")
        except tk.TclError as error:
            show_error(str(error))

    def _poll(self, replies: SimpleQueue) -> None:
        """Проверяет ответ без ожидания и обновляет виджеты в потоке Tk.

        Args:
            replies: Очередь одной задачи с результатом или исключением.

        Returns:
            None: После отмены ответ отбрасывается, прежние строки
                остаются в таблице.
        """
        self.poll_id = None
        if self.stop_event is None:
            return
        try:
            result = replies.get_nowait()
        except Empty:
            try:
                self.poll_id = self.after(40, self._poll, replies)
            except tk.TclError as error:
                self.stop_event.set()
                self.stop_event = None
                _set_activity(self, False, "", "Ошибка")
                show_error(f"Не удалось получить ответ задачи. {error}")
            return

        if self.stop_event.is_set():
            status = "Остановлено"
        elif isinstance(result, Exception):
            status = "Ошибка"
            show_error(f"Ошибка выполнения задачи. {result}")
        elif self.display_scan_results(result):
            status = "Завершено" if result else "Доступных узлов не найдено"
        else:
            status = "Ошибка данных"
        # Во время показа ошибки пользователь мог закрыть окно.
        if self.stop_event is not None:
            self.stop_event = None
            _set_activity(self, False, "", status)

    def _cancel_poll(self) -> None:
        """Снимает отложенный вызов при закрытии или ошибке запуска.

        Returns:
            None: Повторный вызов безопасен.
        """
        if self.poll_id is not None:
            with suppress(tk.TclError):
                self.after_cancel(self.poll_id)
            self.poll_id = None

    def destroy(self) -> None:
        """Останавливает обновления перед уничтожением вкладки.

        Returns:
            None: Окно закрывается без ожидания рабочего потока.
        """
        if self.stop_event is not None:
            self.stop_event.set()
            self.stop_event = None
        self._cancel_poll()
        super().destroy()


class _AnalyzerTab(_ActivityTab):
    """Вкладка анализа трафика с фильтрами и счётчиками пакетов.

    Attributes:
        get_network_interface: Читает имя сетевого интерфейса.
            При ошибке чтения возвращает ``None``.
        get_packet_filters: Читает протокол и IP-адрес. При ошибке
            возвращает ``None``.
        set_capture_active: Переключает кнопки и статус захвата.
        display_packets: Добавляет пакеты в таблицу и учитывает их
            в статистике по протоколам.
        update_statistics: Заменяет текущие счётчики готовой сводкой.
        clear_packets: Очищает таблицу пакетов и сбрасывает счётчики.
        session: Текущий запуск анализатора или None.
        starting: Ожидание подтверждения запуска от Scapy.
        poll_id: Идентификатор следующего опроса очереди Tk.
        json_button: Кнопка сохранения пакетов в JSON.
    """

    get_network_interface: Callable[[], str | None]
    get_packet_filters: Callable[[], dict[str, str | None] | None]
    set_capture_active: Callable[[bool], None]
    display_packets: Callable[[TrafficPacket | Iterable[TrafficPacket]], None]
    update_statistics: Callable[[object], None]
    clear_packets: Callable[[], None]
    session: CaptureSession | None = None
    starting: bool = False
    poll_id: str | None = None
    json_button: ttk.Button

    def start_capture(self) -> None:
        """Проверяет поля и запускает анализатор в отдельном потоке.

        Returns:
            None: При неверном вводе захват не запускается.
        """
        if self.session is not None:
            return
        interface = self.get_network_interface()
        if interface is None:
            return
        filters = self.get_packet_filters()
        if filters is None or not _set_activity(self, True, "Запуск…", ""):
            return
        try:
            self.session = CaptureSession(interface, filters)
            self.starting = True
            self.session.start()
            self.poll_id = self.after(40, self._poll_capture)
        except (RuntimeError, OSError, tk.TclError) as error:
            self._finish_capture(error)

    def request_stop(self) -> None:
        """Запрашивает остановку, не блокируя цикл событий Tk.

        Returns:
            None: Повторное нажатие не запускает новую остановку.
        """
        if self.session is None or self.session.stop_requested.is_set():
            return
        self.session.stop_requested.set()
        try:
            self.stop_button.config(state="disabled")
            self.status_label.config(text="Останавливается…")
        except tk.TclError as error:
            show_error(str(error))

    def _poll_capture(self) -> None:
        """Переносит очередную группу записей в таблицу главного потока.

        Returns:
            None: После остановки дочитывает очередь и освобождает форму.
        """
        self.poll_id = None
        session = self.session
        if session is None:
            return
        try:
            finished = not session.is_alive()
            if session.ready.is_set():
                if self.starting:
                    self.starting = False
                    self.clear_packets()
                    if not session.stop_requested.is_set():
                        self.status_label.config(text="Идёт захват")
                packets = session.read_batch()
                if packets:
                    self.display_packets(packets)
                elif finished:
                    self._finish_capture(session.error)
                    return
            elif finished:
                self._finish_capture(session.error)
                return
            if self.session is session:
                self.poll_id = self.after(40, self._poll_capture)
        except tk.TclError as error:
            self._finish_capture(error)

    def _finish_capture(self, error: Exception | None) -> None:
        """Возвращает элементы управления в исходное состояние.

        Args:
            error: Причина сбоя или None при обычной остановке.

        Returns:
            None: Сведения об ошибке выводятся в главном потоке.
        """
        if self.session is not None:
            self.session.stop_requested.set()
            self.session = None
        self.starting = False
        status = "Ошибка захвата" if error else "Остановлено"
        _set_activity(self, False, "", status)
        if error is not None:
            reason = error.__cause__ or error
            show_error(f"Ошибка захвата трафика. {reason}")

    def destroy(self) -> None:
        """Останавливает сеанс и отменяет опрос при закрытии вкладки.

        Returns:
            None: Обработчики захвата больше не обращаются к окну.
        """
        if self.session is not None:
            self.session.stop_requested.set()
            self.session = None
        if self.poll_id is not None:
            with suppress(tk.TclError):
                self.after_cancel(self.poll_id)
            self.poll_id = None
        super().destroy()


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
    data: ttk.Treeview, filename=None, *, confirm_overwrite=False,
    packet_json=False,
):
    """Сохраняет таблицу в CSV или выгружает пакеты в JSON.

    В CSV попадают заголовки и все строки независимо от выделения.
    Разделитель — точка с запятой, кодировка — UTF-8 с BOM.
    В JSON сохраняются словари пакетов с числовым размером в байтах.

    Сначала данные записываются во временный файл. Если запись
    прервётся, предыдущая версия файла останется на месте.

    Args:
        data: Таблица для экспорта
        filename (str | Path | None): Путь к файлу, ``None`` для выбора
            в диалоге или пустая строка для отмены
        confirm_overwrite (bool): Запрашивать ли подтверждение замены
            файла, если путь передан явно.
        packet_json (bool): Передать строки таблицы модулю анализатора
            для сохранения в JSON вместо CSV.

    Returns:
        None: При отмене файл не создаётся. При ошибке вызывается
            ``show_error``.
    """
    try:
        extension = ".json" if packet_json else ".csv"
        if filename is None:
            filename = filedialog.asksaveasfilename(
                parent=data,
                defaultextension=extension,
                filetypes=[(extension[1:].upper(), "*" + extension)],
            )
            # Диалог сохранения сам спрашивает о замене файла.
            confirm_overwrite = False

        if not filename:
            return

        target = Path(filename)
        if packet_json and target.suffix.lower() != ".json":
            target = Path(str(target) + extension)
            confirm_overwrite = True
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
            temp_path = Path(folder) / ("results" + extension)
            columns = data["columns"]
            if packet_json:
                from analyzer import export_packets

                packets = []
                for row in data.get_children():
                    values = data.item(row, "values")
                    packet = dict(zip(columns, values, strict=True))
                    packet["size"] = int(packet["size"])
                    packets.append(packet)
                export_packets(packets, temp_path.as_posix())
            else:
                with open(
                    temp_path, "w", newline="", encoding="utf-8-sig"
                ) as stream:
                    writer = csv.writer(stream, delimiter=";")
                    writer.writerow(data.heading(c, "text") for c in columns)
                    for row in data.get_children():
                        writer.writerow(data.item(row, "values"))

            temp_path.replace(target)
    except (
        OSError, csv.Error, tk.TclError, ValueError, TypeError,
        ImportError, KeyError, RuntimeError,
    ) as error:
        show_error(str(error))


def _color_title_bar(event: tk.Event) -> None:
    """Подбирает цвет заголовка Windows при появлении окна.

    Args:
        event: Событие показа окна или одного из его виджетов.

    Returns:
        None: Если система не поддерживает настройку, остаётся
            стандартный заголовок.
    """
    window = event.widget.winfo_toplevel()
    if event.widget is not window:
        return

    # Windows принимает цвет в порядке BGR, а Tk хранит его как #RRGGBB.
    dark_mode = 20  # DWMWA_USE_IMMERSIVE_DARK_MODE
    caption_color = 35  # DWMWA_CAPTION_COLOR
    try:
        frame = ctypes.c_void_p(int(window.frame(), 0))
        rgb = bytes.fromhex(window["background"][1:])
        color = int.from_bytes(rgb, "little")
        for attribute, value in ((dark_mode, 1), (caption_color, color)):
            data = ctypes.c_uint32(value)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                frame, attribute, ctypes.byref(data), ctypes.sizeof(data)
            )
    except (AttributeError, OSError, ValueError, tk.TclError):
        return


def _apply_dark_theme(window: tk.Tk) -> None:
    """Задаёт цвета обеих вкладок, журнала и списка протоколов.

    Args:
        window: Главное окно до создания вкладок.

    Returns:
        None: Настройки применяются к виджетам этого приложения.

    Raises:
        tk.TclError: Не удалось настроить тему Tk.
    """
    background = "#0D1D38"
    field = "#152B49"
    surface = "#203B5D"
    border = "#375374"
    hover = "#2D5076"
    text = "#EDF5FF"
    muted = "#A4B9D2"
    accent = "#8DE8C1"
    selection = "#255E72"

    window.configure(background=background)
    if sys.platform == "win32":
        window.bind("<Map>", _color_title_bar, add="+")

    style = ttk.Style(window)
    # Тема clam позволяет менять цвета полей и кнопок в Windows.
    style.theme_use("clam")
    style.configure(
        ".", background=background, foreground=text, bordercolor=border,
        lightcolor=background, darkcolor=background, focuscolor=accent,
        selectbackground=selection, selectforeground=text,
    )
    style.map(
        ".", background=[("active", hover)], foreground=[("disabled", muted)],
        selectbackground=[("!focus", selection)],
    )
    style.configure("TNotebook", borderwidth=0)
    style.configure("TNotebook.Tab", padding=(16, 7), foreground=muted)
    style.map(
        "TNotebook.Tab", padding=[],
        background=[("selected", surface), ("active", hover), ("", field)],
        foreground=[("selected", accent), ("active", text)],
        lightcolor=[("selected", accent), ("", field)],
    )

    for name in ("TEntry", "TCombobox"):
        style.configure(
            name, padding=(6, 3), fieldbackground=field, background=surface,
            insertcolor=text, arrowcolor=text,
            lightcolor=field, darkcolor=field,
        )
        style.map(
            name, bordercolor=[("focus", accent)], lightcolor=[],
            fieldbackground=[("disabled", background), ("readonly", field)],
            background=[("active", hover)], foreground=[("disabled", muted)],
        )

    style.configure("TButton", width=0, padding=(6, 4), relief="flat")
    style.map(
        "TButton", bordercolor=[("focus", accent)],
        background=[("disabled", field), ("pressed", border),
                    ("active", hover), ("", surface)],
        lightcolor=[], darkcolor=[],
    )
    style.map(
        "Primary.TButton", foreground=[("disabled", muted), ("", background)],
        background=[("disabled", field), ("pressed", "#62CDA3"),
                    ("active", "#B1F7D8"), ("", accent)],
    )
    style.configure("Treeview", background=field, fieldbackground=field)
    style.map(
        "Treeview", background=[("selected", selection)],
        foreground=[("selected", text)], bordercolor=[("focus", accent)],
    )
    style.configure("Treeview.Heading", background=surface, relief="flat")

    # У журнала и выпадающего списка свои настройки вне ttk.
    for widget in ("Text", "Listbox"):
        window.option_add(f"*{widget}.background", field)
        window.option_add(f"*{widget}.foreground", text)
        window.option_add(f"*{widget}.selectBackground", selection)
        window.option_add(f"*{widget}.selectForeground", text)
        window.option_add(f"*{widget}.highlightBackground", border)
        window.option_add(f"*{widget}.highlightColor", accent)


def create_main_window(background=None):
    """Создаёт тёмное окно NetScope с масштабируемым фоном справа.

    При запуске видно правые 350 пикселей исходного фона. При изменении
    размеров окна пропорции рисунка сохраняются. Ссылка
    ``window.rebecca`` удерживает текущую картинку в памяти.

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
    _apply_dark_theme(window)
    start_width, start_height = 1170, 550
    start_panel_width = 350
    min_controls_width = 500
    window.geometry(f"{start_width}x{start_height}")

    if background is None:
        background = Path(__file__).with_name("background.png")
    path = Path(background)
    try:
        with Image.open(path) as image:
            original = image.copy()
    except (OSError, ValueError, Image.DecompressionBombError) as error:
        show_error(
            f"Не удалось загрузить изображение «{path.as_posix()}».\n"
            f"NetScope продолжит работу без фона.\n{error}",
        )
        return window

    picture = tk.Label(window, bg=window["bg"], bd=0, highlightthickness=0)
    picture.pack(side="right", fill="y")
    last_size = None

    def resize_background(event: tk.Event | None = None):
        """Подгоняет картинку под размер окна, сохраняя правый край.

        Args:
            event: Событие изменения геометрии окна. При первом показе
                используются стартовые размеры.

        Returns:
            None: При перемещении окна картинка не пересчитывается.
        """
        nonlocal last_size
        width, height = start_width, start_height
        if event is not None:
            if event.widget is not window:
                return
            width, height = event.width, event.height
            if width < 1 or height < 1:
                return

        scale = max(width / start_width, height / start_height)
        panel_width = round(start_panel_width * scale)
        panel_height = height
        # На узком экране оставляем место кнопкам обеих вкладок.
        if width - panel_width < min_controls_width:
            panel_width = max(1, width - min_controls_width)
            panel_height = min(
                height, round(panel_width * start_height / start_panel_width)
            )

        size = (panel_width, panel_height)
        if size == last_size:
            return

        # Tk может несколько раз прислать событие с тем же размером.
        last_size = size
        try:
            scaled = ImageOps.fit(
                original,
                size,
                method=Image.Resampling.LANCZOS,
                centering=(1.0, 0.5),
            )
            photo = ImageTk.PhotoImage(scaled, master=window)
            picture.configure(image=photo)
            setattr(window, "rebecca", photo)
        except (tk.TclError, ValueError, OSError) as resize_error:
            show_error(f"Не удалось изменить размер фона. {resize_error}")

    resize_background()
    window.bind("<Configure>", resize_background, add="+")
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
    output = tk.Text(
        tab, height=8, state="disabled", relief="flat", borderwidth=0,
        highlightthickness=1, padx=8, pady=5,
    )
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
) -> bool:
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
        bool: ``True`` при успешной записи. При ошибке Tk функция
            показывает сообщение и возвращает ``False``.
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
            return True

        old_log = output.get("1.0", "end-1c")
        clear_results(output)
        if messages:
            append_result(output, "\n".join(messages))
        if old_rows:
            table.delete(*old_rows)
        return True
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
        return False


def _run_task(
    task: ScanTask, params: dict[str, str], stop: Event, replies: SimpleQueue
) -> None:
    """Выполняет задачу без доступа к виджетам Tkinter.

    Args:
        task: Функция, которая возвращает готовый список результатов.
        params: Копия полей формы.
        stop: Сигнал отмены для этого запуска.
        replies: Очередь для передачи ответа в главное окно.

    Returns:
        None: Помещает в очередь результат или исключение.
    """
    try:
        result = [] if stop.is_set() else task(params, stop)
        if not isinstance(result, list):
            raise TypeError("Ожидался список результатов.")
    except Exception as error:
        # Окну нужна сама ошибка без стека вызовов рабочего потока.
        replies.put(error.with_traceback(None))
    else:
        replies.put(result)


def _demo_results(_params: dict[str, str], stop: Event) -> list[dict]:
    """Имитирует долгую операцию на примере без сетевых обращений.

    Args:
        _params: Параметры формы. Для демо используется готовый пример.
        stop: Прерывает ожидание по нажатию кнопки остановки.

    Returns:
        list[dict]: Один демонстрационный узел или пустой список при
            отмене.
    """
    if stop.wait(5):
        return []
    return [{
        "ip": "10.0.32.1",
        "status": "Демо",
        "open_ports": [
            {"port": 80, "protocol": "TCP", "service": "HTTP"},
        ],
    }]


def _set_activity(tab: _ActivityTab, active, running_text, ready_text) -> bool:
    """Переключает кнопки и обновляет строку состояния вкладки.

    Args:
        tab: Вкладка сканера или анализатора
        active (bool): При ``True`` доступна остановка, при ``False``
            доступен запуск
        running_text (str): Подпись во время работы
        ready_text (str): Подпись после остановки.

    Returns:
        bool: При успехе возвращает ``True``. При ошибке восстанавливает
            настройки, сообщает об ошибке и возвращает ``False``.
    """
    changed = []
    try:
        if not isinstance(active, bool):
            raise TypeError("Состояние должно быть True или False.")

        changes = [
            (widget, "state", "disabled" if active else "normal")
            for widget in (tab.start_button, *tab.locked_controls)
        ]
        if isinstance(tab, _AnalyzerTab):
            changes.append((
                tab.children["protocol"], "state",
                "disabled" if active else "readonly",
            ))
        changes.extend([
            (tab.stop_button, "state", "normal" if active else "disabled"),
            (tab.status_label, "text", running_text if active else ready_text),
        ])
        for widget, option, value in changes:
            previous = widget[option]
            widget.config(**{option: value})
            changed.append((widget, option, previous))
        return True
    except (TypeError, tk.TclError) as error:
        for widget, option, previous in reversed(changed):
            with suppress(tk.TclError):
                widget.config(**{option: previous})
        show_error(f"Не удалось изменить состояние вкладки. {error}")
        return False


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
        table.heading(key, text=title, anchor="w")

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
            включаются. Число разных портов ограничено MAX_PORTS.
    """
    try:
        return bool(parse_ports(ports))
    except ValueError:
        return False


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
    parse_ports(ports)


def create_scanner_tab(
    notebook, output_path=None, *, task: ScanTask | None = None
):
    """Создаёт форму сканирования, таблицу портов и журнал.

    Без подключённого модуля можно проверить ввод и отдельно запустить
    демо. В CSV попадает только таблица.

    Args:
        notebook (Notebook): Контейнер вкладок
        output_path (str | Path | None): Путь к CSV. При ``None`` файл
            выбирают во время сохранения.
        task: Фоновая функция. Принимает словарь строк ``host``,
            ``network``, ``ports`` и событие отмены. Возвращает список
            узлов для ``display_scan_results``. Виджеты доступны только
            в главном потоке.

    Returns:
        _ScannerTab: Вкладка с обработчиками ``set_scan_active`` и
            ``display_scan_results``.

    Raises:
        tk.TclError: Не удалось создать вкладку или её виджеты.
    """
    tab = _ScannerTab(notebook, padding=12)
    notebook.add(tab, text="Сканирование сети")
    fields = [
        ("host", "IP-адрес одного узла"),
        ("network", "Локальная подсеть (например, 10.0.32.0/24)"),
        ("ports", f"TCP-порты (до {MAX_PORTS}, например 53, 80, 443-445)"),
    ]
    entries: dict[str, ttk.Entry] = {}
    for name, label in fields:
        ttk.Label(tab, text=label).pack(anchor="w")
        entry = ttk.Entry(tab, name=name)
        entry.pack(fill="x", pady=(0, 6))
        entries[name] = entry

    def on_scan_click():
        """Проверяет поля и передаёт их значения фоновой задаче.

        Returns:
            None: Без подключённой задачи показывает параметры.
        """
        try:
            host = entries["host"].get().strip()
            network = entries["network"].get().strip()
            ports = entries["ports"].get().strip()
            _validate_scan_input(host, network, ports)
            if task is not None:
                params = {"host": host, "network": network, "ports": ports}
                tab.start_task(task, params)
                return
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
        style="Primary.TButton",
        command=on_scan_click,
    )
    tab.start_button.pack(side="left")

    tab.stop_button = ttk.Button(
        controls,
        text="Остановить",
        command=tab.request_stop,
        state="disabled",
    )
    tab.stop_button.pack(side="left", padx=6)

    status = "Без списка портов проверяется только доступность узлов."
    if task is None:
        status = "Сканер не подключён. Доступны проверка ввода и демо."
    tab.status_label = ttk.Label(tab, text=status)
    tab.status_label.pack(anchor="w", pady=(0, 6))

    def set_scan_active(active):
        """Отображает состояние сканера на вкладке.

        Args:
            active (bool): ``True`` во время сканирования, ``False``
                после остановки.

        Returns:
            None: Во время фоновой задачи её статус имеет приоритет.
        """
        if tab.stop_event is None:
            _set_activity(
                tab, active, "Идёт сканирование", "Готово к сканированию"
            )

    tab.set_scan_active = set_scan_active

    table = create_scan_table(tab)
    output = create_output_box(tab)

    def display_scan_results(results) -> bool:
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
                название службы ``service``. При ``ports_checked=False``
                проверялась только доступность узла. Пустой список
                узлов очищает таблицу и журнал.

        Returns:
            bool: Возвращает ``True`` после обновления. При ошибке
                сообщает причину, сохраняет предыдущие результаты
                и возвращает ``False``.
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

                summary = f"Открытых портов: {len(ports)}"
                if host.get("ports_checked") is False:
                    summary = "Порты не проверялись"
                messages.append(f"{ip} — {state}. {summary}")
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
                    port_label = f"{number}/{protocol.upper()}"
                    rows.append((ip, port_label, state, service))
        except KeyError as error:
            show_error(f"В результатах сканирования нет поля {error}.")
        except (OSError, RuntimeError) as error:
            show_error(f"Ошибка чтения результатов сканирования. {error}")
        except TypeError:
            show_error("Неверный формат результатов сканирования.")
        except ValueError as error:
            show_error(str(error))
        else:
            return _update_table(table, rows, output, messages)
        return False

    clear_button = ttk.Button(
        controls,
        text="Очистить",
        command=lambda: display_scan_results([]),
    )
    clear_button.pack(side="left")

    tab.save_button = ttk.Button(
        controls,
        text="Сохранить CSV",
        command=lambda: export_results(
            table, output_path, confirm_overwrite=True
        ),
    )
    tab.save_button.pack(side="right")
    tab.locked_controls = (*entries.values(), clear_button, tab.save_button)
    if task is None:
        demo = ttk.Button(
            controls,
            name="demo",
            text="Демо без сети",
            command=lambda: tab.start_task(_demo_results, {}),
        )
        demo.pack(side="left", padx=6)
        tab.locked_controls += (demo,)
    tab.display_scan_results = display_scan_results
    return tab


def _format_packet_time(value: datetime | str) -> str:
    """Приводит время пакета к общему формату таблицы и CSV.

    Args:
        value: Дата и время получения пакета, например
            ``"18.12.2026 09:05"`` или объект ``datetime``.

    Returns:
        str: Дата и время с точностью до минуты без округления.

    Raises:
        ValueError: Неверный тип, формат или несуществующая дата.
    """
    time_format = "%d.%m.%Y %H:%M"
    if isinstance(value, datetime):
        return value.strftime(time_format)

    if isinstance(value, str):
        try:
            parsed = datetime.strptime(value, time_format)
        except ValueError as error:
            raise ValueError(
                "Проверьте дату и время. Пример: 18.12.2026 09:05."
            ) from error
        if parsed.strftime(time_format) == value:
            return value

    raise ValueError("Ожидались дата и время в формате ДД.ММ.ГГГГ ЧЧ:ММ.")


def create_analyzer_tab(
    notebook, output_path=None, *, json_path=None, demo=False
):
    """Создаёт вкладку анализа трафика с фильтрами и таблицей пакетов.

    Перед каждым запуском проверяются интерфейс и фильтры. После
    успешного старта таблица и статистика собираются заново.

    Args:
        notebook (Notebook): Контейнер вкладок.
        output_path (str | Path | None): Путь к CSV. При ``None`` файл
            выбирают во время сохранения.
        json_path (str | Path | None): Путь к JSON или None для диалога.
        demo (bool): Отключает захват в режиме без сети.

    Returns:
        _AnalyzerTab: Вкладка с фильтрами, кнопками захвата, таблицей и
            статистикой.

    Raises:
        tk.TclError: Не удалось создать вкладку или её виджеты.
    """
    tab = _AnalyzerTab(notebook, padding=12)
    notebook.add(tab, text="Анализ трафика")

    def refresh_interfaces():
        """Загружает список адаптеров при раскрытии поля.

        Returns:
            None: Имя также можно ввести вручную.
        """
        try:
            from scapy.all import conf

            names = {dev.name for dev in conf.ifaces.values() if dev.name}
            interface_entry.config(values=sorted(names))
        except (ImportError, OSError, RuntimeError, tk.TclError) as error:
            show_error(f"Не удалось получить список адаптеров. {error}")

    ttk.Label(
        tab, text="Сетевой интерфейс (пусто — автоматический выбор)"
    ).pack(anchor="w")
    interface_entry = ttk.Combobox(
        tab, name="interface", postcommand=refresh_interfaces
    )
    interface_entry.pack(fill="x", pady=(0, 10))

    def get_network_interface() -> str | None:
        """Читает введённое имя сетевого интерфейса.

        Returns:
            str | None: Имя без пробелов по краям или пустая строка,
                если имя не задано. При ошибке чтения поля показывает
                сообщение и возвращает ``None``.
        """
        try:
            return interface_entry.get().strip()
        except tk.TclError as error:
            show_error(f"Не удалось прочитать сетевой интерфейс. {error}")
            return None

    tab.get_network_interface = get_network_interface

    ttk.Label(tab, text="Фильтр по протоколу").pack(anchor="w")
    protocol_filter = ttk.Combobox(
        tab,
        name="protocol",
        values=["Все", "TCP", "UDP", "ICMP", "DNS", "HTTP", "HTTPS",
                "ARP", "OTHER"],
        state="readonly",
    )
    protocol_filter.current(0)
    protocol_filter.pack(anchor="w", pady=(0, 10))

    ttk.Label(tab, text="Фильтр по IP-адресу").pack(anchor="w")
    ip_filter = ttk.Entry(tab, name="ip_filter")
    ip_filter.pack(fill="x", pady=(0, 10))

    def get_packet_filters(event: "tk.Event[ttk.Entry] | None" = None):
        """Читает протокол и проверяет IP-адрес в фильтре.

        Args:
            event: Событие нажатия Enter в поле адреса.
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
        style="Primary.TButton",
        command=tab.start_capture,
        state="disabled" if demo else "normal",
    )
    tab.start_button.pack(side="left")

    tab.stop_button = ttk.Button(
        controls,
        name="stop",
        text="Остановить",
        command=tab.request_stop,
        state="disabled",
    )
    tab.stop_button.pack(side="left", padx=10)

    status = "Демо без сети" if demo else "Новый запуск очистит таблицу"
    tab.status_label = ttk.Label(controls, text=status)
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
    view = ttk.Frame(tab)
    view.pack(fill="both", expand=True, pady=(10, 0))
    table = ttk.Treeview(tab, columns=tuple(titles), show="headings", height=5)
    for key, title in titles.items():
        table.heading(key, text=title, anchor="w")
        table.column(key, width=170 if key == "time" else 140)

    scroll = ttk.Scrollbar(view, command=table.yview)
    scroll.pack(side="right", fill="y")
    table.configure(yscrollcommand=scroll.set)
    table.pack(in_=view, fill="both", expand=True)

    counts: Counter[str] = Counter()

    def display_packets(
        packets: TrafficPacket | Iterable[TrafficPacket],
    ) -> None:
        """Добавляет пакеты и обновляет счётчики протоколов.

        Время в таблице и CSV отображается с точностью до минуты.
        Порядок ключей в словаре пакета не влияет на порядок столбцов.

        Args:
            packets: Один словарь ``TrafficPacket`` или группа таких
                словарей. Обязательные поля каждого пакета —
                ``time``, ``protocol``, ``src``, ``dst`` и ``size``.

        Returns:
            None: При сбое чтения или ошибке в одном пакете вся группа
                отклоняется. Таблица и счётчики остаются прежними.
        """
        if isinstance(packets, dict):
            packets = [packets]

        rows = []
        batch = []
        try:
            from analyzer import get_protocol_statistics

            if isinstance(packets, (str, bytes)):
                raise TypeError

            for packet in packets:
                if not isinstance(packet, dict):
                    raise ValueError("Ожидался словарь с данными пакета.")

                time = _format_packet_time(packet["time"])
                protocol = packet["protocol"]
                src = packet["src"]
                dst = packet["dst"]
                for field, value in (
                    ("protocol", protocol), ("src", src), ("dst", dst)
                ):
                    if not isinstance(value, str) or not value.strip():
                        raise ValueError(
                            f"Поле «{field}» должно быть непустой строкой."
                        )

                size = packet["size"]
                if (
                    not isinstance(size, int)
                    or isinstance(size, bool)
                    or size < 0
                ):
                    raise ValueError(
                        "Размер должен быть целым "
                        "неотрицательным числом байт."
                    )
                rows.append((time, src, dst, protocol, size))
                batch.append(packet)
            statistics = get_protocol_statistics(batch)
        except KeyError as error:
            show_error(f"В пакете №{len(rows) + 1} нет поля {error}.")
        except (ImportError, OSError, RuntimeError) as error:
            show_error(f"Не удалось прочитать пакеты. {error}")
        except TypeError:
            show_error("Ожидался пакет или последовательность пакетов.")
        except ValueError as error:
            show_error(f"Пакет №{len(rows) + 1}. {error}")
        else:
            if rows and _update_table(table, rows):
                counts.update(statistics)
                update_statistics(counts)

    tab.display_packets = display_packets

    stats_label = ttk.Label(tab, wraplength=680)
    stats_label.pack(anchor="w")

    def update_statistics(statistics: object) -> None:
        """Заменяет счётчики протоколов и пересчитывает общее число.

        Новые пакеты прибавляются к этой сводке. После вызова
        ``display_packets`` отдельно обновлять статистику не нужно.

        Args:
            statistics: Словарь вида ``{"TCP": 3, "UDP": 2}``. Имена
                протоколов должны быть непустыми строками, а счётчики —
                целыми числами от нуля. Логические значения недопустимы.

        Returns:
            None: Пустой словарь сбрасывает только счётчики. При ошибке
                прежняя сводка остаётся на экране.
        """
        nonlocal counts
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
            counts = Counter(statistics)
        except (TypeError, ValueError, tk.TclError) as error:
            show_error(str(error))

    tab.update_statistics = update_statistics
    update_statistics({})

    def clear_packets():
        """Начинает новый отсчёт без данных предыдущего захвата.

        Returns:
            None: Удаляет строки таблицы и сбрасывает статистику.
        """
        rows = table.get_children()
        if rows:
            table.delete(*rows)
        update_statistics({})

    tab.clear_packets = clear_packets
    exports = ttk.Frame(tab)
    exports.pack(anchor="w")
    tab.save_button = ttk.Button(
        exports,
        text="Сохранить CSV",
        command=lambda: export_results(
            table, output_path, confirm_overwrite=True
        ),
    )
    tab.save_button.pack(side="left")
    tab.json_button = ttk.Button(
        exports,
        text="Сохранить JSON",
        command=lambda: export_results(
            table, json_path, confirm_overwrite=True, packet_json=True
        ),
    )
    tab.json_button.pack(side="left", padx=8)
    tab.locked_controls = (
        interface_entry, ip_filter, tab.save_button, tab.json_button,
    )
    return tab


def run_app(*, task: ScanTask | None = scan_from_form):
    """Создаёт обе вкладки и запускает цикл событий Tkinter.

    Аргумент ``--background`` задаёт путь к фону. Путь из ``--output``
    используется на обеих вкладках при нажатии «Сохранить CSV».
    Аргумент ``--json-output`` задаёт отдельный путь для пакетов в JSON.
    Аргумент ``--demo`` отключает сетевые операции.

    Args:
        task: Фоновая функция вкладки сканера. По умолчанию вызывается
            модуль scanner. При None доступна демонстрация без сети.

    Returns:
        None: Управление возвращается после закрытия окна.

    Raises:
        SystemExit: Код 0 при выводе справки, 2 при ошибке в аргументах
            командной строки и 1 при сбое запуска Tk.
    """
    parser = argparse.ArgumentParser(description="NetScope")
    parser.add_argument(
        "--demo", action="store_true", help="Демонстрация без сети",
    )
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
    parser.add_argument(
        "--json-output", type=Path, metavar="JSON",
        help="Путь для кнопки «Сохранить JSON» на вкладке анализа",
    )
    args = parser.parse_args()
    try:
        window = create_main_window(args.background)
        notebook = ttk.Notebook(window)
        notebook.pack(fill="both", expand=True)
        create_scanner_tab(
            notebook, output_path=args.output, task=None if args.demo else task
        )
        create_analyzer_tab(
            notebook, output_path=args.output, json_path=args.json_output,
            demo=args.demo,
        )
        window.mainloop()
    except tk.TclError as error:
        parser.exit(1, f"Ошибка интерфейса NetScope: {error}\n")


if __name__ == "__main__":
    run_app()
