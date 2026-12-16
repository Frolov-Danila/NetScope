import csv
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from pathlib import Path
import ipaddress


def show_error(message):
    """Показывает сообщение об ошибке в отдельном окне."""
    messagebox.showerror("Ошибка", message)


def export_results(data, filename=None):
    """Сохраняет заголовки и содержимое таблицы в CSV-файл."""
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


def create_main_window():
    """Создаёт и возвращает главное окно приложения NetScope."""
    window = tk.Tk()
    window.title("NetScope")
    window.geometry("1170x550")

    panel = tk.Frame(window, width=350, bg="#101e39")
    panel.pack(side="right", fill="y")

    path = Path(__file__).with_name("background.png")
    window.rebecca = tk.PhotoImage(file=str(path))
    picture = tk.Label(panel, image=window.rebecca, bd=0)
    picture.place(relx=1, rely=0.5, anchor="e")
    return window


def create_output_box(tab):
    """Создаёт и возвращает поле для вывода сообщений."""
    ttk.Label(tab, text="Результаты").pack(anchor="w")
    output = tk.Text(tab, height=8, state="disabled")
    output.pack(fill="both", expand=True)
    return output


def append_result(output, message):
    """Добавляет сообщение в конец поля результатов."""
    output.configure(state="normal")
    output.insert("end", message + "\n")
    output.see("end")
    output.configure(state="disabled")


def clear_results(output):
    """Очищает текстовое поле результатов."""
    output.configure(state="normal")
    output.delete("1.0", "end")
    output.configure(state="disabled")


def create_scan_table(tab):
    """Создаёт и возвращает таблицу результатов сканирования."""
    columns = ("ip", "port", "status", "service")
    table = ttk.Treeview(tab, columns=columns, show="headings", height=4)

    table.heading("ip", text="IP-адрес")
    table.heading("port", text="Порт")
    table.heading("status", text="Состояние")
    table.heading("service", text="Служба")

    table.pack(fill="x", pady=(0, 10))
    return table


def valid_ports(ports):
    """Проверяет правильность введённых портов и диапазонов.

    Принимает строку с номерами портов через запятую.
    Возвращает True, если все значения допустимы.
    В противном случае возвращает False.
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
    """Создаёт и возвращает вкладку сканирования сети."""
    tab = ttk.Frame(notebook, padding=12)
    notebook.add(tab, text="Сканирование сети")
    fields = [("host", "IP-адрес узла"), ("network", "Подсеть (например: 10.0.32.0/24)"),
              ("ports", "TCP-порты (например: 53, 80, 443)"), ]
    for name, label in fields:
        ttk.Label(tab, text=label).pack(anchor="w")  # w - типо west якорь
        ttk.Entry(tab, name=name).pack(fill="x", pady=(0, 10))

    def on_scan_click():
        """Проверяет введённые параметры и показывает их или сообщение об ошибке."""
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
            f"IP: {host}\nПодсеть: {network}\nПорты: {ports}"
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
        """Обновляет состояние кнопок сканирования и текст статуса."""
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
        """Выводит устройства и их открытые порты."""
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
    """Создаёт и возвращает вкладку анализа трафика."""
    tab = ttk.Frame(notebook, padding=12)
    notebook.add(tab, text="анализ трафика")
    ttk.Label(tab, text="Сетевой интерфейс").pack(anchor="w")

    ttk.Entry(tab, name="interface").pack(fill="x", pady=(0, 10))
    ttk.Label(tab, text="Фильтр по протоколу").pack(anchor="w")

    protocol = ttk.Combobox(tab, name="protocol", values=["Все", "TCP", "UDP", "ICMP"], state="readonly")
    protocol.current(0)
    protocol.pack(anchor="w", pady=(0, 10))

    ttk.Label(tab, text="Фильтр по IP-адресу").pack(anchor="w")
    ip_filter = ttk.Entry(tab, name="ip_filter")
    ip_filter.pack(fill="x", pady=(0, 10))

    def get_packet_filters(event=None):
        """Возвращает выбранные фильтры или None при неверном IP-адресе."""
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

    tab.start_button = ttk.Button(controls, name="start", text="Начать захват", state="disabled")
    tab.start_button.pack(side="left")

    tab.stop_button = ttk.Button(controls, name="stop", text="Остановить", state="disabled")
    tab.stop_button.pack(side="left", padx=10)

    status = ttk.Label(controls, text="Захват не подключён")
    status.pack(side="left")

    def set_capture_active(active):
        """Обновляет состояние кнопок захвата пакетов и текст статуса."""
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
        """Добавляет сведения о пакетах в таблицу."""
        for packet in packets:
            values = (
                packet["time"],
                packet["src"],
                packet["dst"],
                packet["protocol"],
                packet["size"],)
            table.insert("", "end", values=values)

    tab.display_packets = display_packets
    label = ttk.Label(tab)
    label.pack(anchor="w")

    def update_statistics(statistics):
        """Обновляет статистику пакетов по протоколам."""
        text = f"Всего пакетов: {sum(statistics.values())}"
        for protocol, count in statistics.items():
            text += f" | {protocol}: {count}"
        label.config(text=text)

    tab.update_statistics = update_statistics
    update_statistics({})
    ttk.Button(tab, text="Сохранить CSV", command=lambda: export_results(table)).pack(anchor="w")
    return tab


def run_app():
    """Создаёт окно приложения и запускает обработку событий."""
    window = create_main_window()
    notebook = ttk.Notebook(window)
    notebook.pack(fill="both", expand=True)
    create_scanner_tab(notebook)
    create_analyzer_tab(notebook)
    window.mainloop()


if __name__ == "__main__":
    run_app()
