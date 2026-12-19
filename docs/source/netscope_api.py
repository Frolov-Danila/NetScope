"""Строит объекты Python из исходного кода, не запуская модули приложения."""

import ast
import re
from pathlib import Path
from textwrap import indent

from sphinx.errors import ExtensionError
from sphinx.ext.napoleon.docstring import GoogleDocstring


MARKER = re.compile(r"^\.\. netscope:: (.+)$", re.MULTILINE)
DEFINITIONS = (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


def describe(app, node, kind):
    """Преобразует Google-докстринг объекта в поля Sphinx."""
    doc = ast.get_docstring(node) or ""
    # Убираем отступ переноса внутри описания одного результата.
    doc = re.sub(
        r"(?m)^Returns:\n((?: +[^\n]+\n?)+)",
        lambda m: "Returns:\n    " + " ".join(
            line.strip() for line in m[1].splitlines()
        ) + "\n",
        doc,
    )
    return str(GoogleDocstring(doc, config=app.config, what=kind))


def signature(node, name, method):
    """Сохраняет аннотации и имена констант из объявления функции."""
    args = node.args
    if method and args.args and args.args[0].arg in ("self", "cls"):
        args = ast.arguments(
            posonlyargs=args.posonlyargs,
            args=args.args[1:],
            vararg=args.vararg,
            kwonlyargs=args.kwonlyargs,
            kw_defaults=args.kw_defaults,
            kwarg=args.kwarg,
            defaults=args.defaults,
        )
    result = f"{name}({ast.unparse(args)})"
    if node.returns is not None:
        result += " -> " + ast.unparse(node.returns)
    return result


def definitions(node):
    """Находит объявления текущей области видимости, в том числе в with."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, DEFINITIONS):
            yield child
        else:
            yield from definitions(child)


def render(app, node, parent="", method=False, tests=False):
    """Включает также локальные обработчики, недоступные через импорт."""
    name = parent + node.name
    is_class = isinstance(node, ast.ClassDef)
    if is_class:
        kind = "class"
        declaration = name
    else:
        kind = "method" if method else "function"
        declaration = signature(node, name, method)
    doc = describe(app, node, kind)
    if not doc and tests:
        doc = CASES.get(node.name, "")
    parts = [f".. py:{kind}:: {declaration}", indent(doc, "   ")]
    for child in definitions(node):
        parts.append(render(app, child, name + ".", is_class, tests))
    return "\n\n".join(filter(None, parts))


def expand(app, docname, source):
    """Подставляет выбранные объекты одноимённого модуля в страницу."""
    if not MARKER.search(source[0]):
        return
    module = Path(docname).name
    path = Path(app.srcdir).parents[1] / (module + ".py")
    app.env.note_dependency(path)
    tree = ast.parse(path.read_text(encoding="utf-8-sig"))
    members = {n.name: n for n in definitions(tree)}

    def replace(match):
        """Разворачивает один раздел справочника или список тестов."""
        selection = match.group(1).strip()
        if selection == "module":
            return describe(app, tree, "module")
        if selection == "tests":
            sections = []
            for name, node in members.items():
                if isinstance(node, ast.ClassDef):
                    sections.append(name + "\n" + "-" * len(name))
                sections.append(render(app, node, tests=True))
            return "\n\n".join(sections)
        if selection == "counts":
            sizes = {
                n.target.id: len(n.value.keys) for n in tree.body
                if isinstance(n, ast.AnnAssign)
                and isinstance(n.target, ast.Name)
                and isinstance(n.value, ast.Dict)
            }
            return (
                f"Число записей для TCP — {sizes['TCP_PORTS']}, "
                f"для UDP — {sizes['UDP_PORTS']}."
            )
        return "\n\n".join(
            render(app, members.pop(name)) for name in selection.split()
        )

    source[0] = MARKER.sub(replace, source[0])
    if members and not module.startswith("test_") and not module.endswith(
        "_test"
    ):
        raise ExtensionError(f"{module} — пропущены объекты {list(members)}")


def setup(app):
    """Подключает обработчик до разбора reStructuredText."""
    app.connect("source-read", expand)
    return {"version": "1", "parallel_read_safe": True}


# Для тестов парсера и сканера, у которых нет собственных докстрингов.
CASES = {
    "_run_parser": (
        "Создаёт временный модуль из тестового CSV и загружает его."
    ),
    "_mock_socket": "Подменяет сокет при проверке локального адреса.",
    "_tcp_socket": "Имитирует результат TCP-соединения.",
    "_socket_context": "Готовит подмену сокета для контекстного менеджера.",
    "setUp": "Подготавливает тестовый справочник служб.",
    "test_returns_ipv4_address": "Возвращается локальный адрес IPv4.",
    "test_returns_ipv6_address": "Возвращается локальный адрес IPv6.",
    "test_returns_none_on_oserror": (
        "При ошибке сокета результат равен ``None``."
    ),
    "test_dotted_mask": "Маска из четырёх октетов задаёт нужную сеть.",
    "test_prefix_mask_as_int": "Длина префикса принимается как число.",
    "test_prefix_mask_with_slash": "Префикс можно передать со знаком ``/``.",
    "test_ipv6_network": "Диапазон адресов строится и для IPv6.",
    "test_uses_local_ip_when_not_given": (
        "Без адреса используется локальный IP."
    ),
    "test_raises_when_local_ip_unknown": (
        "Неизвестный локальный IP вызывает исключение."
    ),
    "test_raises_on_invalid_ip": "Некорректный адрес отклоняется.",
    "test_ping_success_returns_true": "Успешного ответа ping достаточно.",
    "test_ping_failure_falls_back_to_tcp_success": (
        "После неудачного ping учитывается успешное TCP-соединение."
    ),
    "test_tcp_refused_code_returns_true": (
        "Отказ в соединении подтверждает доступность узла."
    ),
    "test_all_checks_fail_returns_false": (
        "Узел без отклика помечается как недоступный."
    ),
    "test_ping_subprocess_error_is_ignored": (
        "Ошибка запуска ping не прерывает проверку."
    ),
    "test_returns_sorted_active_hosts": (
        "Доступные узлы упорядочены по адресу."
    ),
    "test_no_active_hosts_returns_empty": (
        "При отсутствии узлов возвращается пустой список."
    ),
    "test_max_hosts_limits_scan": (
        "Число проверок ограничено параметром ``max_hosts``."
    ),
    "test_zero_max_hosts_returns_empty": (
        "Нулевой лимит даёт пустой результат."
    ),
    "test_ipv4_family": "Для IPv4 выбирается семейство ``AF_INET``.",
    "test_ipv6_family": "Для IPv6 выбирается семейство ``AF_INET6``.",
    "test_open_port_returns_true": "Открытый порт распознаётся.",
    "test_closed_port_returns_false": "Закрытый порт не считается открытым.",
    "test_oserror_returns_false": (
        "Ошибка сокета даёт отрицательный результат."
    ),
    "test_filters_and_sorts_open_ports": (
        "Остаются только открытые порты в порядке возрастания."
    ),
    "test_accepts_ports_database_dict": (
        "Допускается словарь служб по протоколам."
    ),
    "test_empty_list_returns_empty": "Без портов список результатов пуст.",
    "test_empty_database_returns_empty": "Пустая база даёт пустой список.",
    "test_name_from_requested_protocol": (
        "Имя берётся из раздела выбранного протокола."
    ),
    "test_name_from_other_protocol": (
        "При отсутствии записи проверяется другой протокол."
    ),
    "test_fallback_to_socket_database": (
        "Используется системный справочник служб."
    ),
    "test_unknown_when_socket_raises": (
        "Ошибка системного справочника даёт значение ``unknown``."
    ),
    "test_builds_details_dict": (
        "Словарь узла содержит данные об открытых портах."
    ),
    "test_no_open_ports": (
        "Узел без открытых портов сохраняется в результатах."
    ),
    "test_returns_sorted_hosts": "Итоговые записи отсортированы по IP-адресу.",
    "test_returns_empty_when_network_unknown": (
        "Без диапазона сети возвращается пустой список."
    ),
    "test_returns_empty_when_no_active_hosts": (
        "При отсутствии активных узлов ответ пуст."
    ),
    "test_single_port": (
        "Одно число преобразуется в список из одного элемента."
    ),
    "test_boundary_zero": "Номер 0 допустим в реестре.",
    "test_boundary_max": "Проверяется верхняя граница 65535.",
    "test_port_out_of_range": (
        "Номер за пределами допустимых значений отбрасывается."
    ),
    "test_range": "Обе границы входят в диапазон.",
    "test_range_single_value": "Равные границы обозначают один порт.",
    "test_range_zero": "Поддерживается диапазон с нулевой границей.",
    "test_reversed_range": "Обратный диапазон отбрасывается.",
    "test_range_out_of_range": "Проверяются границы всего диапазона.",
    "test_non_numeric": "Текст без номера не даёт портов.",
    "test_empty_string": "Пустая строка даёт пустой список.",
    "test_empty_mapping": "Пустой словарь форматируется корректно.",
    "test_single_entry": "Проверяется запись одной службы.",
    "test_literal_is_valid_and_complete": (
        "Из Python-литерала восстанавливается исходный словарь."
    ),
    "test_parses_tcp_entries": "Записи TCP попадают в свой справочник.",
    "test_expands_port_ranges": "Диапазон раскладывается на отдельные номера.",
    "test_parses_udp_entries": "Записи UDP попадают в свой справочник.",
    "test_skips_non_tcp_udp_protocols": "Другие протоколы пропускаются.",
    "test_skips_invalid_port_and_empty_service": (
        "Некорректный порт и пустое имя службы отбрасываются."
    ),
    "test_trims_iana_assigned_note": (
        "Из описания убирается служебная пометка IANA."
    ),
    "test_merges_extra_ports": "Учитываются дополнительные записи проекта.",
    "test_ports_db_structure": "Общая база содержит разделы TCP и UDP.",
}
