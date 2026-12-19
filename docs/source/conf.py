"""Настройки локальной HTML-справки NetScope."""

import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parent))
project = "NetScope"
language = "ru"
extensions = ["sphinx.ext.napoleon", "netscope_api"]
napoleon_use_ivar = True
add_module_names = False
toc_object_entries = False
highlight_language = "python"
exclude_patterns = ["_build", "__pycache__"]

html_theme_path = ["_themes"]
html_theme = "netscope"
html_title = "NetScope · Документация"
html_short_title = "NetScope"
html_show_search_summary = False
html_copy_source = False
html_show_sourcelink = False
html_show_copyright = False
html_search_language = "ru"
html_last_updated_fmt = None
html_permalinks_icon = "#"
