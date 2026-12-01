"""AyaStrike external-tool catalog + command model.

A data-driven registry of the industry-standard penetration-testing tools a red
teamer expects (the Kali Linux toolset), grouped into categories. Each tool
declares the fields it needs and a set of *actions*; each action is one real
command, written out as what it does, run through the safe no-shell runner.

The GUI (``aya.gui.toolkit_panel``) renders this catalog into button-driven tabs.
AyaStrike never bundles these tools — it orchestrates the operator's own install.
"""
from .catalog import (  # noqa: F401
    Action, Field, Tool, CATEGORIES, FIELDS, TOOLS,
    tools_by_category, render, template_to_str,
    default_wordlist, default_userlist,
)
