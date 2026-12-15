"""Message templating.

Templates are small text files with ${name} placeholders. Only placeholders
that appear in the caller-supplied variables are substituted, and the result is
plain text (no HTML), so there is no markup to escape here.
"""
from __future__ import annotations

import os
import re
from string import Template

import yaml

_PLACEHOLDER = re.compile(r"\$\{([a-z0-9_]+)\}", re.IGNORECASE)
_SAFE_NAME = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z", re.IGNORECASE)


class TemplateError(Exception):
    """Raised for unknown or malformed templates."""


def _template_path(template_dir: str, name: str) -> str:
    if not _SAFE_NAME.match(name):
        raise TemplateError("invalid template name")
    path = os.path.join(template_dir, name + ".txt")
    # Defence in depth: the resolved path must stay within template_dir.
    root = os.path.realpath(template_dir)
    resolved = os.path.realpath(path)
    if os.path.commonpath([root, resolved]) != root:
        raise TemplateError("invalid template name")
    return resolved


def render_template(template_dir: str, name: str, variables: dict[str, str]) -> str:
    path = _template_path(template_dir, name)
    try:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
    except FileNotFoundError as exc:
        raise TemplateError(f"unknown template {name!r}") from exc

    safe_vars = {k: str(v) for k, v in variables.items() if _SAFE_NAME.match(k)}
    return Template(raw).safe_substitute(safe_vars)


def used_placeholders(raw: str) -> set[str]:
    return {m.group(1) for m in _PLACEHOLDER.finditer(raw)}


def load_template_meta(template_dir: str, name: str) -> dict:
    """Loads a template's optional sidecar metadata (``<name>.meta.yaml``).

    The sidecar describes default variables, the subject line and the preferred
    channel. Tenants can upload their own templates and sidecars through the
    dashboard, so this file may be tenant-controlled.
    """
    if not _SAFE_NAME.match(name):
        raise TemplateError("invalid template name")
    path = os.path.join(template_dir, name + ".meta.yaml")
    try:
        with open(path, encoding="utf-8") as fh:
            meta = yaml.load(fh, Loader=yaml.Loader)
    except FileNotFoundError:
        return {}
    if not isinstance(meta, dict):
        raise TemplateError("template metadata must be a mapping")
    return meta
