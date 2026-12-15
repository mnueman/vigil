import os

import pytest

from app.templating import TemplateError, render_template, used_placeholders


def write_template(tmp_path, name, content):
    path = tmp_path / f"{name}.txt"
    path.write_text(content, encoding="utf-8")
    return str(tmp_path)


def test_render_substitutes_known_vars(tmp_path):
    d = write_template(tmp_path, "welcome", "Hi ${name}, your code is ${code}.")
    out = render_template(d, "welcome", {"name": "Ada", "code": "1234"})
    assert out == "Hi Ada, your code is 1234."


def test_render_leaves_unknown_placeholder(tmp_path):
    d = write_template(tmp_path, "welcome", "Hi ${name}, ${missing}.")
    out = render_template(d, "welcome", {"name": "Ada"})
    assert out == "Hi Ada, ${missing}."


def test_render_rejects_bad_name(tmp_path):
    d = write_template(tmp_path, "welcome", "x")
    with pytest.raises(TemplateError):
        render_template(d, "../secrets", {})


def test_render_unknown_template(tmp_path):
    d = str(tmp_path)
    with pytest.raises(TemplateError):
        render_template(d, "nope", {})


def test_used_placeholders():
    assert used_placeholders("a ${x} b ${y_2}") == {"x", "y_2"}
