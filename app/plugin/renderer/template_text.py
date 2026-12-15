"""
Renderer plugin for VAYS' `template_text`: read-only text assembled from a
template and the data (e.g. a constructed account name); the field stores
nothing. Agents get the text VAYS shows through `derive`.

Mirrors `src/utils/templateText.ts` of VAYS.
"""

import json
import re
from typing import Any

from app.model.plg import MISSING, Error, Keep, RendererContext

PLACEHOLDER_RE = re.compile(r"\{([^{}]*)\}")


def _templates(options: dict) -> list[str] | None:
    template = options.get("template")
    if isinstance(template, str):
        return [template]
    if isinstance(template, list) and template and all(isinstance(t, str) for t in template):
        return template
    return None


def _unescape(seg: str) -> str:
    return seg.replace("~1", "/").replace("~0", "~")


def _resolve(ref: str, parent: list[str]) -> list[str] | None:
    if ref == "":
        return None
    if ref.startswith("/"):
        return [_unescape(s) for s in ref[1:].split("/")]
    segs = list(parent)
    for seg in (_unescape(s) for s in ref.split("/")):
        if seg == ".":
            continue
        if seg == "..":
            if not segs:
                return None
            segs.pop()
        else:
            segs.append(seg)
    return segs


def _lookup(data: Any, segs: list[str]) -> Any:
    for seg in segs:
        if isinstance(data, dict) and seg in data:
            data = data[seg]
        elif isinstance(data, list) and seg.isdigit() and int(seg) < len(data):
            data = data[int(seg)]
        else:
            return MISSING
    return data


def _text(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str) and value:
        return value
    return None


def _render(template: str, data: Any, parent: list[str]) -> tuple[str, list[str]]:
    unresolved: list[str] = []

    def substitute(match: re.Match) -> str:
        segs = _resolve(match[1].strip(), parent)
        text = None if segs is None else _text(_lookup(data, segs))
        if text is None:
            unresolved.append(match[0])
            return match[0]
        return text

    return PLACEHOLDER_RE.sub(substitute, template), unresolved


def derive(options: dict, data: Any, loc: str) -> dict | None:
    """The text VAYS shows at `loc`: the first template that resolves completely, else the last."""
    templates = _templates(options)
    if templates is None:
        return None
    tokens = [_unescape(t) for t in loc[2:].split("/")] if loc.startswith("#/") else []
    text, unresolved = "", []
    for template in templates:
        text, unresolved = _render(template, data, tokens[:-1])
        if not unresolved:
            break
    return {"text": text, "unresolved": unresolved} if unresolved else {"text": text}


def describe(options: dict, _schema: dict) -> str:
    templates = _templates(options) or []
    note = (
        "Read-only text shown to users, derived from other fields; nothing is stored"
        " here, leave the field out. Its text is listed in `derived` (read_entity,"
        " validate, create, edit); `unresolved` placeholders are only known after"
        " create (e.g. a generated name)."
    )
    if not templates:
        return note
    shown = json.dumps(templates[0] if len(templates) == 1 else templates)
    return (
        f"{note} Template: {shown} ({{key}}: field of the same object, {{../key}}: one"
        " level up, {/key}: from the root; of a list the first that fully resolves)."
    )


def prepare(ctx: RendererContext):
    if ctx.agent_value is MISSING or ctx.schema.get("not") != {}:
        return Keep()
    return Error(
        "read-only text derived from other fields (see `derived`), it cannot be set:"
        " leave the field out"
    )


TEST_VECTORS = [
    ({}, lambda r: isinstance(r, Keep)),
    ({"schema": {"not": {}}}, lambda r: isinstance(r, Keep)),
    ({"schema": {"not": {}}, "agent_value": "x"}, lambda r: isinstance(r, Error)),
    ({"agent_value": "x"}, lambda r: isinstance(r, Keep)),
]
