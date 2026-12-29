"""Parse the TypeScript interfaces in docs/CONTRACT.md into {name: {field: optional}}.

Only top-level fields are read; nested object types are compared by name elsewhere if they
have their own interface. `extends` is followed.
"""

from __future__ import annotations

import re
from pathlib import Path

CONTRACT = Path(__file__).resolve().parents[2] / "docs" / "CONTRACT.md"
HEAD = re.compile(r"interface\s+(\w+)(?:<[^>]*>)?(?:\s+extends\s+([\w, ]+))?\s*\{")
FIELD = re.compile(r"^\s*(\w+)(\?)?\s*:")


def _ts_blocks(text: str) -> str:
    return "\n".join(re.findall(r"```ts\n(.*?)```", text, flags=re.S))


def _strip_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def _split_top(body: str) -> list[str]:
    parts, depth, cur = [], 0, []
    for ch in body:
        if ch in "{([<":
            depth += 1
        elif ch in "})]>":
            depth -= 1
        if depth == 0 and ch in ";\n":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p for p in (x.strip() for x in parts) if p]


def interfaces(path: Path = CONTRACT) -> dict[str, dict[str, bool]]:
    src = _strip_comments(_ts_blocks(path.read_text()))
    raw: dict[str, tuple[dict[str, bool], list[str]]] = {}
    for m in HEAD.finditer(src):
        i, depth = m.end(), 1
        j = i
        while depth:
            depth += {"{": 1, "}": -1}.get(src[j], 0)
            j += 1
        fields: dict[str, bool] = {}
        for part in _split_top(src[i : j - 1]):
            f = FIELD.match(part)
            if f:
                fields[f.group(1)] = bool(f.group(2))
        bases = [b.strip() for b in (m.group(2) or "").split(",") if b.strip()]
        raw[m.group(1)] = (fields, bases)

    def resolve(name: str) -> dict[str, bool]:
        fields, bases = raw[name]
        out: dict[str, bool] = {}
        for b in bases:
            if b in raw:
                out.update(resolve(b))
        out.update(fields)
        return out

    return {n: resolve(n) for n in raw}
