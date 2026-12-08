"""XML helpers for FortiSIEM's ``/rest/cmdbDeviceInfo`` and ``/rest/query`` surfaces.

Those endpoints answer XML, not JSON. :func:`xml_to_dict` turns a response into
the same nested-dict shape that ``xmltodict.parse`` produces (``@attr`` keys,
``#text`` for mixed text, repeated tags as lists, empty elements as ``None``),
so callers written against that shape keep working without a runtime
``xmltodict`` dependency.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from .exceptions import FortiSIEMError

__all__ = ["xml_to_dict", "xml_error"]

# FortiSIEM occasionally emits a bare ampersand inside event text. A bare "&" is
# not well-formed XML, so escape any "&" that does not start an entity.
_BARE_AMP = re.compile(r"&(?!(?:[A-Za-z][A-Za-z0-9]*|#[0-9]+|#x[0-9A-Fa-f]+);)")


def xml_to_dict(text: str) -> dict:
    """Parse an XML document into an ``xmltodict``-shaped dict rooted at its tag."""
    try:
        root = ET.fromstring(_BARE_AMP.sub("&amp;", text).encode("utf-8"))
    except ET.ParseError as e:
        raise FortiSIEMError(f"FortiSIEM returned malformed XML: {e}: {text[:200]!r}") from e
    return {root.tag: _to_value(root)}


def _to_value(elem: ET.Element) -> object:
    attrs = {f"@{k}": v for k, v in elem.attrib.items()}
    text = (elem.text or "").strip()
    children = list(elem)
    if not children and not attrs:
        return text or None
    out: dict = dict(attrs)
    groups: dict[str, list] = {}
    for child in children:
        groups.setdefault(child.tag, []).append(_to_value(child))
    for tag, values in groups.items():
        out[tag] = values if len(values) > 1 else values[0]
    if text:
        out["#text"] = text
    return out


def xml_error(doc: dict) -> tuple[str | None, str | None]:
    """Return ``(code, description)`` of a FortiSIEM ``<response><error>`` block.

    ``code`` is ``None`` when the document carries no error element.
    """
    response = doc.get("response")
    if not isinstance(response, dict):
        return None, None
    error = response.get("error")
    if error is None and isinstance(response.get("result"), dict):
        error = response["result"].get("error")
    if not isinstance(error, dict):
        return None, None
    return error.get("@code"), error.get("description")
