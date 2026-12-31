"""Message text on the wire. Ours is Markdown; other software reads and writes ``content`` as HTML."""

from __future__ import annotations

import re
from html import escape
from html.parser import HTMLParser

_URL = re.compile(r"https?://[^\s<>\"']+")
#: A channel tag in a direct message (see ``services/channels/shared_channels.py``).
_CHANNEL_TAG = re.compile(r"<#[A-Za-z0-9-]{1,64}@([A-Za-z0-9.:-]{1,255})>")
_BARE_CHANNEL_TAG = re.compile(r"<#([A-Za-z0-9-]{1,64})>")
_SOURCE_TYPES = ("text/markdown", "text/plain")


def address_channel_tags(text: str, host: str) -> str:
    """Channel text taken out of its server: its tags say which server they mean, or they would be read as another's."""
    return _BARE_CHANNEL_TAG.sub(rf"<#\1@{host}>", text)


def text_to_html(text: str) -> str:
    """Paragraphs, line breaks and links. Markdown is left as written: it reads well enough as it is.

    A channel tag means nothing to other software, so it says where the channel is. The tag itself is in the source.
    """
    text = _CHANNEL_TAG.sub(r"(a channel on \1)", text)

    def link(line: str) -> str:
        parts, end = [], 0
        for match in _URL.finditer(line):
            url = match.group().rstrip(".,;:!?)")
            parts.append(escape(line[end : match.start()]))
            parts.append(f'<a href="{escape(url)}">{escape(url)}</a>')
            end = match.start() + len(url)
        parts.append(escape(line[end:]))
        return "".join(parts)

    paragraphs = re.split(r"\n\s*\n", text.replace("\r\n", "\n").strip("\n"))
    return "".join(
        f"<p>{'<br>'.join(link(line) for line in paragraph.split(chr(10)))}</p>"
        for paragraph in paragraphs
        if paragraph
    )


class _Text(HTMLParser):
    """Keeps what a person would read, and drops every tag."""

    _BLOCKS = {"p", "div", "ul", "ol", "blockquote", "pre", "h1", "h2", "h3", "h4"}
    _HIDDEN = {"script", "style"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.hidden = 0
        self.link: tuple[str, str, int] | None = None  # href, class, where it began

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag in self._HIDDEN:
            self.hidden += 1
        elif tag == "br":
            self.parts.append("\n")
        elif tag == "li":
            self.parts.append("\n- ")
        elif tag in self._BLOCKS:
            self.parts.append("\n\n")
        elif tag == "img":  # custom emoji are pictures that stand for a word
            self.parts.append(attributes.get("alt") or "")
        elif tag == "a":
            self.link = (
                attributes.get("href") or "",
                attributes.get("class") or "",
                len(self.parts),
            )

    def handle_endtag(self, tag):
        if tag in self._HIDDEN:
            self.hidden = max(0, self.hidden - 1)
        elif tag in self._BLOCKS:
            self.parts.append("\n\n")
        elif tag == "a" and self.link:
            href, classes, start = self.link
            self.link = None
            shown = "".join(self.parts[start:]).strip()
            # A link whose words hide where it goes keeps the address. Mentions and hashtags are names, not links.
            if (
                href.startswith(("http://", "https://"))
                and not {"mention", "hashtag"} & set(classes.split())
                and shown.rstrip("…") not in href
            ):
                self.parts.append(f" ({href})")

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def html_to_text(content: str) -> str:
    parser = _Text()
    parser.feed(content)
    parser.close()
    return re.sub(r"\n{3,}", "\n\n", "".join(parser.parts)).strip()


def note_text(note: dict) -> str:
    """The text of a ``Note``: the sender's own source if they gave one, else its HTML as plain text."""
    source = note.get("source")
    if (
        isinstance(source, dict)
        and source.get("mediaType") in _SOURCE_TYPES
        and isinstance(source.get("content"), str)
    ):
        return source["content"]
    content = str(note.get("content") or "")
    # Pufferblow servers from before HTML was sent put the text itself in ``content``.
    if note.get("pufferblow:kind") == "dm" and not content.startswith("<p>"):
        return content
    return html_to_text(content)
