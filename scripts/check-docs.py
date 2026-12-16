#!/usr/bin/env python3
"""Check the links of the built documentation site.

Every relative link and image in the book's HTML must point at a file that
exists, and every #fragment at an id in that file. Links into the rustdoc
output (api/) are checked for the file only. External links and site-absolute paths are not checked.

    python3 scripts/check-docs.py docs/book/book
"""
import html.parser
import os
import sys
from urllib.parse import unquote, urlsplit


class Page(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.ids = [], set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        for key in ("href", "src"):
            if a.get(key):
                self.links.append(a[key])


def parse(path, cache={}):
    if path not in cache:
        p = Page()
        with open(path, encoding="utf-8", errors="replace") as f:
            p.feed(f.read())
        cache[path] = p
    return cache[path]


def main(root):
    root = os.path.abspath(root)
    bad = []
    pages = 0
    for dirpath, dirnames, files in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        if rel == "api" or rel.startswith("api" + os.sep):
            dirnames[:] = []  # rustdoc checks its own links
            continue
        for name in files:
            if not name.endswith(".html"):
                continue
            pages += 1
            page = os.path.join(dirpath, name)
            for link in parse(page).links:
                u = urlsplit(link)
                if u.scheme or link.startswith("/") or link.startswith("mailto:"):
                    continue
                target = page if not u.path else os.path.normpath(os.path.join(dirpath, unquote(u.path)))
                if os.path.isdir(target):
                    target = os.path.join(target, "index.html")
                if not os.path.exists(target):
                    bad.append(f"{os.path.relpath(page, root)}: {link} (no such file)")
                    continue
                frag = unquote(u.fragment)
                in_api = os.path.relpath(target, root).startswith("api" + os.sep)
                if frag and target.endswith(".html") and not in_api and frag not in parse(target).ids:
                    bad.append(f"{os.path.relpath(page, root)}: {link} (no id '{frag}')")
    bad = sorted(set(bad))
    for b in bad:
        print(b)
    print(f"{pages} pages checked, {len(bad)} broken links")
    return 1 if bad or pages == 0 else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "docs/book/book"))
