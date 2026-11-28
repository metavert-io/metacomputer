"""Firefox's part of `metacomputer web` (lib/browser_tools.py calls these, passing itself as T and its Driver as d): a new
window of the VM's own Firefox (launch_app), read through the accessibility tree, closed again afterwards."""

APP = "firefox"                                         # launch_app's name for it (manifest: guest.ubuntu.launch)
LABEL = "Firefox"
WAIT_PAST = ("Mozilla Firefox", "New Tab", "Blank page")    # a window's titles before its page has one
TITLE_WORDS = "window title"                            # what `web compare` reports as its title
READS = "the accessibility tree (Firefox)"              # what `web compare`'s names come from


def start(T, d, url, width=1920, session=None):
    """Firefox in a new window at url; closed with close()."""
    return d.open_window(url, width, APP, ["--new-window", url], WAIT_PAST)


def title(w, page):
    return w.get("title")


def shot(T, d, w, path):
    return d.window_png(w, path)


def close(T, d, w):
    """Close the windows this run opened (other Firefox windows stay)."""
    return d.close_windows(w, LABEL, w.get("app") or APP)


def page(T, d, w):
    r = d.call("get_window_state", {"pid": w["pid"], "window_id": w["window_id"], "include_screenshot": False,
                                    "tree_format": "elements", "max_elements": 3000, "timeout_ms": 5000})
    els = (r.structured or {}).get("elements", [])

    def idx(e):
        tok = e.get("element_token") or ""
        return int(tok.rsplit(":", 1)[1]) if ":" in tok else e.get("element_index")
    by = {idx(e): e for e in els}

    def under(e, root):
        seen, p = 0, e.get("parent_index")
        while p is not None and seen < 64:
            if p == root:
                return True
            p, seen = (by.get(p) or {}).get("parent_index"), seen + 1
        return False
    # A read returns every window of the Firefox process; use this window's frame.
    title_ = (w.get("title") or "").strip()
    frame = next((e for e in els if e.get("role") == "frame" and (e.get("label") or "").strip() == title_), None)
    doc = next((e for e in els if e.get("role") == "document web" and (frame is None or under(e, idx(frame)))), None)
    if not doc:
        return {"title": title_, "items": [], "text": ""}
    root = idx(doc)

    def inside(e):
        return under(e, root)
    items, words = [], []
    for e in els:
        if e is doc or not inside(e):
            continue
        role = T.ATSPI_ROLE.get(e.get("role", ""), e.get("role", ""))
        name = (e.get("label") or "").replace("￼", "").strip()
        if role == "button" and " Browse…" in name:
            name = name.split(" Browse…", 1)[0]  # Firefox names file inputs "<label> Browse… <state>"
        items.append({"role": role, "name": name, "ref": e.get("element_token")})
        if role in ("text", "heading", "link", "listitem", "label", "static", "button") and name:
            words.append(name)
    return {"title": (doc.get("label") or "").strip(), "items": items, "text": " ".join(words)}


def a11y(T, page):
    """`web a11y`'s findings in what page() read."""
    findings = []
    for i in page["items"]:
        if i["role"] in T.INTERACTIVE and not i["name"]:
            findings.append({"issue": f"unlabelled {i['role']}", "ref": i["ref"]})
        if i["role"] == "image" and not i["name"]:
            findings.append({"issue": "image without a text alternative", "ref": i["ref"]})
        if i["role"] == "link" and i["name"].lower() in T.VAGUE_LINKS:
            findings.append({"issue": f"vague link text \"{i['name']}\"", "ref": i["ref"]})
    return findings
