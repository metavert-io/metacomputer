"""Chrome's part of `metacomputer web` (lib/browser_tools.py calls these, passing itself as T and its Driver as d): a
Chrome of the driver's own on a throwaway profile (browser_prepare), read and driven through the driver's page tools.
Its window closes with its driver session, which the Driver ends when the run does."""
import base64
import os
import time

PROFILE = {"mode": "isolated_new"}          # the driver's throwaway profile (manifest: profiles.kinds)
TITLE_WORDS = "page title"                  # what `web compare` reports as its title
READS = "Chrome's page snapshot"            # what `web compare`'s names come from


def start(T, d, url, width=1920, session=None, profile=None):
    # A name of its own for every run: the hub keeps one driver connection, and Cua Driver keeps an
    # ended session's name ended for that connection's lifetime, so a fixed name works only once.
    session = f"{session}-{os.getpid()}-{len(d.sessions) + 1}-{int(time.time() * 1000) % 1000000}"
    r = d.call("browser_prepare", {"session": session, "allow_launch": True,
                                   "profile": profile or PROFILE})
    d.sessions.add(session)
    pid = (r.structured or {}).get("prepared_pid")
    w = d.wait_new_window(set(), pid=pid)
    d.frame(w, width)
    b = d.call("get_browser_state", {"pid": pid, "window_id": w["window_id"], "session": session}).structured
    tgt = {"target_id": b["target_id"], "tab_id": b["tabs"][0]["tab_id"], "session": session}
    w["target"] = tgt
    if url:
        d.call("browser_navigate", {**tgt, "url": url})
        wait_page(T, d, w)
    return w


def wait_page(T, d, w, timeout=25):
    end, last = time.time() + timeout, None
    while time.time() < end:
        tabs = d.bind(w).get("tabs") or [{}]
        cur = (tabs[0].get("url"), tabs[0].get("title"))
        if cur == last and cur[0] and cur[0] != "about:blank":
            return
        last = cur
        time.sleep(0.8)


def title(w, page):
    return page["title"]


def page(T, d, w):
    s = d.call("get_browser_state", {**w["target"], "snapshot_format": "semantic_v2"}).structured or {}
    items = []
    for r in (s.get("refs") or []) + (s.get("content_refs") or []):
        items.append({"role": (r.get("role") or "").lower(), "name": (r.get("name") or "").strip(),
                      "ref": r.get("ref"), "states": r.get("states") or {}})
    words = [i["name"] for i in items if i["role"] in ("statictext", "heading", "link", "button") and i["name"]]
    dom = d.call("get_browser_state", {**w["target"], "snapshot_format": "dom_refs_v1"}, ok=False).structured or {}
    pg = s.get("page") or {}
    return {"title": pg.get("title", ""), "url": pg.get("url", ""), "items": items, "text": " ".join(words),
            "outline": s.get("outline", ""), "dom": dom.get("refs") or []}


def shot(T, d, w, path):
    """The page's viewport (the driver's page screenshot), else the window."""
    r = d.call("get_browser_state", {**w["target"], "snapshot_format": "semantic_v2", "include_screenshot": True})
    if r.images:
        with open(path, "wb") as f:
            f.write(base64.b64decode(r.images[0]["data"]))
        return path
    return d.window_png(w, path)


def close(T, d, w):
    """Nothing to close here: its window closes with its driver session."""
    return None


def a11y(T, page):
    """`web a11y`'s findings in what page() read: its page snapshot, and its DOM's img elements."""
    findings = []
    for i in page["items"]:
        if i["role"] in T.INTERACTIVE and not i["name"] and i["role"] != "option":
            findings.append({"issue": f"unlabelled {i['role']}", "ref": i["ref"]})
        if i["role"] in ("image", "img") and not i["name"]:
            findings.append({"issue": "image without a text alternative", "ref": i["ref"]})
        if i["role"] == "link" and i["name"].lower() in T.VAGUE_LINKS:
            findings.append({"issue": f"vague link text \"{i['name']}\"", "ref": i["ref"]})
    for r in page["dom"]:
        if r.get("node") == "img" and "alt=" not in (r.get("label") or ""):
            findings.append({"issue": "img element without an alt attribute", "ref": r.get("ref")})
    return findings
