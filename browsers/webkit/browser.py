"""GNOME Web's part of `metacomputer web` (lib/browser_tools.py calls these, passing itself as T and its Driver as d): a new
window at a URL for `web responsive --browser webkit`'s screenshots, closed again afterwards. Its page content isn't in
the accessibility tree the driver reads (WebKitGTK 6 on GTK 4), so it has no page() and no a11y().

Its windows open and close the way Firefox's do: they shared that code before it had a folder, so it waits past the
same titles and its messages call its windows Firefox windows, as they did (a later fix, never a refactor's)."""

APP = "epiphany"                                         # launch_app's name for it (manifest: guest.ubuntu.launch)
WAIT_PAST = ("Mozilla Firefox", "New Tab", "Blank page")     # as Firefox's (see above)
MESSAGES_SAY = "Firefox"                                 # as before (see above)


def start(T, d, url, width=1920, session=None):
    if not T.lab("sh", "--read-only", "-c", "command -v epiphany", check=False).strip():
        raise T.Fail("GNOME Web isn't in this VM: add webkit to BROWSERS in config/local.env and rebuild")
    return d.open_window(url, width, APP, [url], WAIT_PAST)


def shot(T, d, w, path):
    return d.window_png(w, path)


def close(T, d, w):
    return d.close_windows(w, MESSAGES_SAY, w.get("app") or "firefox")
