"""The browsers metacomputer drives in the VM: an explicit list, so adding one is its folder plus one reviewed line here.

Each browser is a folder browsers/<name>/ at the top of the repository (browsers/README.md says what one holds): its
manifest (manifest.json: its modes, the guards its windows get, its profiles, how it's launched and known in each guest
OS, its quirks, its docs, its owners; lib/browserkit/manifests.py), its code for `metacomputer web` where that differs
from another browser's (browser.py, which lib/browser_tools.py calls) and its page for contributors (README.md). A
browser's name is its folder and the word BROWSERS (config/defaults.env) and `metacomputer web --browser` know it by.

Their order here is the order of everything made from them: the hub's patterns, bounded mode's apps
(lib/driver_profiles.py), learn's apps (lib/learn_mine.py), `metacomputer web`'s choices after each command's default,
`metacomputer browser`'s words and docs/browsers.md. Firefox comes first, as it did in each of those lists before the
browsers had folders.

A browser's code is loaded from its folder under the private package name `mcomp_browsers` (mcomp_browsers.<name>.browser),
never by putting the repository on sys.path, where another installed package of the same name could stand in for it.
Works under any python3 (macOS's 3.9 included)."""
import importlib.util
import json
import os
import sys
import threading
import types

BROWSERS = (
    "firefox",
    "chrome",
    "webkit",
    "safari",
)

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "browsers")
PACKAGE = "mcomp_browsers"
_JSON = {}
_LOCK = threading.RLock()           # one thread loads a browser's code; another waits for it, never sees it half-made


def folder(name):
    """browsers/<name>, for a registered browser; KeyError otherwise."""
    if name not in BROWSERS:
        raise KeyError(name)
    return os.path.join(ROOT, name)


def has(name, part):
    """Whether the registered browser `name` brings browsers/<name>/<part> (a file: "browser.py", ...)."""
    return os.path.isfile(os.path.join(folder(name), part))


def data(name):
    """browsers/<name>/manifest.json, read once."""
    with _LOCK:
        if name not in _JSON:
            with open(os.path.join(folder(name), "manifest.json"), encoding="utf-8") as f:
                _JSON[name] = json.load(f)
        return _JSON[name]


def _package(name):
    if PACKAGE not in sys.modules:
        top = types.ModuleType(PACKAGE)
        top.__path__ = []
        sys.modules[PACKAGE] = top
    full = f"{PACKAGE}.{name}"
    mod = sys.modules.get(full)
    if mod is None:
        mod = types.ModuleType(full)
        mod.__path__ = [folder(name)]
        mod.__package__ = full
        sys.modules[full] = mod
    return mod


def module(name):
    """browsers/<name>/browser.py of a registered browser (KeyError for one that isn't registered, ImportError for one
    that brings no browser.py)."""
    folder(name)
    full = f"{PACKAGE}.{name}.browser"
    with _LOCK:
        mod = sys.modules.get(full)
        if mod is not None:
            return mod
        if not has(name, "browser.py"):
            raise ImportError(f"browsers/{name}/browser.py")
        _package(name)
        spec = importlib.util.spec_from_file_location(full, os.path.join(folder(name), "browser.py"))
        if spec is None:
            raise ImportError(f"browsers/{name}/browser.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[full] = mod
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            sys.modules.pop(full, None)
            raise
        return mod
