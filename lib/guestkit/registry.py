"""The guest operating systems metacomputer sets computers up with: an explicit list, so adding one is its folder plus
one reviewed line here.

Each name is a folder guests/<name>/ at the top of the repository (guests/README.md says what one holds): its manifest
(manifest.json: its words, its accounts, what the build checks, the paths of its parts, what it provides;
lib/guestkit/manifests.py), what goes into a computer (provision/, and remote/ for a computer elsewhere), and the
hooks it brings (build.sh, guest.py, guest_inspect.py: each optional). Their order here is the order they're listed in
(docs/guests.md).

A guest's modules are loaded from its folder under the private package name `mcomp_guests` (mcomp_guests.<name>.<part>),
never by putting the repository on sys.path, where another installed package of the same name could stand in for
them. Works under any python3 (macOS's 3.9 included)."""
import importlib.util
import json
import os
import re
import sys
import threading
import types

GUESTS = (
    "ubuntu",
    "macos",
)
# The guest a computer runs when its settings don't name one (GUEST): this checkout's main VM, your own server and
# every provider's computers are this one's. Named here, never by its place in GUESTS, whose order only orders listings.
DEFAULT = "ubuntu"
SETTING = "GUEST"           # the setting that names a computer's guest (config/vms/NAME.env, written by vm create --os)
ENV = "MCOMP_GUEST"         # the same, in the environment of the programs a command starts (scripts/lib.sh export_options)

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "guests")
PACKAGE = "mcomp_guests"
NAME = re.compile(r"[a-z][a-z0-9]{0,30}")          # a guest's name: its folder, a Python and shell identifier as it is
PART = re.compile(r"[a-z][a-z0-9_]{0,40}")
_JSON = {}
_LOCK = threading.RLock()           # one thread loads a module; another waits for it, never sees it half-made


def folder(name):
    """guests/<name>, for a registered guest; KeyError otherwise."""
    if name not in GUESTS:
        raise KeyError(name)
    return os.path.join(ROOT, name)


def path(name, *parts):
    """A file or folder of a registered guest's: guests/<name>/<parts...>."""
    return os.path.join(folder(name), *parts)


def has(name, part):
    """Whether the registered guest `name` brings guests/<name>/<part> (a file: "build.sh", "guest.py", ...)."""
    return os.path.isfile(os.path.join(folder(name), part))


def data(name):
    """guests/<name>/manifest.json, read once."""
    if name not in _JSON:
        with open(os.path.join(folder(name), "manifest.json"), encoding="utf-8") as f:
            _JSON[name] = json.load(f)
    return _JSON[name]


def of_computer(settings=None):
    """The guest a computer runs: its settings' GUEST (a dict of them), else DEFAULT. A GUEST that isn't a registered
    guest raises ValueError: it's never taken for another guest (scripts/lib.sh refuses it the same way)."""
    g = (settings or {}).get(SETTING) or ""
    if not g:
        return DEFAULT
    if g not in GUESTS:
        raise ValueError(f"GUEST={g!r} isn't a guest this checkout has ({', '.join(GUESTS)})")
    return g


def of_env(environ=None):
    """The guest of the computer a command was started for: MCOMP_GUEST in its environment (scripts/lib.sh
    export_options), else DEFAULT; ValueError for one that isn't registered."""
    env = os.environ if environ is None else environ
    return of_computer({SETTING: env.get(ENV, "")})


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


def module(name, part):
    """The module guests/<name>/<part>.py of a registered guest (KeyError for one that isn't registered)."""
    folder(name)
    if not PART.fullmatch(part):
        raise ValueError(f"not a module's name: {part!r}")
    full = f"{PACKAGE}.{name}.{part}"
    with _LOCK:
        mod = sys.modules.get(full)
        if mod is not None:
            return mod
        _package(name)
        spec = importlib.util.spec_from_file_location(full, os.path.join(folder(name), part + ".py"))
        if spec is None:
            raise ImportError(f"guests/{name}/{part}.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[full] = mod
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            sys.modules.pop(full, None)
            raise
        return mod


def hooks(name, part):
    """guests/<name>/<part>.py when the guest brings it (its hooks into a shared program), else None."""
    return module(name, part) if name in GUESTS and has(name, part + ".py") else None
