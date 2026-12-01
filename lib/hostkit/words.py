"""What a controlling Mac and its hosts agree on (docs/hosts.md): the protocol, its operations and the words each
takes, the names, the keys a controller gives for its VMs, and the authorized_keys line. Pure: nothing here reads a
file, runs a program or reaches the network, so both sides (lib/hostkit/agent.py on the host, hosts.py and
computer.py here) check the same words the same way.

A request is SSH_ORIGINAL_COMMAND on the host: the protocol's name, then an operation and its words, one ASCII space
between each, nothing else (no quotes, no shell, no paths, no options):

    mchost/1 hello                                  the host and this controller, as its agent sees them
    mchost/1 list                                   this controller's VMs there (with their OS), and the host's
                                                    macOS VMs running (the 2-VM limit counts all of them)
    mchost/1 status NAME | id NAME                  one of them; its id (the vault's check)
    mchost/1 create NAME OS [from=NAME]             a new one (OS: a guest's name, lib/guestkit; from: a copy of an
                                                    approved VM of this controller's there, for a guest whose VMs
                                                    are copied that way); the controller's keys on stdin
    mchost/1 start NAME | stop NAME [force] | delete NAME
    mchost/1 checkpoint NAME list | checkpoint NAME save|restore|delete LABEL
    mchost/1 approved NAME                          for a guest with its own approval command: the host checks the
                                                    approvals itself and, only when they're all on, takes its baseline
                                                    and keeps it as approved (after its owner approved it from the
                                                    controller, through its live view)
    mchost/1 ssh NAME | view NAME                   its SSH, its live view: relayed on the agent's stdin and stdout

Anything else (another protocol, an operation that isn't listed, a word too many or too few, a name that isn't one)
is refused before anything is done."""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from guestkit import registry as _guests  # noqa: E402  (the guests' names: a data list, nothing runs)

PROTOCOL = "mchost/1"
# What this agent takes beyond mchost/1 as it began, said in its hello's "features": a controller checks them before it
# sends what an older agent would refuse, and tells its owner to update the host instead. runner_vnc: create's
# view_password for a guest whose runner serves its live view, and view of that live view; admin_password: create's
# setup admin's password; approved: the operation. (docs/hosts.md, "Operations")
FEATURES = ("runner_vnc", "admin_password", "approved")
MAX_COMMAND = 160                          # characters of a request, at most
# A host's name on the controller (a place: --on NAME): a letter first, up to 24 lowercase letters, digits and dashes.
HOST_NAME = re.compile(r"[a-z](?:[a-z0-9-]{0,22}[a-z0-9])?")
# A controller's id on a host (its key's forced command says it): fixed by the controller's key line, never by a
# request. Its VMs there are named ID-NAME.
CONTROLLER_ID = re.compile(r"[a-z][a-z0-9]{5}")
# A VM's name in a request (the controller's name for it): up to 17 characters, so ID-NAME fits the host's own rule
# for a new VM's name (24 lowercase letters, digits and dashes).
VM_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,15}[a-z0-9])?")
VM_NAME_MAX = 17
CHECKPOINT = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")      # bin/metacomputer ckpt_name
VM_ID = re.compile(r"[0-9a-f]{32}")                     # the host's id for one of its VMs (made at create)
OSES = _guests.GUESTS                                   # the guests a host makes (lib/guestkit/registry.py)
# The keys a controller gives for a VM (its public halves; the private ones never leave the controller): the desktop
# user's shell (ops), Cua Driver's MCP server (mcp), maintenance (admin), and the vault's fill and API-proxy accounts.
ROLES = ("ops", "mcp", "admin", "fill", "proxy")
KEY = re.compile(r"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}")   # an ed25519 public key, nothing else
VNC_PASSWORD = re.compile(r"[A-Za-z0-9]{8,32}")
# A guest's setup admin's typeable password (its manifest's admin_password: macOS's four words and two digits), made by
# the controller so its approvals can be typed from there; the host's build takes it as it is.
ADMIN_PASSWORD = re.compile(r"[A-Za-z0-9-]{12,64}")
MAX_STDIN = 16384                                        # bytes of a create's stdin, at most
ACCOUNT = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")   # the host's account (a macOS short name)
# Where the host's Python and its metacomputer checkout are, as the key line names them: absolute paths of plain
# characters only (sshd hands the line to the account's login shell: no ~, no spaces, quotes, $ or . and .. parts).
ABS_PATH = re.compile(r"(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)+")
PYTHON_PATH = re.compile(r"(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*/python3(?:\.[0-9]{1,2})?")
DEFAULT_PYTHON = "/opt/homebrew/bin/python3"              # Homebrew's (install.sh's Python on Apple silicon)
AGENT_IN_CHECKOUT = "lib/hostkit/agent.py"
LINE_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"               # the PATH the line gives the agent
# The variables the line hands the agent, and nothing else of sshd's or the connecting Mac's: the request, where it
# came from (for the log), and whether this Mac's probe variable got through sshd (host add sends one: an sshd that
# takes it takes BASH_ENV and the like too, which reach the account's login shell before the line's command).
LINE_ENV = ("SSH_ORIGINAL_COMMAND", "SSH_CONNECTION", "MCOMP_ENV_PROBE")
ENV_PROBE = "MCOMP_ENV_PROBE"
RESERVED = re.compile(r"(?:-baseline|-baseline-prev|-prev)$|-ckpt-")   # a VM's copies' names (the host's runner)

# operation -> the words after it: "vm" (a VM's name), "os", "from" (from=NAME, optional), "force" (optional),
# "action" (list|save|restore|delete) then "label" (all but list)
OPERATIONS = {
    "hello": (), "list": (),
    "status": ("vm",), "id": ("vm",), "start": ("vm",), "delete": ("vm",), "ssh": ("vm",), "view": ("vm",),
    "approved": ("vm",),
    "stop": ("vm", "force?"),
    "create": ("vm", "os", "from?"),
    "checkpoint": ("vm", "action", "label?"),
}
ACTIONS = ("list", "save", "restore", "delete")


class Refused(ValueError):
    """A request (or a name) that isn't one: str() says why, in words safe to show and log."""


def vm_name_ok(name):
    return isinstance(name, str) and bool(VM_NAME.fullmatch(name)) and not RESERVED.search(name)


def host_vm(controller, name):
    """The host's name for controller `controller`'s VM `name`: ID-NAME."""
    if not (isinstance(controller, str) and CONTROLLER_ID.fullmatch(controller)) or not vm_name_ok(name):
        raise Refused("not a controller's id and a VM's name")
    return f"{controller}-{name}"


def shown(text, cap=80):
    """Text from a request, fit to go into a message or the log: printable ASCII only, cut."""
    s = "".join(c if 32 <= ord(c) < 127 else "?" for c in str(text))
    return s[:cap] + ("..." if len(s) > cap else "")


def parse(command):
    """(operation, {word: value}) for a request (the module docstring's grammar); Refused for anything else."""
    if not isinstance(command, str) or not command:
        raise Refused("no request: this key runs only metacomputer's host agent (mchost/1 OPERATION ...)")
    if len(command) > MAX_COMMAND:
        raise Refused(f"a request is {MAX_COMMAND} characters at most")
    if not all(c == " " or ("a" <= c <= "z") or ("0" <= c <= "9") or c in "=/-" for c in command):
        raise Refused("a request is lowercase letters, digits, '-', '/', '=' and single spaces only")
    words = command.split(" ")
    if any(w == "" for w in words):
        raise Refused("a request's words are separated by single spaces")
    if words[0] != PROTOCOL:
        raise Refused(f"not this agent's protocol ({PROTOCOL}): {shown(words[0], 24)!r}")
    if len(words) < 2 or words[1] not in OPERATIONS:
        raise Refused(f"no such operation: {shown(words[1] if len(words) > 1 else '', 24)!r} "
                      f"({', '.join(sorted(OPERATIONS))})")
    op, rest, out = words[1], words[2:], {}
    spec = OPERATIONS[op]
    for part in spec:
        name, optional = part.rstrip("?"), part.endswith("?")
        if not rest:
            if optional:
                break
            raise Refused(f"{op}: a word is missing ({name})")
        w = rest[0]
        if name == "vm":
            if not vm_name_ok(w):
                raise Refused(f"{op}: {shown(w, 24)!r} isn't a VM's name (up to {VM_NAME_MAX} lowercase letters, "
                              "digits and dashes)")
            out["vm"] = w
        elif name == "os":
            if w not in OSES:
                raise Refused(f"{op}: {shown(w, 24)!r} isn't an operating system a host makes ({', '.join(OSES)})")
            out["os"] = w
        elif name == "from":
            k, eq, v = w.partition("=")
            if k != "from" or not eq or not vm_name_ok(v):
                raise Refused(f"{op}: {shown(w, 24)!r} isn't from=NAME")
            out["from"] = v
        elif name == "force":
            if w != "force":
                raise Refused(f"{op}: {shown(w, 24)!r} isn't force")
            out["force"] = True
        elif name == "action":
            if w not in ACTIONS:
                raise Refused(f"{op}: {shown(w, 24)!r} isn't {', '.join(ACTIONS)}")
            out["action"] = w
        elif name == "label":
            if out.get("action") == "list":
                raise Refused(f"{op} list takes no label")
            if not CHECKPOINT.fullmatch(w):
                raise Refused(f"{op}: {shown(w, 24)!r} isn't a checkpoint's name (lowercase letters, digits and "
                              "dashes, 40 at most)")
            out["label"] = w
        rest = rest[1:]
    if rest:
        raise Refused(f"{op}: a word too many ({shown(rest[0], 24)!r})")
    if op == "checkpoint" and out["action"] != "list" and "label" not in out:
        raise Refused(f"checkpoint {out['action']}: a word is missing (label)")
    if op == "create" and "from" in out and not _guests.has(out["os"], "cli.sh"):
        raise Refused("create: from= is for a guest whose VMs are approved once and copied (its own approval command)")
    if op == "create" and out.get("from") == out["vm"]:
        raise Refused("create: a VM isn't a copy of itself")
    return op, out


def command(op, *words):
    """The request for `op` and its words, checked as the host checks it (Refused otherwise)."""
    line = " ".join((PROTOCOL, op, *words))
    parse(line)
    return line


def agent_argv(python, checkout, controller):
    """The program the key line runs on the host, after its env -i (agent_command): the host's Python, isolated (-I:
    no PYTHON* variable, no user site-packages, not the script's folder on its path; -E again, explicitly; -B: no
    .pyc written), and the agent by its absolute path, with this controller's id. Refused for paths that aren't
    plain absolute ones."""
    if not (isinstance(python, str) and PYTHON_PATH.fullmatch(python)):
        raise Refused("the host's Python: an absolute path of plain characters, ending in /python3 (or /python3.N)")
    if not (isinstance(checkout, str) and ABS_PATH.fullmatch(checkout)):
        raise Refused("the host's metacomputer checkout: an absolute path of plain characters (no ~, no spaces)")
    if not (isinstance(controller, str) and CONTROLLER_ID.fullmatch(controller)):
        raise Refused("not a controller's id")
    return [python, "-I", "-E", "-B", f"{checkout.rstrip('/')}/{AGENT_IN_CHECKOUT}", "--controller", controller]


def agent_command(python, checkout, controller):
    """The key line's forced command. sshd hands it to the account's login shell, which expands the three variables in
    double quotes (as one word each: no splitting, no globbing) and nothing else; then /usr/bin/env -i starts the agent
    with only those and PATH: nothing else of sshd's, the shell's or the connecting Mac's (sshd's AcceptEnv: LANG,
    LC_*) reaches it or anything it runs. No bash in between (BASH_ENV), no interpreter option from anyone else."""
    env = " ".join(f'"{k}=${{{k}-}}"' for k in LINE_ENV)
    return f"/usr/bin/env -i PATH={LINE_PATH} {env} " + " ".join(agent_argv(python, checkout, controller))


def key_line(python, checkout, controller, public_key):
    """The line the host's owner adds to that account's authorized_keys: the controller's key, which may run only the
    host agent (its forced command, agent_command), with `restrict` (no terminal, no forwarding of any kind: ports,
    agent, X11; no ~/.ssh/rc). In the line, the command's double quotes are \\" (sshd's own quoting)."""
    if not (isinstance(public_key, str) and KEY.fullmatch(public_key)):
        raise Refused("not an ed25519 public key")
    cmd = agent_command(python, checkout, controller).replace('"', '\\"')
    return f'command="{cmd}",restrict {public_key} metacomputer-controller-{controller}'


def keys_document(doc):
    """A create's stdin, checked: {"keys": {ROLE: KEY, ...every role...}, "view_password": PW or absent,
    "admin_password": PW or absent}; returns (keys, password or None) (admin_password(doc) the other). Refused for
    anything else (another field, a key that isn't one, two roles sharing a key, a password that isn't one)."""
    if not isinstance(doc, dict) or set(doc) - {"keys", "view_password", "admin_password"} or "keys" not in doc:
        raise Refused("create's stdin is {\"keys\": {...}, \"view_password\": ..., \"admin_password\": ...} and "
                      "nothing else")
    admin_password(doc)
    keys = doc["keys"]
    if not isinstance(keys, dict) or set(keys) != set(ROLES):
        raise Refused(f"create needs one key for each of {', '.join(ROLES)}, and no other")
    for r in ROLES:
        if not isinstance(keys[r], str) or not KEY.fullmatch(keys[r]):
            raise Refused(f"create: the {r} key isn't an ed25519 public key (ssh-ed25519 AAAA..., no comment)")
    if len(set(keys.values())) != len(ROLES):
        raise Refused("create: each role needs a key of its own")
    pw = doc.get("view_password")
    if pw is not None and not (isinstance(pw, str) and VNC_PASSWORD.fullmatch(pw)):
        raise Refused("create: the live view's password is 8-32 letters and digits")
    return {r: keys[r] for r in ROLES}, pw


def admin_password(doc):
    """A create's stdin's setup admin's password (ADMIN_PASSWORD), or None when it gives none; Refused when it isn't
    one. Never repeated in a message."""
    pw = doc.get("admin_password") if isinstance(doc, dict) else None
    if pw is not None and not (isinstance(pw, str) and ADMIN_PASSWORD.fullmatch(pw)):
        raise Refused("create: the setup admin's password is 12-64 letters, digits and dashes")
    return pw
