"""A macOS guest's accounts, stood in for: what an approval's one-time administrator (guests/macos/cli.sh) is made,
switched off and removed with, for tests that run those commands and look at what they leave.

Guest(folder).run(ROLE, COMMAND) runs a command as SSH would hand it to the account's shell in the guest. Its programs
are stand-ins only (PATH holds nothing else): sudo, id, dscl, dseditgroup and sysadminctl, one program that keeps the
accounts in a file and notes every argument it's given. They do as macOS's do where a caller depends on it:

- sudo -S takes one line of its standard input, the setup admin's password, and leaves the rest to the command;
- sysadminctl and dscl read a password given as `-`, or not given, from their standard input (no terminal there);
- sysadminctl's exit status says nothing: it refuses to delete an account (macOS allows that only in the desktop), to
  make one that's there already, and to set the password of a disabled one, each time with words and exit 0.

change(...) has them do something else: sudo_refuses, keeps_passwords (no password is ever set), deletes (accounts can be
deleted after all), slow (the seconds it takes to make one).
"""
import json
import os
import subprocess
import sys

STANDIN = r'''#!%s -ISB
import json, os, sys, time
bin_ = os.path.dirname(os.path.abspath(sys.argv[0]))
me, a = os.path.basename(sys.argv[0]), sys.argv[1:]
state = os.path.join(bin_, "..", "accounts.json")
with open(os.path.join(bin_, "..", "log"), "a") as f:
    f.write(json.dumps([me] + a) + "\n")
d = json.load(open(state))
users, root = d["users"], os.environ.get("GUEST_ROOT") == "1"
def save():
    with open(state + ".new", "w") as f:
        json.dump(d, f, indent=1)
    os.replace(state + ".new", state)
def line():
    out = b""
    while True:
        c = os.read(0, 1)
        if c in (b"", b"\n"):
            return out.decode()
        out += c
def end(rc, said=""):
    if said:
        print(said, file=sys.stderr)
    sys.exit(rc)
def value(name, default=None):
    return a[a.index(name) + 1] if name in a[:-1] else default
def password(name):
    v = value(name)
    return line() if v == "-" else v
def disabled(u):
    return ";DisabledUser;" in u["auth"]
if me == "sudo":
    if "-S" not in a:
        end(1, "sudo: a password is required")
    while a[0].startswith("-"):
        if a.pop(0) == "-p":
            a.pop(0)
    if d["sudo_refuses"] or line() != d["admin_password"]:
        end(1, "Sorry, try again.")
    os.environ["GUEST_ROOT"] = "1"
    os.execvp(a[0], a)
if me == "id":
    end(0 if a[0] in users else 1, "" if a[0] in users else "id: %%s: no such user" %% a[0])
if me == "dseditgroup":
    op, who = value("-o"), value("-m") or value("-a") or value("-d")
    if a[-1] != "admin" or who not in users:
        end(64, "Username or group not found.")
    if op == "checkmember":
        end(0 if users[who]["admin"] else 67)
    if not root:
        end(77, "not privileged")
    users[who]["admin"] = "-a" in a
    save()
elif me == "sysadminctl":
    if not root:
        end(0, "sysadminctl should be run as root")
    if a[0] == "-addUser":
        pw = password("-password")
        time.sleep(d.get("slow", 0))
        if a[1] in users:
            end(0, "User %%s already exists" %% a[1])
        users[a[1]] = {"password": pw, "admin": "-admin" in a, "shell": value("-shell"), "hidden": False, "auth": []}
        save()
    elif a[0] == "-resetPasswordFor":
        pw = password("-newPassword")
        if a[1] not in users or disabled(users[a[1]]) or d.get("keeps_passwords"):
            end(0, "### Error:-14167")
        users[a[1]]["password"] = pw
        save()
    elif a[0] == "-deleteUser" and d.get("deletes"):
        del users[a[1]]
        save()
    elif a[0] == "-deleteUser":
        end(0, "### Error:-14120")
    else:
        end(1, "a call the stand-in doesn't know")
elif me == "dscl":
    op, path = a[1], a[2]
    if op == "-authonly":
        u, pw = users.get(path), a[3] if len(a) > 3 else line()
        end(0 if u and u["password"] == pw and not disabled(u) else 255)
    if not root:
        end(255, "<dscl_cmd> DS Error: -14120 (eDSPermissionError)")
    u = users.setdefault(path.split("/")[-1], {"password": None, "admin": False, "shell": None, "hidden": False, "auth": []})
    key, val = a[3], a[4]
    if op == "-create" and key in ("UserShell", "IsHidden"):
        u.update(**({"shell": val} if key == "UserShell" else {"hidden": val == "1"}))
    elif op == "-merge" and key == "AuthenticationAuthority" and val not in u["auth"] or op == "-append":
        u["auth"].append(val)
    elif op == "-delete" and key == "AuthenticationAuthority" and val in u["auth"]:
        u["auth"].remove(val)
    elif op != "-merge":
        end(255, "<dscl_cmd> DS Error: -14134 (eDSAttributeNotFound)")
    save()
''' % sys.executable


class Guest:
    def __init__(self, folder, admin_password):
        self.bin, self.state = os.path.join(folder, "bin"), os.path.join(folder, "accounts.json")
        os.makedirs(self.bin)
        for name in ("sudo", "id", "dscl", "dseditgroup", "sysadminctl"):
            p = os.path.join(self.bin, name)
            with open(p, "w") as f:
                f.write(STANDIN)
            os.chmod(p, 0o755)
        self.log_file = os.path.join(folder, "log")
        self.reset(admin_password)

    def reset(self, admin_password=None):
        """No account but the guest's own two, and an empty log."""
        d = {"admin_password": admin_password or self.read()["admin_password"], "sudo_refuses": False, "users": {}}
        with open(self.state, "w") as f:
            json.dump(d, f)
        open(self.log_file, "w").close()

    def read(self):
        with open(self.state) as f:
            return json.load(f)

    def change(self, **kw):
        d = self.read()
        d.update(kw)
        with open(self.state, "w") as f:
            json.dump(d, f)

    def account(self, name="mcapprove"):
        """NAME's record, or None: its password, whether it's an administrator, its shell, and `on`: whether it can
        approve anything (an administrator with a real login shell that isn't disabled)."""
        u = self.read()["users"].get(name)
        return u and dict(u, on=u["admin"] and u["shell"] == "/bin/zsh" and ";DisabledUser;" not in u["auth"])

    def words(self):
        """Every argument its programs were given (what ps shows to every account there while they run)."""
        with open(self.log_file) as f:
            return [json.loads(ln) for ln in f if ln.strip()]

    def argv(self, command):
        """The command line that runs COMMAND as the account's shell in the guest does (for bash: env, then this)."""
        return ["/usr/bin/env", f"PATH={self.bin}", "/bin/zsh", "-f", "-c", command]

    def run(self, command, stdin=""):
        return subprocess.run(self.argv(command), input=stdin, capture_output=True, text=True, timeout=60)
