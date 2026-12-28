"""Folders whose git settings change what a question asked of a repository does, and repositories to ask: for the suites
that check who git listens to (tests/test_install.py: setup's scripts; tests/test_update.py: the daily check).

git takes the settings of the folder it's run from, and of the environment, whatever it's asked. HARMS is what they can do
to a question, WAYS each way they get there; hostile_folder() makes one of each. Plain git does as such a folder says: the
suites check that first, then that metacomputer's own questions don't.
"""
import base64
import http.server
import os
import subprocess
import threading

HARMS = ("a command for ssh, and the address turned into an ssh one", "another repository in its place", "a header for every request",
         "a credential helper", "a settings file it includes")
FOLDER_WAYS = ("a .git folder", "a folder below one", "a .git file", "a bare repository's own files")
WAYS = FOLDER_WAYS + ("GIT_DIR", "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_PARAMETERS")


def _git(*args, cwd="/"):
    env = {"PATH": "/usr/bin:/bin", "HOME": "/var/empty", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    return subprocess.run(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                           *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


class Shelf:
    """Repositories over HTTP on this Mac's loopback: real.git (its newest release v1.1.0), other.git (v9.9.9) and
    private.git, which is real.git for who knows its password (me, mine). The newest commit each has, and the X-Folder
    header of every request that came."""

    def __init__(self, folder):
        www, self.headers, self.commit = os.path.join(folder, "www"), [], {}
        for name, newest in (("real", "v1.1.0"), ("other", "v9.9.9")):
            work, bare = os.path.join(folder, name), os.path.join(www, name + ".git")
            os.makedirs(work)
            _git("init", "-q", "-b", "main", cwd=work)
            for tag in ("v1.0.0", newest):
                _git("commit", "-q", "--allow-empty", "-m", f"{name} {tag}", cwd=work)
                _git("tag", tag, cwd=work)
            _git("clone", "-q", "--bare", work, bare)
            _git("update-server-info", cwd=bare)
            self.commit[name] = _git("rev-parse", "HEAD", cwd=work)
        os.symlink("real.git", os.path.join(www, "private.git"))
        shelf, password = self, "Basic " + base64.b64encode(b"me:mine").decode()

        class Handler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **k):
                super().__init__(*a, directory=www, **k)

            def log_message(self, *a):
                pass

            def do_GET(self):
                shelf.headers.append(self.headers.get("X-Folder"))
                if self.path.startswith("/private.git/") and self.headers.get("Authorization") != password:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="x"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    super().do_GET()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def git_settings(pairs):
    """(key, value) pairs as a git settings file has them."""
    out = ""
    for k, v in pairs:
        section, name = k.split(".", 1)[0], k.rsplit(".", 1)[1]
        part, v = k[len(section) + 1:-len(name) - 1], v.replace("\\", "\\\\").replace('"', '\\"')
        out += f'[{section}' + (f' "{part}"' if part else "") + f']\n\t{name} = "{v}"\n'
    return out


def hostile_folder(d, shelf, harm, way, asked=None):
    """A new folder d for one of HARMS given in one of WAYS, against a question about the address asked (without one, a
    repository on the shelf): (the address, the folder to ask from, the environment to ask with). d/ran is there once a
    command of its settings ran; its header is d's name."""
    asked = asked or shelf.url + ("private.git" if harm == HARMS[3] else "real.git")
    ssh = [("url.ssh://folder.invalid/.insteadOf", asked), ("core.sshCommand", f"touch '{d}/ran'; false")]
    pairs = {HARMS[0]: ssh, HARMS[1]: [(f"url.{shelf.url}other.git.insteadOf", asked)],
             HARMS[2]: [("http.extraHeader", "X-Folder: " + os.path.basename(d))],
             HARMS[3]: [("credential.helper", f"!touch '{d}/ran'; false")], HARMS[4]: [("include.path", d + "/more")]}[harm]
    _write(d + "/more", git_settings(ssh))
    _write(d + "/settings", git_settings(pairs))
    os.makedirs(d + "/empty")
    from_dir, env = d + "/empty", {}

    def repository(p):   # as little as git takes for one
        _write(p + "/HEAD", "ref: refs/heads/main\n")
        _write(p + "/config", "[core]\n\trepositoryformatversion = 0\n" + git_settings(pairs))
        os.makedirs(p + "/objects")
        os.makedirs(p + "/refs")
    if way in ("a .git folder", "a folder below one", "GIT_DIR"):
        repository(d + "/project/.git")
        os.makedirs(d + "/project/src/deep")
        if way == "GIT_DIR":
            env = {"GIT_DIR": d + "/project/.git"}
        else:
            from_dir = d + ("/project" if way == "a .git folder" else "/project/src/deep")
    elif way == "a .git file":
        repository(d + "/elsewhere")
        _write(d + "/project/.git", "gitdir: ../elsewhere\n")
        from_dir = d + "/project"
    elif way == "a bare repository's own files":
        repository(d + "/project")
        from_dir = d + "/project"
    elif way == "GIT_CONFIG_COUNT":
        env = {"GIT_CONFIG_COUNT": str(len(pairs))}
        for i, (k, v) in enumerate(pairs):
            env.update({f"GIT_CONFIG_KEY_{i}": k, f"GIT_CONFIG_VALUE_{i}": v})
    elif way == "GIT_CONFIG_PARAMETERS":
        env = {"GIT_CONFIG_PARAMETERS": " ".join("'%s'='%s'" % (k, v.replace("'", "'\\''")) for k, v in pairs)}
    else:
        env = {way: d + "/settings"}
    return asked, from_dir, env
