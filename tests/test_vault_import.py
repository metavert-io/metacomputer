#!/usr/bin/env python3
"""Offline checks for bringing logins into the vault: `import-passwords` (Chrome's saved passwords, and CSV
exports from Chrome, the macOS Passwords app, 1Password and Bitwarden) and `import-session` (a site's
cookies from Chrome, sealed, then loaded into a VM profile's own cookie store).

No VM and no real Chrome: the profiles here are synthetic. This test builds a Login Data and a Cookies
database with SQLite and encrypts their values as Chrome on macOS does, with a test key (AES-128-CBC under
PBKDF2-SHA1 of the "Safe Storage" password). A TEST build of mcomp-vault reads them through
MCOMP_VAULT_TEST_CHROME_DIR and takes the test key from MCOMP_VAULT_TEST_CHROME_KEY instead of the Keychain.
Release builds don't contain either switch, and test builds never fall back to the real Chrome folder or the
Keychain: both checked here. Same stub and pseudo-terminal as tests/test_secrets.py; every value a dummy.

Run: python3 tests/test_vault_import.py
     MCOMP_VAULT_TEST_BIN=/path/to/test-build [MCOMP_VAULT_REL_BIN=/path/to/release-build] python3 tests/test_vault_import.py
"""
import base64
import fcntl
import hashlib
import json
import os
import pwd
import re
import shlex
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import clockshift  # noqa: E402
import test_secrets as ts  # noqa: E402

LAB = ts.LAB
check = ts.check
PASS = ts.PASS
SITE = ts.SITE
CHROME_KEY = "dummy safe storage password"
PW_GH, PW_GH2, PW_EX, PW_LOCAL, PW_NEW = "Dummy-gh-pass-1", "Dummy-gh-pass-2", "Dummy-ex-pass-3", "Dummy-local-pass-4", "Dummy-changed-5"
CSV_PW = ['Dummy,csv "quoted"\npass-6', "Dummy-csv-pass-7", "Dummy-csv-pass-8", "Dummy-csv-pass-9"]
COOKIE_GH, COOKIE_LOCAL, COOKIE_SID = "dummy-gh-cookie-value", "dummy-local-cookie-value", "dummy-google-sid-value"
SEED = ts.SEED
SEED2 = "GEZDGNBVGY3TQOJQ"
PW_TW = "Dummy-tw-pass-10"
LEAK = "SECRET-FROM-GUEST-7731"
SEED3 = "MFRGGZDFMZTWQ2LK"
PW = [f"Dummy-plan-pass-{i}" for i in range(10)]
VALUES = [PASS, CHROME_KEY, PW_GH, PW_GH2, PW_EX, PW_LOCAL, PW_NEW, *CSV_PW, COOKIE_GH, COOKIE_LOCAL, COOKIE_SID, SEED, SEED2, SEED3, PW_TW, LEAK, *PW]
outputs = []
OPENSSL = shutil.which("openssl") or "/usr/bin/openssl"


def pbkdf2(password, rounds):
    return hashlib.pbkdf2_hmac("sha1", password.encode(), b"saltysalt", rounds, 16)


def cbc(key, data, decrypt=False):
    args = [OPENSSL, "enc", "-aes-128-cbc", "-K", key.hex(), "-iv", "20" * 16] + (["-d"] if decrypt else [])
    r = subprocess.run(args, input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.decode())
    return r.stdout


def chrome_enc(value_bytes, key):
    return b"v10" + cbc(key, value_bytes)


MAC_KEY = pbkdf2(CHROME_KEY, 1003)
LINUX_KEY = pbkdf2("peanuts", 1)

LOGINS_SQL = """CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR,
 username_value VARCHAR, password_element VARCHAR, password_value BLOB, submit_element VARCHAR,
 signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL,
 scheme INTEGER NOT NULL, password_type INTEGER, times_used INTEGER, id INTEGER PRIMARY KEY AUTOINCREMENT)"""
COOKIES_SQL = """CREATE TABLE cookies(creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, top_frame_site_key TEXT NOT NULL,
 name TEXT NOT NULL, value TEXT NOT NULL, encrypted_value BLOB NOT NULL, path TEXT NOT NULL, expires_utc INTEGER NOT NULL,
 is_secure INTEGER NOT NULL, is_httponly INTEGER NOT NULL, last_access_utc INTEGER NOT NULL, has_expires INTEGER NOT NULL,
 is_persistent INTEGER NOT NULL, priority INTEGER NOT NULL, samesite INTEGER NOT NULL, source_scheme INTEGER NOT NULL,
 source_port INTEGER NOT NULL, last_update_utc INTEGER NOT NULL, source_type INTEGER NOT NULL,
 has_cross_site_ancestor INTEGER NOT NULL)"""
COOKIES_IDX = "CREATE UNIQUE INDEX cookies_unique_index ON cookies(host_key, top_frame_site_key, name, path, source_scheme, source_port)"


def make_login_data(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    db = sqlite3.connect(path)
    db.execute(LOGINS_SQL)
    for url, user, pw, black in rows:
        blob = pw if isinstance(pw, bytes) else (chrome_enc(pw.encode(), MAC_KEY) if pw else b"")
        db.execute("INSERT INTO logins (origin_url, username_value, password_value, signon_realm, date_created, blacklisted_by_user, scheme)"
                   " VALUES (?,?,?,?,?,?,0)", (url, user, blob, url, 13300000000000000, black))
    db.commit()
    db.close()


def make_cookies(path, rows, version=24, key=MAC_KEY):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)")
    db.execute("INSERT INTO meta VALUES ('version', ?), ('last_compatible_version', '24')", (str(version),))
    db.execute(COOKIES_SQL)
    db.execute(COOKIES_IDX)
    for i, (host, name, value) in enumerate(rows):
        plain = (hashlib.sha256(host.encode()).digest() if version >= 24 else b"") + value.encode()
        db.execute("INSERT INTO cookies VALUES (?,?,'',?,'',?,'/',?,1,1,?,1,1,1,0,2,443,?,0,0)",
                   (13300000000000000 + i, host, name, b"v10" + cbc(key, plain), 13400000000000000, 13300000000000001, 13300000000000002))
    db.commit()
    db.close()


def replaced_whole(td):
    """import-session --replace, when the vault can't be saved or the command is stopped on the way: the session's file and the vault's
    record of it are both the old ones or both the new ones, for every reader."""
    chrome = os.path.join(td, "whole-chrome")
    make_cookies(os.path.join(chrome, "Default", "Network", "Cookies"),
                 [("localhost", "mc_session", COOKIE_LOCAL), (".google.com", "SID", COOKIE_SID)])
    with ts.OwnVault(td, "whole", MCOMP_VAULT_TEST_CHROME_DIR=chrome, MCOMP_VAULT_TEST_CHROME_KEY=CHROME_KEY) as v:
        def put(*argv, **env):
            """Seals localhost's cookies, or google.com's in their place, which reach an identity provider."""
            return v.own("import-session", "--browser", "chrome", "--name", "work", "--vm", "vm", "--to-profile", "work", "--replace", *argv, **env)
        local, google = ("--site", "localhost"), ("--site", "google.com", "--allow-identity-provider")

        def load(says=None):
            """The sites of the cookies a load sent, and what the vault says it holds: without a question, unless one is expected."""
            sent = os.path.join(v.stubdir, "loaded-cookies.json")
            if os.path.exists(sent):
                os.remove(sent)
            r = v.run("session", "load", "work", "--vm", "vm", says=says)
            got = [c["host_key"] for c in json.load(open(sent))["cookies"]] if os.path.exists(sent) else r.stdout
            return got, v.payload()["sessions"]["work"]["sites"]
        files = lambda: sorted(os.listdir(os.path.join(v.dir, "sessions")))  # noqa: E731
        ask, old, new = ("Type work to allow", "work"), (["localhost"], ["localhost"]), ([".google.com"], ["google.com"])
        put(*local)
        v.own("session", "policy", "work", "--approval", "session")
        v.unlock()
        check("a session that loads without a question, to replace", load() == old)
        os.chmod(v.dir, 0o500)              # no new file fits there, as on a full disk; the sessions' folder still takes one
        rc, out = put(*google)
        os.chmod(v.dir, 0o700)
        got = load()
        check("import-session --replace that can't save the vault: it fails, and the session is the one it was, its cookies too, not an identity "
              "provider's under a record that doesn't ask", rc not in (0, None) and got == old and files() == ["work.sealed"], (rc, got, files(), out[-200:]))
        other = os.path.join(chrome, "Profile 1", "Network", "Cookies")
        make_cookies(other, [("localhost", "mc_session", COOKIE_LOCAL + "2"), ("localhost", "mc_more", COOKIE_LOCAL + "3")])
        db = sqlite3.connect(other)
        db.execute("UPDATE cookies SET encrypted_value = ?", (b"v11" + bytes(48),))
        db.commit()
        db.close()
        rc, out = put(*local, "--profile", "Profile 1")
        got = load()
        check("...one that can open none of the site's cookies: it says so, and saves no session without any", rc == 1 and "none of these 2 cookies" in out
              and got == old and files() == ["work.sealed"], (rc, got, files(), out[-300:]))
        rc, out = put(*google, MCOMP_VAULT_TEST_STOP_SAVING_AFTER="1")
        got = load()
        check("...stopped just before the vault is saved: the same", rc == 9 and got == old and files() == ["work.sealed"], (rc, got, files()))
        rc, out = put(*google, MCOMP_VAULT_TEST_STOP_SAVING_AFTER="2")
        left, got = files(), load(ask)
        check("...stopped just after: the new session whole, and a load of it asks", rc == 9 and left != ["work.sealed"] and got == new
              and files() == ["work.sealed"], (rc, left, got, files()))
        # The vault saved by an unlock process of an earlier version in between, which keeps no generation (SessionMeta.gen).
        put(*local)
        rc, out = put(*google, MCOMP_VAULT_TEST_STOP_SAVING_AFTER="2")
        p = v.payload()
        gen = p["sessions"]["work"].pop("gen", None)
        v.put_payload(p)
        got = load(ask)
        check("...also when an earlier version saved the vault meanwhile", rc == 9 and gen and got == new, (rc, gen, got))
        for what, argv in (("rotate-session-key", ["rotate-session-key"]), ("`session policy --approval each`", ["session", "policy", "work", "--approval", "each"])):
            put(*local)
            rc, out = put(*google, MCOMP_VAULT_TEST_STOP_SAVING_AFTER="2")
            rc2, out2 = v.own(*argv)
            got = load(ask)
            check(f"...{what} takes the new one along", rc == 9 and rc2 == 0 and got == new and files() == ["work.sealed"],
                  (rc, rc2, out2[-300:], got, files()))


def waits_for_its_place(td):
    """A new session's archive that couldn't take the old one's place: it's the one that every load sends, and nothing changes the vault's
    record of it until it's there. No other archive is ever sent under that record."""
    chrome = os.path.join(td, "place-chrome")
    make_cookies(os.path.join(chrome, "Default", "Network", "Cookies"),
                 [("localhost", "mc_session", COOKIE_LOCAL), (".google.com", "SID", COOKIE_SID)])
    with ts.OwnVault(td, "place", MCOMP_VAULT_TEST_CHROME_DIR=chrome, MCOMP_VAULT_TEST_CHROME_KEY=CHROME_KEY) as v:
        folder, sent = os.path.join(v.dir, "sessions"), os.path.join(v.stubdir, "loaded-cookies.json")
        place = os.path.join(folder, "work.sealed")

        def put(*argv, **env):
            return v.own("import-session", "--browser", "chrome", "--name", "work", "--vm", "vm", "--to-profile", "work", "--replace", *argv, **env)
        local, google = ("--site", "localhost"), ("--site", "google.com", "--allow-identity-provider")

        def load():
            if os.path.exists(sent):
                os.remove(sent)
            r = v.run("session", "load", "work", "--vm", "vm", says=("Type work to allow", "work"))
            return [c["host_key"] for c in json.load(open(sent))["cookies"]] if os.path.exists(sent) else json.loads(r.stdout or "{}").get("reason")
        policy = lambda: v.own("session", "policy", "work", "--approval", "each")  # noqa: E731
        v.unlock()
        for what, has_gen in (("", True), (" (its record saved by an earlier version)", False)):
            put(*local)
            put(*google, MCOMP_VAULT_TEST_STOP_SAVING_AFTER="2")
            p = v.payload()
            if not has_gen:
                p["sessions"]["work"].pop("gen", None)
                v.put_payload(p)
            os.chflags(place, stat.UF_IMMUTABLE)        # the old archive can't be replaced, though the folder takes changes
            try:
                first, (rc, out), files, second = load(), policy(), len(os.listdir(folder)), load()
                now = v.payload()["sessions"]["work"]
            finally:
                os.chflags(place, 0)
            check(f"an archive that can't take its place: loads send it, and a change of its record is refused, with the reason{what}",
                  first == second == [".google.com"] and rc == 1 and "nothing was changed" in out and files == 2
                  and now.get("gen") == p["sessions"]["work"].get("gen"), (first, second, rc, out[-300:], files, now))
            rc, out = policy()
            got = load()
            check(f"...and once it can, it's there and the record changes{what}", rc == 0 and got == [".google.com"]
                  and os.listdir(folder) == ["work.sealed"], (rc, out[-300:], got, os.listdir(folder)))
        put(*local)
        put(*google, MCOMP_VAULT_TEST_STOP_SAVING_AFTER="2")
        os.chflags(place, stat.UF_IMMUTABLE)
        rc, out = put(*local)
        got = load()
        os.chflags(place, 0)
        check("...a session saved over it meanwhile is the one that loads", rc == 0 and got == ["localhost"], (rc, out[-300:], got))
        load()
        old = open(place, "rb").read()
        put(*google)
        with open(place, "wb") as f:
            f.write(old)
        got = load()
        check("the archive that was there before, put back under the new session's record: nothing is sent", isinstance(got, str)
              and "missing or was changed" in got, got)
        put(*local)
        p = v.payload()
        p["sessions"]["work"].pop("sha256", None)
        v.put_payload(p)
        got = load()
        check("...and a session of an earlier version, whose record doesn't say what its archive holds, loads", got == ["localhost"], got)
        put(*google, MCOMP_VAULT_TEST_STOP_SAVING_AFTER="2")
        os.chmod(folder, 0o500)
        files = [os.path.join(folder, f) for f in sorted(os.listdir(folder))]
        rc, out = v.own("session", "delete", "work")
        os.chmod(folder, 0o700)
        said = out.replace("\r\n", "")
        check("session delete names each archive that it couldn't delete, one that waited too", rc == 1 and len(files) == 2
              and "work" not in v.payload()["sessions"] and all(re.search(re.escape(f) + r"[,. ]", said) for f in files), (rc, said[-500:], files))


def saved_meanwhile(td):
    """import-session, when a session of that name was saved between its start and its writing (macOS's question can take a while)."""
    chrome = os.path.join(td, "meanwhile-chrome")
    make_cookies(os.path.join(chrome, "Default", "Network", "Cookies"), [("localhost", "mc_session", COOKIE_LOCAL)])
    with ts.OwnVault(td, "meanwhile", MCOMP_VAULT_TEST_CHROME_DIR=chrome, MCOMP_VAULT_TEST_CHROME_KEY=CHROME_KEY) as v:
        put = ["import-session", "--browser", "chrome", "--site", "localhost", "--vm", "vm", "--to-profile", "work", "--name"]
        v.own(*put, "there")
        for name, more in (("new", []), ("there", ["--replace"])):
            lock = os.open(os.path.join(v.dir, "vault.lock"), os.O_RDWR)
            fcntl.flock(lock, fcntl.LOCK_EX)
            p = ts.Pty([v.bin, *put, name, *more], v.env)
            p.expect("Vault passphrase")
            p.send(PASS + "\n")
            p.expect("localStorage and IndexedDB: not imported")    # it has looked for the name by now, and waits for the lock to write
            now = v.payload()
            now["sessions"][name] = dict(now["sessions"]["there"], profile="mine", gen="ab" * 8)
            v.put_payload(now)
            os.close(lock)
            rc = p.wait(60)
            p.close()
            check(f"import-session{' --replace' if more else ''}: a session saved under its name while it waited is kept, and it says to run it again",
                  rc == 1 and "run it again" in p.text() and v.payload()["sessions"][name]["profile"] == "mine", (rc, p.text()[-300:]))


def same_export_twice(td):
    """An export imported again brings no second copy of a 2FA code, also where two logins in it have a site, a username and a password in
    common."""
    with ts.OwnVault(td, "twice") as v:
        one, two = "https://one.example", "https://two.example"
        path = os.path.join(td, "bitwarden.csv")

        def imported(seed=SEED, password="Dummy-shared-1"):
            with open(path, "w") as f:
                f.write("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
                        f',,login,both,,,0,"{one}/,{two}/",jane,{password},\n,,login,one of them,,,0,{two}/,jane,{password},{seed}\n')
            rc, out = v.own("import-passwords", "--csv", path)
            s = v.payload()["secrets"]
            return rc, out, {n: (x["origins"], next((k for k, y in s.items() if y["id"] == x.get("totp_for")), None), x["value"])
                             for n, x in s.items() if x["kind"] == "totp"}
        want = lambda seed: {"two.example-otp": ([two], "two.example", seed)}       # noqa: E731
        rc, out, first = imported()
        rc2, out2, again = imported()
        check("an export with two logins that share a site, a username and a password, imported twice: its 2FA code is there once, its own "
              "login's", (rc, rc2) == (0, 0) and first == again == want(SEED) and "2FA codes: 0 new" in out2, (first, again, out2))
        rc, out, now = imported(SEED2)
        check("...a new seed in it goes to that login's code", rc == 0 and now == want(SEED2), (now, out))
        rc, out = v.own("set", "two.example", "--kind", "password", "--origin", two, "--username", "jane", "--replace",
                        says=[("Vault passphrase", PASS), ("Password for", "Dummy-newer-1"), ("same password again", "Dummy-newer-1")])
        rc2, out2, now = imported(SEED2)
        s = v.payload()["secrets"]
        check("...and once that login has a newer password of its own, the same export still brings no second code", (rc, rc2) == (0, 0)
              and now == want(SEED2) and s["two.example"]["value"] == "Dummy-newer-1", (now, out2))


def virtual_tables(td):
    """A database someone else prepared, whose table is a virtual one: refused before any row is read, however the file spells it."""
    chrome = os.path.join(td, "virtual-chrome")
    os.makedirs(os.path.join(chrome, "Default", "Network"))
    with ts.OwnVault(td, "virtual", MCOMP_VAULT_TEST_CHROME_DIR=chrome, MCOMP_VAULT_TEST_CHROME_KEY=CHROME_KEY) as v:
        for path, table, columns, row, argv in (
                ("Login Data", "logins", "origin_url, username_value, password_value, blacklisted_by_user", ("https://made.example/", "made-user", b"v10x", 0),
                 ["import-passwords"]),
                ("Network/Cookies", "cookies", "host_key, name, value, encrypted_value", ("made.example", "made-cookie", "", b"v10x"),
                 ["import-session", "--site", "made.example", "--name", "made", "--vm", "vm", "--to-profile", "work"])):
            read = []
            for spelled in ("CREATE VIRTUAL TABLE", "CREATE\tVIRTUAL TABLE", "create\nvirtual table", "CREATE/**/VIRTUAL TABLE", "CREATE -- a\nVIRTUAL TABLE"):
                file = os.path.join(chrome, "Default", path)
                if os.path.exists(file):
                    os.remove(file)
                db = sqlite3.connect(file)
                db.execute("CREATE TABLE meta(key, value)")
                db.execute("INSERT INTO meta VALUES ('version', '24')")
                db.execute(f"CREATE VIRTUAL TABLE {table} USING fts5({columns})")
                db.execute(f"INSERT INTO {table} VALUES (?, ?, ?, ?)", row)
                db.execute("PRAGMA writable_schema = ON")
                db.execute("UPDATE sqlite_master SET sql = replace(sql, 'CREATE VIRTUAL TABLE', ?) WHERE name = ?", (spelled, table))
                db.commit()
                db.close()
                rc, out = v.own(*argv, "--browser", "chrome", "--dry-run", says=())
                if rc != 1 or f"the database's {table} isn't an ordinary table" not in out or "made.example" in out:
                    read.append((spelled, rc, out[-300:]))
            check(f"{argv[0]}: a database whose {table} is a virtual table is refused, however its schema spells that", not read, read)


def main():
    td = tempfile.mkdtemp(prefix="mcvi-", dir="/tmp")
    procs = []
    try:
        run(td, procs)
        for checks in (replaced_whole, waits_for_its_place, saved_meanwhile, same_export_twice, virtual_tables):
            checks(td)
    finally:
        for p in procs:
            try:
                os.kill(p.pid, signal.SIGKILL)
                os.waitpid(p.pid, 0)
            except (OSError, ChildProcessError):
                pass
            if isinstance(p, ts.Pty):
                p.close()
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n{sum(ts.results)}/{len(ts.results)} passed")
    return 0 if all(ts.results) else 1


def run(td, procs):
    real_home = pwd.getpwuid(os.getuid()).pw_dir
    BIN = os.environ.get("MCOMP_VAULT_TEST_BIN")
    if not BIN:
        BIN = os.path.join(td, "bin", "mcomp-vault-test")
        r = subprocess.run([os.path.join(LAB, "scripts/build-vault.sh"), "--test", BIN], capture_output=True, text=True)
        check("build: test binary", r.returncode == 0, r.stderr[-800:])
    REL = os.environ.get("MCOMP_VAULT_REL_BIN")
    if not REL:
        REL = os.path.join(td, "bin", "mcomp-vault")
        r = subprocess.run([os.path.join(LAB, "scripts/build-vault.sh"), "--out", REL], capture_output=True, text=True)
        check("build: release binary", r.returncode == 0, r.stderr[-800:])
    blob = open(REL, "rb").read()
    check("the release build has neither Chrome stand-in (MCOMP_VAULT_TEST_CHROME_DIR, MCOMP_VAULT_TEST_CHROME_KEY)",
          b"MCOMP_VAULT_TEST_CHROME_DIR" not in blob and b"MCOMP_VAULT_TEST_CHROME_KEY" not in blob and b"MCOMP_VAULT_TEST_" not in blob)
    tblob = open(BIN, "rb").read()
    check("the test build has them", b"MCOMP_VAULT_TEST_CHROME_DIR" in tblob and b"MCOMP_VAULT_TEST_CHROME_KEY" in tblob)
    allow = ["--allow-multiplexer"] if ts.in_multiplexer() else []

    # --- synthetic Chrome profiles ------------------------------------------------------------------------
    chrome = os.path.join(td, "chrome")
    login_rows = [("https://github.com/login", "dummy-user-qx7", PW_GH, 0),
                  ("https://github.com/", "other-user", PW_GH2, 0),
                  ("https://example.com/", "a.person@example.com", PW_EX, 0),
                  ("http://insecure.example/", "u", "Dummy-ignored", 0),
                  ("android://com.example.app/", "u", "Dummy-ignored", 0),
                  ("https://never.example/", "", "", 1),
                  ("https://keyring.example/", "u", b"v11" + b"\x00" * 16, 0),
                  (SITE + "/login.html", "local-user", PW_LOCAL, 0)]
    make_login_data(os.path.join(chrome, "Default", "Login Data"), login_rows)
    make_login_data(os.path.join(chrome, "Profile 1", "Login Data"), [("https://second.example/", "p1-user", "Dummy-p1-pass", 0)])
    # Profile 2: `logins` is a view (a file someone else prepared), not Chrome's table.
    os.makedirs(os.path.join(chrome, "Profile 2"))
    vdb = sqlite3.connect(os.path.join(chrome, "Profile 2", "Login Data"))
    vdb.execute("CREATE TABLE real_logins (origin_url VARCHAR, username_value VARCHAR, password_value BLOB, blacklisted_by_user INTEGER)")
    vdb.execute("INSERT INTO real_logins VALUES ('https://view.example/', 'view-user', ?, 0)", (chrome_enc(b"Dummy-view-pass", MAC_KEY),))
    vdb.execute("CREATE VIEW logins AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3) "
                "SELECT origin_url || i AS origin_url, username_value, password_value, blacklisted_by_user FROM real_logins, n")
    vdb.commit()
    vdb.close()
    # Profile 3: a cookie store older than version 24 (no domain inside the values).
    make_cookies(os.path.join(chrome, "Profile 3", "Network", "Cookies"), [("github.com", "user_session", COOKIE_GH)], version=23)
    # Profile 4: an identity provider's cookie relabeled as github.com's (its encrypted value still names .google.com).
    p4 = os.path.join(chrome, "Profile 4", "Network", "Cookies")
    make_cookies(p4, [(".google.com", "SID", COOKIE_SID), ("github.com", "user_session", COOKIE_GH)])
    rdb = sqlite3.connect(p4)
    rdb.execute("UPDATE cookies SET host_key = 'github.com', name = 'stolen' WHERE name = 'SID'")
    rdb.commit()
    rdb.close()
    make_cookies(os.path.join(chrome, "Default", "Network", "Cookies"),
                 [("github.com", "user_session", COOKIE_GH), (".github.com", "_gh_sess", COOKIE_GH + "2"),
                  ("localhost", "mc_session", COOKIE_LOCAL), (".google.com", "SID", COOKIE_SID),
                  ("accounts.google.com", "LSID", COOKIE_SID + "2"), ("other.example", "x", "Dummy-unrelated")])

    # --- the stand-in VM and the vault ----------------------------------------------------------------------
    home, vdir, sshdir = os.path.join(td, "home"), os.path.join(td, "v"), os.path.join(td, "ssh")
    os.makedirs(home)
    os.makedirs(sshdir, mode=0o700)
    for k in ("ops", "fill", "hostkey"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "dummy", "-f", os.path.join(sshdir, k)], check=True)
    hostkey = " ".join(open(os.path.join(sshdir, "hostkey.pub")).read().split()[:2])
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    lsof = subprocess.run(["/usr/sbin/lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-Fc"], capture_output=True, text=True).stdout
    my_name = next((l[1:] for l in lsof.splitlines() if l.startswith("c")), "")
    my_exe = subprocess.run(["ps", "-o", "comm=", "-p", str(os.getpid())], capture_output=True, text=True).stdout.strip()
    stubdir = os.path.join(td, "stub")
    os.makedirs(stubdir)
    stub_log = os.path.join(stubdir, "calls.jsonl")
    stub = os.path.join(stubdir, "ssh")
    open(stub, "w").write(ts.STUB.format(python=sys.executable, log=stub_log))
    os.chmod(stub, 0o755)

    def calls():
        return [json.loads(l) for l in open(stub_log)] if os.path.exists(stub_log) else []

    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": home, "MCOMP_VAULT_DIR": vdir, "LANG": "en_US.UTF-8",
           "MCOMP_VAULT_TEST_IGNORE_AGENT": "1",
           "MCOMP_VAULT_TEST_SSH": stub, "MCOMP_VAULT_TEST_CHROME_DIR": chrome, "MCOMP_VAULT_TEST_CHROME_KEY": CHROME_KEY}
    sock = os.path.join(vdir, "vault.sock")
    alog = os.path.join(vdir, "audit.jsonl")

    def client(*args, extra=None, timeout=120, drop=()):
        e = {k: v for k, v in dict(env, **(extra or {})).items() if k not in drop}
        r = subprocess.run([BIN, *args], capture_output=True, text=True, env=e, stdin=subprocess.DEVNULL, timeout=timeout)
        outputs.append(r.stdout + r.stderr)
        return r

    def background(*args):
        return subprocess.Popen([BIN, *args], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL)

    def finish(proc, timeout=120):
        out, err = proc.communicate(timeout=timeout)
        outputs.append(out + err)
        return proc.returncode, out, err

    def js(text):
        try:
            return json.loads(text.strip().splitlines()[-1])
        except (ValueError, IndexError, AttributeError):
            return {}

    def tty(argv, answers, extra=None, timeout=90, drop=()):
        e = {k: v for k, v in dict(env, **(extra or {})).items() if k not in drop}
        p = ts.Pty(argv, e)
        try:
            for want, say in answers:
                p.expect(want)
                if say is not None:
                    p.send(say)
            rc = p.wait(timeout)
        finally:
            p.close()
        outputs.append(p.text())
        return rc, p.text()

    def secrets():
        r = client("list", "--json")
        return {s["name"]: s for s in json.loads(r.stdout or "{}").get("secrets", [])} if r.returncode == 0 else {}

    def vault_raw():
        return open(os.path.join(vdir, "vault.json")).read()

    rc, out = tty([BIN, "init", "--no-enclave"], [("New vault passphrase", PASS + "\n"), ("same passphrase again", PASS + "\n")])
    check("init", rc == 0, out)
    rc, out = tty([BIN, "bind", "ivm", "--port", str(port), "--host-key-line", hostkey, "--fill-key", sshdir + "/fill",
                   "--fill-user", "mcfill", "--ops-key", sshdir + "/ops", "--ops-user", "cua", "--gateway", my_exe],
                  [("Type yes to pin", "yes\n"), ("Vault passphrase", PASS + "\n")])
    check("bind the stand-in VM", rc == 0, out)

    # --- the stand-ins can't reach anything real ------------------------------------------------------------
    rc, out = tty([BIN, "import-passwords", "--browser", "chrome", "--dry-run"], [("", None)], drop=("MCOMP_VAULT_TEST_CHROME_DIR",))
    check("a test build without MCOMP_VAULT_TEST_CHROME_DIR refuses (it never reads the real Chrome folder)",
          rc != 0 and "MCOMP_VAULT_TEST_CHROME_DIR" in out, out)
    rc, out = tty([BIN, "import-passwords", "--browser", "chrome", "--dry-run"], [("", None)],
                  extra={"MCOMP_VAULT_TEST_CHROME_DIR": os.path.join(real_home, "Library/Application Support/Google/Chrome")})
    check("...and refuses a stand-in folder inside ~/Library", rc != 0 and "outside ~/Library" in out, out)
    rc, out = tty([BIN, "import-passwords", "--browser", "chrome"], [("Vault passphrase", PASS + "\n")], drop=("MCOMP_VAULT_TEST_CHROME_KEY",))
    check("a test build without MCOMP_VAULT_TEST_CHROME_KEY refuses (it never asks the Keychain)", rc != 0
          and "never asks the Keychain" in out and not secrets(), out)

    # --- import-passwords from Chrome ---------------------------------------------------------------------
    r = client("import-passwords", "--browser", "chrome")
    check("import-passwords without a terminal: refused", r.returncode != 0 and "own terminal" in r.stderr, r.stderr)
    r = client("import-passwords", "--browser", "firefox")
    check("--browser: only chrome", r.returncode == 64, r.stderr)
    before = vault_raw()
    rc, out = tty([BIN, "import-passwords", "--browser", "chrome", "--dry-run"], [("Dry run", None)])
    check("--dry-run: sites, masked usernames, proposed names and what's skipped; no passphrase asked, nothing saved",
          rc == 0 and "https://github.com" in out and "a***@example.com" in out and "github.com-2" in out and "Vault passphrase" not in out
          and "not an https site" in out and "an app's login" in out and "'never save'" in out and "can't open" in out
          and vault_raw() == before and "a.person@example.com" not in out, out)
    check("...and while the vault is locked it says that it didn't compare with what's stored", "it's locked" in out, out[-400:])
    rc, out = tty([BIN, "import-passwords", "--browser", "chrome"], [("Vault passphrase", PASS + "\n")])
    check("import from Chrome: 4 new logins, the v11 one and the others skipped, values never shown", rc == 0
          and "Imported 4 new" in out and "can't open" in out and not any(v in out for v in VALUES), out)
    u = ts.Pty([BIN, "unlock", "--for", "1h", *allow], dict(env, MCOMP_VAULT_TEST_LISTENERS=my_name, MCOMP_VAULT_TEST_PROMPT_TIMEOUT="30"))
    procs.append(u)
    u.expect("Vault passphrase: ")
    u.send(PASS + "\n")
    u.expect("unlocked until")
    for _ in range(100):
        if os.path.exists(sock):
            break
        time.sleep(0.05)
    s = secrets()
    check("the imported logins: one per site and username, each asking before every use (approval each)",
          set(s) >= {"github.com", "github.com-2", "example.com", "127.0.0.1"} and all(s[n]["approval"] == "each" for n in s)
          and s["github.com"]["origins"] == ["https://github.com"] and s["example.com"]["username"] == "a.person@example.com"
          and s["127.0.0.1"]["origins"] == [SITE], s)
    check("the vault file holds none of them in the clear", not any(v in vault_raw() for v in (PW_GH, PW_EX, "github.com")))
    n = len(calls())
    proc = background("fill", "github.com", "--vm", "ivm", "--field", "password")
    u.expect("Type github.com to allow")
    u.send("github.com\n")
    rc, out, _ = finish(proc)
    sent = [json.loads(c["stdin"]) for c in calls()[n:]]
    check("an imported login asks, then fills the password Chrome had saved (decrypted with the Safe Storage key)", rc == 0
          and sent[-1].get("value") == PW_GH and PW_GH not in out, out)
    # again: unchanged; a changed password: updated (a rotation); --site; another profile
    rc, out = tty([BIN, "import-passwords", "--browser", "chrome"], [("Vault passphrase", PASS + "\n")])
    check("importing again: nothing new, nothing duplicated", rc == 0 and "Imported 0 new, updated 0, left 4" in out
          and len(secrets()) == len(s), out)
    login_rows[0] = ("https://github.com/login", "dummy-user-qx7", PW_NEW, 0)
    make_login_data(os.path.join(chrome, "Default", "Login Data"), login_rows)
    rc, out = tty([BIN, "import-passwords", "--browser", "chrome", "--site", "github.com"], [("Vault passphrase", PASS + "\n")])
    s2 = secrets()
    check("a password changed in Chrome: updated in place (recorded as a rotation); --site keeps to that site", rc == 0
          and "updated 1" in out and "example.com" not in out.split("logins to bring in")[-1] and s2["github.com"].get("rotated")
          and s2["github.com"]["approval"] == "each", out)
    rc, out = tty([BIN, "import-passwords", "--browser", "chrome", "--profile", "Profile 1"], [("Vault passphrase", PASS + "\n")])
    check("--profile reads another Chrome profile", rc == 0 and "second.example" in secrets(), out)
    rc, out = tty([BIN, "import-passwords", "--browser", "chrome", "--profile", "Profile 2", "--dry-run"], [("", None)])
    check("a Login Data whose logins is a view (here over a recursive query) is refused before any row is read",
          rc != 0 and "isn't an ordinary table" in out and "view.example" not in out, out)
    rc, out = tty([BIN, "import-passwords", "--browser", "chrome", "--profile", "../x"], [("", None)])
    check("--profile: a folder name only", rc == 64, out)
    rc, out = tty([BIN, "import-passwords", "--browser", "chrome", "--site", "github.com"], [("Vault passphrase", PASS + "\n")],
                  extra={"MCOMP_VAULT_TEST_CHROME_KEY": "not the right key"})
    check("the wrong Safe Storage key: nothing is imported or changed, every login skipped as unreadable", rc == 0
          and "Imported 0 new, updated 0" in out and "can't open" in out and secrets()["github.com"].get("rotated") == s2["github.com"].get("rotated"), out)

    # --- CSV exports ---------------------------------------------------------------------------------------
    csvdir = os.path.join(td, "csv")
    os.makedirs(csvdir)

    def csv_file(name, text):
        p = os.path.join(csvdir, name)
        open(p, "w", newline="").write(text)
        return p

    def q(s):
        return '"' + s.replace('"', '""') + '"'

    chrome_csv = csv_file("chrome.csv", "name,url,username,password,note\n"
                          f"csv.example,https://csv.example/login,csv-user,{q(CSV_PW[0])},\n"
                          "insecure,http://plain.example/,u,Dummy-ignored,\n")
    apple_csv = csv_file("passwords.csv", "Title,URL,Username,Password,Notes,OTPAuth\n"
                         f"apple.example,https://apple.example/,apple-user,{CSV_PW[1]},,otpauth://totp/x:apple-user?secret={SEED}&issuer=x\n"
                         f"sha.example,https://sha.example/,sha-user,{CSV_PW[1]},,otpauth://totp/x?secret={SEED}&algorithm=SHA256\n")
    op_csv = csv_file("1password.csv", "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n"
                      f"op.example,https://op.example/,op-user,{CSV_PW[2]},,false,false,,\n")
    bw_csv = csv_file("bitwarden.csv", "﻿folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
                      f",,login,bw.example,,,0,\"https://bw.example/,https://www.bw.example/\",bw-user,{CSV_PW[3]},{SEED}\n"
                      ",,note,a note,secret note text,,0,,,,\n")
    rc, out = tty([BIN, "import-passwords", "--csv", chrome_csv, "--dry-run"], [("Dry run", None)])
    check("a Chrome CSV, dry run: what it would import, no values", rc == 0 and "Chrome export" in out and "csv.example" in out
          and "not an https site" in out and CSV_PW[0] not in out, out)
    rc, out = tty([BIN, "import-passwords", "--csv", chrome_csv], [("Vault passphrase", PASS + "\n")])
    n = len(calls())
    proc = background("fill", "csv.example", "--vm", "ivm", "--field", "password")
    u.expect("Type csv.example to allow")
    u.send("csv.example\n")
    finish(proc)
    check("a Chrome CSV: a password with a comma, quotes and a line break comes in whole", rc == 0
          and json.loads(calls()[-1]["stdin"]).get("value") == CSV_PW[0], out)
    rc, out = tty([BIN, "import-passwords", "--csv", apple_csv], [("Vault passphrase", PASS + "\n")])
    s = secrets()
    check("a Passwords app CSV: its OTPAuth becomes a TOTP secret beside the login; an unsupported one is skipped and said",
          rc == 0 and "Passwords app export" in out and s.get("apple.example-otp", {}).get("kind") == "totp"
          and s["apple.example-otp"]["origins"] == ["https://apple.example"] and "sha.example" in s and "sha.example-otp" not in s
          and "a 2FA seed this vault can't use" in out and "sha.example-otp" not in out, (out, sorted(s)))
    n = len(calls())
    proc = background("fill", "apple.example-otp", "--vm", "ivm", "--field", "otp")
    u.expect("Type apple.example-otp to allow")
    u.send("apple.example-otp\n")
    finish(proc)
    t0 = int(time.time())
    check("...and it fills the current code", json.loads(calls()[-1]["stdin"]).get("value") in {ts.totp(SEED, t0 + d) for d in (-30, 0, 30)})
    rc, out = tty([BIN, "import-passwords", "--csv", op_csv], [("Vault passphrase", PASS + "\n")])
    check("a 1Password CSV", rc == 0 and "1Password export" in out and "op.example" in secrets(), out)
    rc, out = tty([BIN, "import-passwords", "--csv", bw_csv], [("Vault passphrase", PASS + "\n")])
    s = secrets()
    check("a Bitwarden CSV: every URI of a login, its TOTP for each of them, notes skipped", rc == 0 and "Bitwarden export" in out
          and s.get("bw.example", {}).get("origins") == s.get("bw.example-otp", {}).get("origins") == ["https://bw.example", "https://www.bw.example"]
          and "not a login" in out, (out, s.get("bw.example"), s.get("bw.example-otp")))
    many = ",".join(f"https://h{i:05d}.many.example/" for i in range(12000))
    big_csv = csv_file("big.csv", "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
                       f",,login,many,,,0,\"{many}\",many-user,Dummy-many-pass,\n")
    rc, out = tty([BIN, "import-passwords", "--csv", big_csv], [("Vault passphrase", PASS + "\n")])
    s = secrets()
    r = client("audit", "--verify")
    check("a login with 12,000 sites in one cell comes in with its first 20, says so, and the audit chain still verifies",
          rc == 0 and len(s.get("h00000.many.example", {}).get("origins", [])) == 20 and "past the first 20" in out
          and r.returncode == 0, (out[-400:], len(s.get("h00000.many.example", {}).get("origins", [])), r.stdout[-300:] + r.stderr[-300:]))
    tw1 = csv_file("tw1.csv", "Title,URL,Username,Password,Notes,OTPAuth\n"
                   f"tw,https://tw.example/,alice-tw,{PW_TW},,\n"
                   f"tw,https://tw.example/,bob-tw,{PW_TW}b,,otpauth://totp/x:bob?secret={SEED}&issuer=x\n")
    rc, out = tty([BIN, "import-passwords", "--csv", tw1], [("Vault passphrase", PASS + "\n")])
    s = secrets()
    bob_otp = next((n for n in s if s[n]["kind"] == "totp" and n.startswith("tw.example")), "")
    tw2 = csv_file("tw2.csv", "Title,URL,Username,Password,Notes,OTPAuth\n"
                   f"tw,https://tw.example/,alice-tw,{PW_TW},,otpauth://totp/x:alice?secret={SEED2}&issuer=x\n")
    rc2, out2 = tty([BIN, "import-passwords", "--csv", tw2], [("Vault passphrase", PASS + "\n")])
    s2 = secrets()
    recs = [json.loads(l) for l in open(alog)]
    new_otp = [x for x in recs if x.get("op") == "set" and x.get("kind") == "totp" and x.get("totp_for") == "tw.example"]
    check("a 2FA seed for one account never replaces another account's code on the same site: alice's comes in as her own, "
          "bob's is untouched, and the new code has its own audit record", rc == 0 and rc2 == 0 and bob_otp == "tw.example-2-otp"
          and "tw.example-otp" in s2 and not s2.get(bob_otp, {}).get("rotated") and len(new_otp) == 1,
          (out2[-500:], sorted(n for n in s2 if n.startswith("tw.")), s2.get(bob_otp)))
    # N5: a 2FA code belongs to its login's id, which is never reused; a name is.
    tz_a = csv_file("tz-a.csv", "Title,URL,Username,Password,Notes,OTPAuth\n"
                    f"tz,https://tz.example/,alice-tz,{PW_TW}a,,otpauth://totp/x:alice?secret={SEED}&issuer=x\n")
    tz_b = csv_file("tz-b.csv", "Title,URL,Username,Password,Notes,OTPAuth\n"
                    f"tz,https://tz.example/,bob-tz,{PW_TW}b,,otpauth://totp/x:bob?secret={SEED2}&issuer=x\n")
    rc1, o1 = tty([BIN, "import-passwords", "--csv", tz_a], [("Vault passphrase", PASS + "\n")])
    s1 = secrets()
    rc2, o2 = tty([BIN, "delete", "tz.example"], [("Vault passphrase", PASS + "\n")])
    rc3, o3 = tty([BIN, "import-passwords", "--csv", tz_b], [("Vault passphrase", PASS + "\n")])
    s3 = secrets()
    recs = [json.loads(l) for l in open(alog)]
    alice_rotated = [x for x in recs if x.get("op") == "rotate" and x.get("name") == "tz.example-otp"]
    check("N5: Alice's login deleted, then Bob's imported under the same name: Bob gets a 2FA code of his own, Alice's is "
          "left as it was (the delete said it belongs to no login now)", rc1 == rc2 == rc3 == 0 and "tz.example-otp" in s1
          and "tied to no login" in o2 and not alice_rotated and not s3.get("tz.example-otp", {}).get("rotated")
          and "tz.example-otp-2" in s3 and any(x.get("op") == "delete" and x.get("totp_unlinked") == ["tz.example-otp"] for x in recs),
          (o2[-300:], o3[-400:], sorted(n for n in s3 if n.startswith("tz.")), alice_rotated))
    rc4, o4 = tty([BIN, "set", "tz.example-otp-2", "--kind", "totp", "--origin", "https://tz.example", "--replace"],
                  [("Vault passphrase", PASS + "\n"), ("TOTP seed for", SEED3 + "\n")])
    tz_b2 = csv_file("tz-b2.csv", "Title,URL,Username,Password,Notes,OTPAuth\n"
                     f"tz,https://tz.example/,bob-tz,{PW_TW}b,,otpauth://totp/x:bob?secret={SEED2}&issuer=x\n")
    rc5, o5 = tty([BIN, "import-passwords", "--csv", tz_b2], [("Vault passphrase", PASS + "\n")])
    s5 = secrets()
    recs = [json.loads(l) for l in open(alog)]
    check("...and `set --replace` on a 2FA code keeps the login it belongs to: Bob's next import rotates that code, it "
          "doesn't make another", rc4 == 0 and rc5 == 0 and "tz.example-otp-3" not in s5
          and any(x.get("op") == "rotate" and x.get("name") == "tz.example-otp-2" and x.get("kind") == "totp"
                  and x.get("imported_from") for x in recs), (o5[-400:], sorted(n for n in s5 if n.startswith("tz."))))
    # P2: `set --replace` that turns a login into another account's unties its 2FA code.
    tx_a = csv_file("tx-a.csv", "Title,URL,Username,Password,Notes,OTPAuth\n"
                    f"tx,https://tx.example/,alice-tx,{PW_TW}a,,otpauth://totp/x:alice?secret={SEED}&issuer=x\n")
    tx_b = csv_file("tx-b.csv", "Title,URL,Username,Password,Notes,OTPAuth\n"
                    f"tx,https://tx.example/,bob-tx,{PW_TW}b,,otpauth://totp/x:bob?secret={SEED2}&issuer=x\n")
    rc1, o1 = tty([BIN, "import-passwords", "--csv", tx_a], [("Vault passphrase", PASS + "\n")])
    rc2, o2 = tty([BIN, "set", "tx.example", "--kind", "password", "--origin", "https://tx.example", "--username", "bob-tx", "--replace"],
                  [("Vault passphrase", PASS + "\n"), ("Password for tx.example", PW_TW + "b\n"), ("same password again", PW_TW + "b\n")])
    rc3, o3 = tty([BIN, "import-passwords", "--csv", tx_b], [("Vault passphrase", PASS + "\n")])
    s3 = secrets()
    recs = [json.loads(l) for l in open(alog)]
    check("P2: a login replaced with another account's username (set --replace) unties Alice's 2FA code and says so; Bob's "
          "import then makes his own code and leaves hers alone", rc1 == rc2 == rc3 == 0 and "No longer tied to a login" in o2
          and not any(x.get("op") == "rotate" and x.get("name") == "tx.example-otp" for x in recs) and "tx.example-otp-2" in s3
          and any(x.get("op") == "rotate" and x.get("name") == "tx.example" and x.get("totp_unlinked") == ["tx.example-otp"] for x in recs),
          (o2[-300:], o3[-300:], sorted(n for n in s3 if n.startswith("tx."))))
    # P3: a 2FA code an earlier build tied to its login by name is tied by the login's id when the vault opens.
    ty = csv_file("ty.csv", "Title,URL,Username,Password,Notes,OTPAuth\n"
                  f"ty,https://ty.example/,alice-ty,{PW_TW}y,,otpauth://totp/x:alice?secret={SEED}&issuer=x\n")
    ty2 = csv_file("ty2.csv", "Title,URL,Username,Password,Notes,OTPAuth\n"
                   f"ty,https://ty.example/,alice-ty,{PW_TW}y,,otpauth://totp/x:alice?secret={SEED2}&issuer=x\n")
    rc1, o1 = tty([BIN, "import-passwords", "--csv", ty], [("Vault passphrase", PASS + "\n")])
    rc2, o2 = tty([BIN, "test-legacy-totp-link", "ty.example-otp", "ty.example"], [("Vault passphrase", PASS + "\n")])
    rc3, o3 = tty([BIN, "import-passwords", "--csv", ty2], [("Vault passphrase", PASS + "\n")])
    s3 = secrets()
    recs = [json.loads(l) for l in open(alog)]
    check("P3: a code tied by name (as an earlier build did) is tied by its login's id when the vault opens, and the next "
          "import replaces that code instead of making another", rc1 == rc2 == rc3 == 0
          and "ty.example-otp: tied to the login ty.example by its id now" in o3 and "ty.example-otp-2" not in s3
          and any(x.get("op") == "rotate" and x.get("name") == "ty.example-otp" and x.get("kind") == "totp" for x in recs)
          and any(x.get("op") == "totp_links" for x in recs), (o2[-200:], o3[-400:], sorted(n for n in s3 if n.startswith("ty."))))
    # P2: two logins saved by an earlier build (no ids) with their codes tied by name: migrated once, one id each, and the
    # import right after replaces each code instead of making new ones.
    tl = csv_file("tl.csv", "Title,URL,Username,Password,Notes,OTPAuth\n"
                  f"tl,https://tl1.example/,alice-tl,{PW_TW}1,,otpauth://totp/x:alice?secret={SEED}&issuer=x\n"
                  f"tl,https://tl2.example/,bob-tl,{PW_TW}2,,otpauth://totp/x:bob?secret={SEED}&issuer=x\n")
    tl2 = csv_file("tl2.csv", "Title,URL,Username,Password,Notes,OTPAuth\n"
                   f"tl,https://tl1.example/,alice-tl,{PW_TW}1,,otpauth://totp/x:alice?secret={SEED2}&issuer=x\n"
                   f"tl,https://tl2.example/,bob-tl,{PW_TW}2,,otpauth://totp/x:bob?secret={SEED3}&issuer=x\n")
    rc1, o1 = tty([BIN, "import-passwords", "--csv", tl], [("Vault passphrase", PASS + "\n")])
    rc2, o2 = tty([BIN, "test-legacy-totp-link", "tl1.example-otp", "tl1.example", "--no-id"], [("Vault passphrase", PASS + "\n")])
    rc3, o3 = tty([BIN, "test-legacy-totp-link", "tl2.example-otp", "tl2.example", "--no-id"], [("Vault passphrase", PASS + "\n")])
    rc4, o4 = tty([BIN, "import-passwords", "--csv", tl2], [("Vault passphrase", PASS + "\n")])
    s4 = secrets()
    recs = [json.loads(l) for l in open(alog)]
    check("P2: two legacy logins (no ids) with codes tied by name: one id each, persisted once, and the import that opened the vault "
          "replaces both codes (no new ones)", rc1 == rc2 == rc3 == rc4 == 0
          and "tl1.example-otp: tied to the login tl1.example by its id now" in o4 and "tl2.example-otp: tied to the login tl2.example by its id now" in o4
          and not any(n in s4 for n in ("tl1.example-otp-2", "tl2.example-otp-2"))
          and all(any(x.get("op") == "rotate" and x.get("name") == n and x.get("kind") == "totp" for x in recs)
                  for n in ("tl1.example-otp", "tl2.example-otp")), (o4[-500:], sorted(n for n in s4 if n.startswith("tl"))))
    bad = csv_file("bad.csv", "a,b\n1,2\n")
    rc, out = tty([BIN, "import-passwords", "--csv", bad], [("Vault passphrase", PASS + "\n")])
    check("a CSV without url and password columns is refused", rc != 0 and "no url and password columns" in out, out)

    # --- one address stays one address: a password never gets a site it wasn't saved for ----------------------------
    def chrome_import(rows, *args):
        make_login_data(os.path.join(chrome, "Profile 5", "Login Data"), rows)
        return tty([BIN, "import-passwords", "--browser", "chrome", "--profile", "Profile 5", *args],
                   [("Dry run", None)] if "--dry-run" in args else [("Vault passphrase", PASS + "\n")])

    def csv_import(name, text, *args):
        return tty([BIN, "import-passwords", "--csv", csv_file(name, text), *args],
                   [("Dry run", None)] if "--dry-run" in args else [("Vault passphrase", PASS + "\n")])

    def sites_of(user):
        """The sites of every stored login of this username."""
        return sorted(x["origins"] for x in secrets().values() if x["kind"] == "password" and x.get("username") == user)

    BW_HEAD = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
    HTTPS = "https://%s.example"

    def saved(name, rows, *args):
        """A Bitwarden export of these logins (each its sites, username, password and 2FA seed), imported."""
        return csv_import(name, BW_HEAD + "".join(f',,login,x,,,0,"{",".join(o + "/" for o in sites)}",{q(user)},{password},{seed}\n'
                                                  for sites, user, password, seed in rows), *args)
    rc, out = chrome_import([("https://comma.example/x/,https://evil.example/", "comma-user", PW[0], 0),
                             ("https://space.example/x https://evil.example/", "space-user", PW[0], 0),
                             ("https://line.example/x\nhttps://evil.example/", "line-user", PW[0], 0),
                             ("https://back.example\\@evil.example/", "back-user", PW[0], 0)])
    got = {u_: sites_of(f"{u_}-user") for u_ in ("comma", "space", "line", "back")}
    check("a Chrome login's address is one address: a comma, a space or a line break in its path adds no site; one a browser and "
          "this program read differently (a backslash before the path) doesn't come in", rc == 0
          and got == {**{u_: [[HTTPS % u_]] for u_ in ("comma", "space", "line")}, "back": []} and "1: not an https site" in out, (got, out))
    url = '"https://{0}.example/x/,https://evil.example/ https://evil.example/"'
    for fmt, user, text in (
            ("a Chrome", "csvone", "name,url,username,password,note\n" + f"x,{url.format('csvone')},csvone-user,{PW[0]},\n"),
            ("a Passwords app", "appone", "Title,URL,Username,Password,Notes,OTPAuth\n" + f"x,{url.format('appone')},appone-user,{PW[0]},,\n"),
            ("a 1Password", "opone", "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n"
             + f"x,{url.format('opone')},opone-user,{PW[0]},,false,false,,\n")):
        rc, out = csv_import(f"{user}.csv", text)
        check(f"...and so is {fmt} CSV's", rc == 0 and sites_of(f"{user}-user") == [[HTTPS % user]], (sites_of(f"{user}-user"), out))
    cells = [("bwa", "https://bwa.example/x,y,https://bwb.example/", ["bwa", "bwb"]),
             ("bwc", "https://bwc.example/login next,evil.example", ["bwc"]),
             ("bwd", "https://bwd.example,evil.example", ["bwd"]),
             ("bwe", "https://bwe.example/x https://evil.example/", ["bwe"]),
             ("bwf", "https://bwf.example/x\nhttps://evil.example/", ["bwf"]),
             ("bwg", "https://bwg.example/, HTTPS://BWH.example/,http://plain.example/", ["bwg", "bwh"])]
    rc, out = csv_import("lists.csv", BW_HEAD + "".join(f',,login,x,,,0,"{c}",{u_}-user,{PW[0]},\n' for u_, c, _ in cells))
    got = {u_: sites_of(f"{u_}-user") for u_, _, _ in cells}
    check("a Bitwarden cell lists several addresses: a new one begins only where a whole https:// or http:// starts after a comma",
          rc == 0 and got == {u_: [[HTTPS % x for x in want]] for u_, _, want in cells}, (got, out))
    check("no login got the other site", not [n for n, x in secrets().items() if any("evil" in o for o in x["origins"])])

    # --- at most one change per stored login, and only a password that was saved for all of its sites ---------------
    def stored(name, origins, password, username="jane", *more):
        return tty([BIN, "set", name, "--kind", "password", *[x for o in origins for x in ("--origin", o)], "--username", username, *more],
                   [("Vault passphrase", PASS + "\n"), (f"Password for {name}", password + "\n"), ("same password again", password + "\n")])

    def value_of(name, field="password"):
        """The stored password, as a fill sends it (the question answered when one comes)."""
        if secrets()[name]["approval"] == "each":
            proc_ = background("fill", name, "--vm", "ivm", "--field", field)
            u.expect(f"Type {name} to allow")
            u.send(name + "\n")
            finish(proc_)
        else:
            client("fill", name, "--vm", "ivm", "--field", field)
        return json.loads(calls()[-1]["stdin"]).get("value")

    def seed_of(name):
        """Which of this run's seeds the stored 2FA code counts with, by the code a fill sends."""
        code = value_of(name, "otp") if name in secrets() else None
        return next((x for x in (SEED, SEED2, SEED3) if code in {ts.totp(x, int(time.time()) + d) for d in (-30, 0, 30)}), code)

    def lines(out):
        """The summary's lines: {what: [the names or reason after it]}."""
        got_ = {}
        for m in re.finditer(r"^  (new|updated|unchanged|left|would import|would update|would leave)\s+(\S.*?)\r*$", out, re.M):
            got_.setdefault(m[1], []).append(m[2])
        return got_

    def rotations(name):
        return [x for x in (json.loads(l) for l in open(alog)) if x.get("op") == "rotate" and x.get("name") == name]

    A, B = HTTPS % "both-a", HTTPS % "both-b"
    rc, out = stored("jane-both", [A, B], PW[1])
    check("a stored login for two sites", rc == 0, out)
    two_passwords = [(A + "/", "jane", PW[2], 0), (B + "/", "jane", PW[3], 0)]
    for args in ((), ("--site", "both-a.example")):
        rc, out = chrome_import(two_passwords, *args)
        got = lines(out)
        check("two saved passwords for one stored login's two sites: neither goes in, the summary names it and says why and what "
              "to run" + (f" ({' '.join(args)} hides neither)" if args else ""), rc == 0 and "updated" not in got
              and [x for x in got.get("left", []) if x.startswith("jane-both: ") and "different passwords" in x]
              and "Imported 0 new, updated 0, left 1 as they were" in out and "  metacomputer secrets set jane-both --kind password " in out
              and "--replace" in out and not rotations("jane-both"), out)
    check("...its password is what it was", value_of("jane-both") == PW[1])
    rc, out = chrome_import([(A + "/", "jane", PW[2], 0)])
    check("a new password saved for one of a stored login's two sites: left as it is, and the other site is named", rc == 0
          and [x for x in lines(out).get("left", []) if x.startswith("jane-both: ") and f"isn't for {B}" in x] and not rotations("jane-both"), out)
    rc, out = chrome_import([(A + "/", "jane", PW[2], 0), (B + "/", "jane", PW[2], 0)])
    rec = rotations("jane-both")
    check("the same new password saved for both: one update, recorded with the login's own sites and approval, and it isn't said "
          "to ask before each use", rc == 0 and len(lines(out).get("updated", [])) == 1 and "Imported 0 new, updated 1, left 0" in out
          and len(rec) == 1 and rec[0].get("origins") == [A, B] and rec[0].get("approval_mode") == "session"
          and "asks before each use" not in out, (out, rec))
    check("...that's its password now, and its sites are the same", value_of("jane-both") == PW[2] and secrets()["jane-both"]["origins"] == [A, B])
    rc, out = chrome_import([(A + "/", "jane", PW[2], 0), (B + "/", "jane", PW[2], 0)])
    check("...and the same import again changes nothing", rc == 0 and "Imported 0 new, updated 0, left 1 as they were" in out
          and "left" not in lines(out) and len(rotations("jane-both")) == 1, out)

    T1, T2 = HTTPS % "twice", HTTPS % "twice-more"
    stored("jane-one", [T1], PW[1])
    stored("jane-two", [T1, T2], PW[2])
    rc, out = chrome_import([(T1 + "/", "jane", PW[3], 0), (T2 + "/", "jane", PW[3], 0)])
    check("two stored logins that match: neither changes, and both are named", rc == 0 and "updated" not in lines(out)
          and [x for x in lines(out).get("left", []) if x.startswith("jane-one, jane-two: ")] and "Imported 0 new" in out
          and not rotations("jane-one") and not rotations("jane-two"), out)
    check("...each keeps its password", (value_of("jane-one"), value_of("jane-two")) == (PW[1], PW[2]))
    rc, out = chrome_import([(T1 + "/", "jane", PW[2], 0)])
    check("...one that already has the imported password for that site is unchanged, with nothing to do", rc == 0
          and [x for x in lines(out).get("unchanged", []) if x.startswith("jane-two ")] and "left" not in lines(out), out)

    R = HTTPS % "repeat"
    rc, out = chrome_import([(R + "/a", "jane", PW[4], 0), (R + "/b", "jane", PW[5], 0)])
    check("two saved logins for one site and username the vault doesn't have: the last one comes in, as before", rc == 0
          and "Imported 1 new" in out and "a repeat of another login (the last one is kept)" in out and value_of("repeat.example") == PW[5], out)
    rc, out = chrome_import([(R + "/a", "jane", PW[4], 0), (R + "/b", "jane", PW[5], 0)])
    check("...the same again: unchanged", rc == 0 and "Imported 0 new, updated 0, left 1 as they were" in out and "left" not in lines(out), out)
    rc, out = chrome_import([(R + "/a", "jane", PW[4], 0), (R + "/b", "jane", PW[6], 0)])
    check("...with a new password in one of them: left, since they differ", rc == 0
          and [x for x in lines(out).get("left", []) if x.startswith("repeat.example: ") and "different passwords" in x]
          and not rotations("repeat.example"), out)

    X = HTTPS % "extra"
    bw = lambda name, sites, password, seed="": saved(name, [(sites, "jane", password, seed)])  # noqa: E731
    rc, out = bw("extra.csv", [R, X], PW[7])
    rec = rotations("repeat.example")
    check("a login saved for more sites than the stored one: its password is updated, the other site is named and not added, "
          "and the record holds the stored login's sites", rc == 0 and [x for x in lines(out).get("updated", []) if x.startswith("repeat.example ")
          and f"not added: {X}" in x] and len(rec) == 1 and rec[0].get("origins") == [R] and secrets()["repeat.example"]["origins"] == [R], (out, rec))

    # A 2FA code is held to the same, by its own sites: jane-both's is for one of the login's, and the other site's seed isn't it.
    seeds = "Title,URL,Username,Password,Notes,OTPAuth\n"
    rc, out = csv_import("code-a.csv", seeds + f"x,{A}/,jane,{PW[2]},,{SEED}\n")
    made = secrets().get("jane-both-otp", {})
    rc2, out2 = csv_import("code-b.csv", seeds + f"x,{B}/,jane,{PW[2]},,{SEED2}\n")
    check("a stored login's 2FA code isn't replaced by one saved for its other site, which gets a code of its own", rc == rc2 == 0
          and made.get("origins") == [A] and not rotations("jane-both-otp") and secrets().get("jane-both-otp-2", {}).get("origins") == [B], (out, out2))
    rc, out = csv_import("code-ab.csv", seeds + f"x,{A}/,jane,{PW[2]},,{SEED2}\nx,{A}/login,jane,{PW[2]},,{SEED3}\n")
    check("...nor when two imported logins have different ones for it", rc == 0
          and [x for x in lines(out).get("left", []) if x.startswith("jane-both-otp: ") and "different" in x] and not rotations("jane-both-otp"), out)
    rc, out = csv_import("code-a2.csv", seeds + f"x,{A}/,jane,{PW[2]},,{SEED2}\n")
    check("...one new seed saved for its site does replace it", rc == 0 and len(rotations("jane-both-otp")) == 1
          and rotations("jane-both-otp")[0].get("origins") == [A], out)

    # The dry run says what the real one does: while the vault is unlocked it knows the stored logins' names and sites.
    both = csv_file("dry.csv", "name,url,username,password,note\n" + "".join(f"x,{o}/,jane,{w},\n" for o, w in (
        (HTTPS % "dry-new", PW[8]), (A, PW[3]), (T1, PW[3]), (R, PW[8]))))
    before = vault_raw()
    rc, out = tty([BIN, "import-passwords", "--csv", both, "--dry-run"], [("Dry run", None)])
    rc2, out2 = tty([BIN, "import-passwords", "--csv", both], [("Vault passphrase", PASS + "\n")])
    d, w = lines(out), lines(out2)
    heads = lambda got_, what: [re.split(r":? ", re.sub(r"(jane-one), ", r"\1,", x), maxsplit=1)[0] for x in got_.get(what, [])]  # noqa: E731
    check("--dry-run, the vault unlocked: the same new, updated and left logins, by the same names, as the real run after it; no "
          "passphrase asked and nothing saved", rc == rc2 == 0 and "Vault passphrase" not in out
          and heads(d, "would import") == heads(w, "new") == ["dry-new.example"] and heads(d, "would update") == heads(w, "updated") == ["repeat.example"]
          and heads(d, "would leave") == heads(w, "left") == ["jane-both", "jane-one,jane-two"], (out, out2))
    check("...with the same reasons", d.get("would leave") == w.get("left"), (d, w))

    # Names run out of room for their number before they run out: 1,001 logins for one long host, each with a 2FA code.
    long_csv = csv_file("long.csv", seeds + "".join(f"x,https://{'h' * 56}.example/,user-{i},{PW[0]},,{SEED}\n" for i in range(1001)))
    p = ts.Pty([BIN, "import-passwords", "--csv", long_csv, "--dry-run"], env)
    try:
        rc = p.wait(120)
    except AssertionError as e:
        rc = str(e)
    p.close()
    names = re.findall(r"^  would import (\S+)  .*  \+ 2FA code as (\S+?)\r*$", p.text(), re.M)      # (a full terminal repeats a \r)
    names = [n for pair in names for n in pair]
    check("1,001 logins with 2FA codes for one long host: each gets a name of its own, at most 64 characters", rc == 0
          and len(names) == len(set(names)) == 2002 and max(map(len, names)) <= 64, (rc, len(names), p.text()[-300:]))

    # What's stored is looked at when the import writes, not when it started (another `set` may finish in between).
    race = csv_file("race.csv", f"name,url,username,password,note\nx,https://race.example/,jane,{PW[8]},\n")
    lock_path, vfile = os.path.join(vdir, "vault.lock"), os.path.join(vdir, "vault.json")
    was = open(vfile, "rb").read()
    rc, out = stored("race.example", [HTTPS % "other"], PW[9])
    now = open(vfile, "rb").read()
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(lock_fd, fcntl.LOCK_EX)
    open(vfile, "wb").write(was)
    p = ts.Pty([BIN, "import-passwords", "--csv", race], env)
    p.expect("Vault passphrase")
    p.send(PASS + "\n")
    p.expect("logins to bring in")          # it has read the vault once by now, and waits for its lock to write
    open(vfile, "wb").write(now)
    fcntl.flock(lock_fd, fcntl.LOCK_UN)
    os.close(lock_fd)
    rc2 = p.wait(60)
    out = p.text()
    outputs.append(out)
    p.close()
    s = secrets()
    check("a secret made while the import waited keeps its name and value: the imported login gets a name of its own", rc == rc2 == 0
          and s.get("race.example", {}).get("origins") == [HTTPS % "other"] and s.get("race.example-2", {}).get("origins") == [HTTPS % "race"]
          and value_of("race.example") == PW[9], (out, sorted(n for n in s if n.startswith("race"))))

    # A saved login is a stored one's by any of its addresses, not by its first alone.
    M1, M2, M3, M4, M5, M6, M7, M8 = (HTTPS % f"mix{i}" for i in range(1, 9))
    stored("mixed", [M1, M2], PW[1])
    rc, out = saved("mix.csv", [([M3, M2], "jane", PW[2], ""), ([M1, M2], "jane", PW[3], "")])
    check("two saved logins for a stored one's sites, one of them by its second address: their passwords differ, so the stored one is "
          "left as it is, nothing else comes in for its site, and the address it doesn't cover is said as not added", rc == 0
          and [x for x in lines(out).get("left", []) if x.startswith("mixed: ") and "different passwords" in x and f"(not added: {M3})" in x]
          and "Imported 0 new, updated 0, left 1 as they were" in out and not rotations("mixed") and value_of("mixed") == PW[1], out)
    stored("mixed-b", [M4], PW[1])
    rc, out = bw("mix-b.csv", [M5, M4], PW[4])
    check("a saved login whose second address is a stored one's: that password is updated, and its first address is said as not added, "
          "never stored beside it", rc == 0 and "Imported 0 new, updated 1" in out and f"(not added: {M5})" in out and value_of("mixed-b") == PW[4]
          and not [n for n, x in secrets().items() if M5 in x["origins"]], out)
    stored("mixed-c", [M7], PW[1])
    rc, out = saved("mix-c.csv", [([M6, M7], "jane", PW[2], ""), ([M6, M8], "jane", PW[3], ""), ([M7], "jane", PW[4], "")])
    check("an earlier saved login that another one for its first address replaces still counts for its other address", rc == 0
          and [x for x in lines(out).get("left", []) if x.startswith("mixed-c: ") and "different passwords" in x] and value_of("mixed-c") == PW[1]
          and [x for x in lines(out).get("new", []) if x.startswith("mix6.example ") and f"(not added: {M7})" in x], out)

    # Codes: each by its own sites, whatever becomes of its login's password.
    def last_import():
        return [x for x in (json.loads(l) for l in open(alog)) if x.get("op") == "import_passwords"][-1]

    L1, L2 = HTTPS % "coded-one", HTTPS % "coded-two"
    stored("coded", [L1, L2], PW[1])
    rc, out = csv_import("coded.csv", seeds + f"x,{L1}/,jane,{PW[2]},,{SEED}\n")
    rec = last_import()
    check("a login that's left as it is: the 2FA code saved with it comes in all the same, on a line of its own, and is counted", rc == 0
          and [x for x in lines(out).get("left", []) if x.startswith("coded: ") and f"isn't for {L2}" in x]
          and [x for x in lines(out).get("new", []) if x.startswith("coded-otp: ") and L1 in x and L2 not in x]
          and secrets().get("coded-otp", {}).get("origins") == [L1] and "left 1 as they were; 2FA codes: 1 new, updated 0, left 0." in out
          and (rec.get("left"), rec.get("totp_changed"), rec.get("totp_left")) == (1, 1, 0), (out, rec))
    check("...with the seed that was saved", seed_of("coded-otp") == SEED)
    rc, out = csv_import("coded2.csv", seeds + f"x,{L1}/,jane,{PW[2]},,{SEED2}\nx,{L2}/,jane,{PW[3]},,\n")
    check("...and is its own from then on: a new seed for its site replaces it, though the login's two passwords differ", rc == 0
          and [x for x in lines(out).get("left", []) if x.startswith("coded: ") and "different passwords" in x]
          and [x for x in lines(out).get("updated", []) if x.startswith("coded-otp: ")] and len(rotations("coded-otp")) == 1
          and seed_of("coded-otp") == SEED2 and "coded-otp-2" not in secrets(), out)

    S1, S2, S3, S4 = (HTTPS % f"seed{i}" for i in range(1, 5))
    stored("seeded", [S1, S2], PW[1])
    two = seeds + "".join(f"x,{o}/,jane,{PW[1]},,{SEED}\n" for o in (S1, S2))
    rc, out = csv_import("seeded.csv", two)
    rc2, out2 = csv_import("seeded.csv", two)
    check("one 2FA seed saved for each of a login's two sites: one code, for both; the same again changes nothing", rc == rc2 == 0
          and {n: x["origins"] for n, x in secrets().items() if n.startswith("seeded-otp")} == {"seeded-otp": [S1, S2]} and not rotations("seeded-otp")
          and "2FA codes: 1 new, updated 0, left 0." in out and "2FA codes: 0 new, updated 0, left 1." in out2, (out, out2))
    rc, out = csv_import("seeded2.csv", seeds + f"x,{S1}/,jane,{PW[1]},,{SEED3}\n")
    check("...a new seed saved for one of that code's sites leaves it as it is, naming the other", rc == 0 and not rotations("seeded-otp")
          and [x for x in lines(out).get("left", []) if x.startswith("seeded-otp: ") and f"isn't for {S2}" in x]
          and last_import().get("totp_left") == 1, (out, last_import()))
    stored("seeded-less", [S3], PW[1])
    rc, out = bw("seeded3.csv", [S4, S3], PW[1], SEED2)
    check("a new 2FA code gets only sites its login covers; the other it was saved for is said as not added", rc == 0
          and secrets().get("seeded-less-otp", {}).get("origins") == [S3] and f"(not added: {S4})" in out
          and not [n for n, x in secrets().items() if S4 in x["origins"]], (out, secrets().get("seeded-less-otp")))

    # What --site leaves out brings nothing in, and is counted once.
    O1, O2, O3 = (HTTPS % f"only{i}" for i in range(1, 4))
    stored("sited", [O1, O2], PW[1])
    rc, out = saved("sited.csv", [([O1], "jane", PW[1], ""), ([O2, O3], "jane", PW[1], SEED)], "--site", "only1.example")
    check("a saved login --site leaves out: neither its 2FA code nor a site of it comes in or is named", rc == 0
          and not [n for n in secrets() if n.startswith("sited-otp")] and "2FA code" not in out and O3 not in out
          and "1: not one of the --site hosts" in out, (out, sorted(n for n in secrets() if n.startswith("sited"))))
    csv_import("sited2.csv", seeds + f"x,{O2}/,jane,{PW[1]},,{SEED}\n")
    n = len(rotations("sited-otp"))
    rc, out = csv_import("sited3.csv", seeds + f"x,{O1}/,jane,{PW[1]},,\nx,{O2}/,jane,{PW[1]},,{SEED2}\n", "--site", "only1.example")
    check("...nor does it change a code that's there", rc == 0 and secrets().get("sited-otp", {}).get("origins") == [O2] and len(rotations("sited-otp")) == n
          and seed_of("sited-otp") == SEED, out)
    sha = f"otpauth://totp/x?secret={SEED}&algorithm=SHA256"
    rc, out = csv_import("sited4.csv", seeds + f"x,{O1}/,jane,{PW[1]},,\nx,{O2}/,jane,{PW[1]},,{sha}\n", "--site", "only1.example")
    check("...nor is a seed this vault can't use counted on top", rc == 0 and "1: not one of the --site hosts" in out and "2FA seed" not in out, out)

    # What's printed to change what was left is whole: run as printed, it changes the value and nothing else.
    cmddir = os.path.join(td, "cmd")
    os.makedirs(cmddir)
    open(os.path.join(cmddir, "metacomputer"), "w").write(f'#!/bin/sh\n[ "$1" = secrets ] || exit 99\nshift\nexec {shlex.quote(BIN)} "$@"\n')
    os.chmod(os.path.join(cmddir, "metacomputer"), 0o755)
    ZSH, BASH = ("/bin/zsh", "-f", "-c"), ("/bin/bash", "--norc", "-c")

    def printed(out):
        return re.findall(r"^  (metacomputer secrets set .*?)\r*$", out, re.M)

    def as_printed(cmd, *answers, shell=ZSH):
        """The command in a shell, exactly as the import printed it."""
        return tty([*shell, cmd], [("Vault passphrase", PASS + "\n"), *answers], extra={"PATH": cmddir + ":" + env["PATH"]})

    def settings():
        """Everything a person set on each secret, its value aside."""
        return {n: {k: x.get(k) for k in ("kind", "origins", "username", "approval", "projects")} for n, x in secrets().items()}

    K1, K2, folder = HTTPS % "keep", HTTPS % "keep-more", os.path.join(td, "Jo's $HOME folder")
    who = "o'brien !1 \"$USER\"+x@example.com"
    os.makedirs(folder)
    saved("keep.csv", [([K1, K2], who, PW[1], SEED)])
    for name, kind, more, ans in (("keep.example", "password", ["--username", who], [("Password for", PW[1] + "\n"), ("same password again", PW[1] + "\n")]),
                                  ("keep.example-otp", "totp", [], [("TOTP seed for", SEED + "\n")])):
        rc, out = tty([BIN, "set", name, "--kind", kind, *[x for o in secrets()[name]["origins"] for x in ("--origin", o)], *more, "--approval", "each",
                       "--project", folder, "--replace"], [("Vault passphrase", PASS + "\n"), *ans])
        check(f"(a {kind} that asks before each use, for one project's folder)", rc == 0 and secrets()[name].get("projects") == [os.path.realpath(folder)], out)
    was = settings()
    rc, out = saved("keep2.csv", [([K1], who, PW[2], SEED2), ([K2], who, PW[3], SEED3)])
    cmds = printed(out)
    check("a login and a 2FA code that were left: the command that changes each is printed, by its name", rc == 0
          and [c.split()[3] for c in cmds] == ["keep.example", "keep.example-otp"] and settings() == was, out)
    ran = [as_printed(c, *a, shell=sh) for c, a, sh in zip(cmds, ([("Password for keep.example: ", PW[4] + "\n"), ("same password again", PW[4] + "\n")],
                                                                   [("TOTP seed for keep.example-otp", SEED3 + "\n")]), (ZSH, BASH))]
    check("...run as printed, each changes the value and nothing else: the sites, username, approval and project are what they were, and "
          "the code is still that login's", len(ran) == 2 and all(rc_ == 0 and "No longer tied" not in o for rc_, o in ran) and settings() == was
          and all([x for x in rotations(n) if not x.get("imported_from")][1:] for n in ("keep.example", "keep.example-otp")),
          (cmds, [o[-300:] for _, o in ran], settings().get("keep.example"), settings().get("keep.example-otp")))
    rc, out = saved("keep3.csv", [([K1, K2], who, PW[4], SEED)])
    check("...the next import finds both: the login unchanged, the code given its new seed", rc == 0 and "Imported 0 new, updated 0, left 1" in out
          and [x for x in rotations("keep.example-otp") if x.get("imported_from")] and "keep.example-otp-2" not in secrets(), out)
    B1 = HTTPS % "bare"
    tty([BIN, "set", "bare", "--kind", "password", "--origin", "http://localhost:80", "--origin", B1],
        [("Vault passphrase", PASS + "\n"), ("Password for", PW[1] + "\n"), ("same password again", PW[1] + "\n")])
    was = settings()
    rc, out = chrome_import([("http://localhost:80/a", "", PW[2], 0), (B1 + "/", "", PW[3], 0)])
    cmds = printed(out)
    ran = [as_printed(c, ("Password for bare: ", PW[2] + "\n"), ("same password again", PW[2] + "\n")) for c in cmds]
    check("...so does the one for a login with no username that doesn't ask, one of its sites http://localhost on port 80", len(ran) == 1
          and ran[0][0] == 0 and settings() == was and was["bare"]["approval"] == "session" and value_of("bare") == PW[2], (out, ran, was.get("bare")))
    D = HTTPS % "dash"
    chrome_import([(D + "/a", "-dash", PW[1], 0)])
    rc, out = chrome_import([(D + "/a", "-dash", PW[2], 0), (D + "/b", "-dash", PW[3], 0)])
    check("...and for one whose username no command line takes, what to run instead", rc == 0
          and [x for x in lines(out).get("left", []) if x.startswith("dash.example: ")] and not printed(out)
          and "metacomputer secrets delete dash.example" in out, out)

    # One saved login for two stored ones: neither changes, and whose its 2FA code is can't be told.
    P1, P2, P3 = (HTTPS % f"pair{i}" for i in range(1, 4))
    stored("pair-a", [P1], PW[1])
    stored("pair-b", [P2], PW[2])
    pair = BW_HEAD + f',,login,x,,,0,"{P3}/,{P1}/,{P2}/",jane,{PW[3]},{SEED}\n'
    was = settings()
    rc0, out0 = csv_import("pair.csv", pair, "--dry-run")
    rc, out = csv_import("pair.csv", pair)
    left, cmds, rec = lines(out).get("left", []), printed(out), last_import()
    check("a saved login for two stored ones, its first address neither's: both are left and named, nothing comes in, and the address "
          "neither covers is said as not added", rc == 0 and [x for x in left if x.startswith("pair-a, pair-b: ") and f"(not added: {P3})" in x]
          and "Imported 0 new, updated 0, left 2 as they were" in out and settings() == was and not rotations("pair-a") and not rotations("pair-b"), out)
    check("...its 2FA code is left on a line of its own that names both, and counted", [x for x in left if x.startswith("2FA code for pair-a, pair-b: ")
          and P1 in x and P2 in x and P3 not in x] and "2FA codes: 0 new, updated 0, left 1." in out and rec.get("totp_left") == 1, (out, rec))
    check("...and the dry run said both, the same way", rc0 == 0 and lines(out0).get("would leave") == left and len(left) == 2, (out0, left))
    new = [c for c in cmds if "--kind totp" in c]
    ran = [as_printed(c, ("TOTP seed for", SEED + "\n")) for c in new]
    name = new[0].split()[3] if new else ""
    rc, out = csv_import("pair.csv", pair)
    check("...with the command that stores it by hand, asking before each use; once that's done, the next import has nothing to say of it",
          [c.split()[3] for c in cmds[:2]] == ["pair-a", "pair-b"] and len(ran) == 1 and ran[0][0] == 0 and "--replace" not in new[0]
          and settings().get(name) == {"kind": "totp", "origins": [P1, P2], "username": None, "approval": "each", "projects": None}
          and rc == 0 and "2FA code" not in out and "pair-a, pair-b: " in out, (cmds, ran, out))
    rc, out = bw("pair2.csv", [P1, P2], PW[3], sha)
    check("a seed this vault can't use, on a login that's left: counted, and it isn't said that the login comes in", rc == 0
          and "1: a 2FA seed this vault can't use" in out and "comes in" not in out, out)

    # --- import-session: a site's cookies ------------------------------------------------------------------
    r = client("import-session", "--browser", "chrome", "--site", "github.com", "--name", "gh", "--vm", "ivm", "--to-profile", "work")
    check("import-session without a terminal: refused", r.returncode != 0 and "own terminal" in r.stderr, r.stderr)
    rc, out = tty([BIN, "import-session", "--browser", "chrome", "--name", "gh", "--vm", "ivm", "--to-profile", "work"], [("", None)])
    check("import-session needs at least one --site (no 'every site')", rc == 64, out)
    rc, out = tty([BIN, "import-session", "--browser", "chrome", "--site", "github.com", "--name", "gh", "--vm", "ivm", "--to-profile",
                   "work", "--dry-run"], [("Dry run", None)])
    check("import-session --dry-run: cookie counts per host, says plainly that localStorage isn't imported, no values",
          rc == 0 and "github.com  1 cookie" in out and ".github.com  1 cookie" in out and "localStorage" in out
          and "not imported" in out and COOKIE_GH not in out and "Vault passphrase" not in out, out)
    rc, out = tty([BIN, "import-session", "--browser", "chrome", "--site", "github.com", "--name", "gh", "--vm", "ivm", "--to-profile",
                   "work"], [("Vault passphrase", PASS + "\n")])
    sealed = os.path.join(vdir, "sessions", "gh.sealed")
    check("import-session: the site's cookies (only its own) sealed as a session for a VM profile", rc == 0 and "Sealed 2 cookies" in out
          and os.path.exists(sealed) and not any(v.encode() in open(sealed, "rb").read() for v in (COOKIE_GH, "user_session"))
          and not any(v in out for v in VALUES), out)
    lj = json.loads(client("list", "--json").stdout or "{}")
    gh = next((x for x in lj.get("sessions", []) if x["name"] == "gh"), {})
    check("list: the session, kind cookies, its sites and source, approval each", gh.get("kind") == "cookies" and gh.get("sites") == ["github.com"]
          and gh.get("source") == "chrome:Default" and gh.get("approval") == "each" and gh.get("profile") == "work", gh)
    rc, out = tty([BIN, "import-session", "--browser", "chrome", "--profile", "Profile 3", "--site", "github.com", "--name", "old",
                   "--vm", "ivm", "--to-profile", "work"], [("Vault passphrase", PASS + "\n")])
    check("a cookie store older than version 24 (values without their domain) is refused, nothing sealed", rc != 0
          and "version 24" in out and not os.path.exists(os.path.join(vdir, "sessions", "old.sealed")), out)
    rc, out = tty([BIN, "import-session", "--browser", "chrome", "--profile", "Profile 4", "--site", "github.com", "--name", "relabeled",
                   "--vm", "ivm", "--to-profile", "work"], [("Vault passphrase", PASS + "\n")])
    check("a cookie relabeled from .google.com to github.com (its encrypted value names another domain) stops the import, nothing sealed",
          rc != 0 and "another domain" in out and not os.path.exists(os.path.join(vdir, "sessions", "relabeled.sealed")), out)
    rc, out = tty([BIN, "import-session", "--browser", "chrome", "--site", "google.com", "--name", "g", "--vm", "ivm", "--to-profile", "work"],
                  [("Vault passphrase", PASS + "\n")])
    check("a site whose cookies reach an identity provider (google.com) needs --allow-identity-provider", rc != 0
          and "identity provider" in out and "--allow-identity-provider" in out and not os.path.exists(os.path.join(vdir, "sessions", "g.sealed")), out)
    rc, out = tty([BIN, "import-session", "--browser", "chrome", "--site", "google.com", "--name", "g", "--vm", "ivm", "--to-profile", "work",
                   "--allow-identity-provider"], [("Vault passphrase", PASS + "\n")])
    check("...with it, sealed and marked: every load asks", rc == 0 and "always" in out, out)
    rc, out = tty([BIN, "import-session", "--browser", "chrome", "--site", "localhost", "--name", "local", "--vm", "ivm", "--to-profile", "work"],
                  [("Vault passphrase", PASS + "\n")])
    check("import-session for a local test site", rc == 0, out)
    rc, out = tty([BIN, "import-session", "--browser", "chrome", "--site", "github.com", "--name", "gh", "--vm", "ivm", "--to-profile", "work"],
                  [("Vault passphrase", PASS + "\n")])
    check("a session name that exists needs --replace", rc != 0 and "--replace" in out, out)

    # loading: asks, then the VM's loader gets each value encrypted with the VM's Chrome key
    n = len(calls())
    proc = background("session", "load", "gh", "--vm", "ivm")
    u.expect("the cookies imported for github.com")
    u.expect("Type gh to allow")
    u.send("gh\n")
    rc, out, _ = finish(proc)
    got = json.load(open(os.path.join(stubdir, "loaded-cookies.json"))) if os.path.exists(os.path.join(stubdir, "loaded-cookies.json")) else {}
    load_cmd = calls()[-1]["argv"][-1] if len(calls()) > n else ""
    ok_enc = True
    for c in got.get("cookies", []):
        plain = cbc(LINUX_KEY, bytes.fromhex(c["enc"])[3:], decrypt=True)
        plain_h = cbc(LINUX_KEY, bytes.fromhex(c["enc_hashed"])[3:], decrypt=True)
        want = {"user_session": COOKIE_GH, "_gh_sess": COOKIE_GH + "2"}.get(c["name"])
        ok_enc &= plain.decode() == want and plain_h == hashlib.sha256(c["host_key"].encode()).digest() + want.encode() and "value" not in c
    check("session load of imported cookies: asks, runs the cookie loader as the desktop user, each value encrypted with the VM's key "
          "(with and without the domain hash), no plaintext value sent", rc == 0 and calls()[-1]["kind"] == "cookies:load"
          and calls()[-1]["user"] == "cua" and "mcomp-cookie-load" in load_cmd and len(got.get("cookies", [])) == 2 and ok_enc, (out, got))
    rc, out = tty([BIN, "session", "policy", "g", "--approval", "session"], [("Vault passphrase", PASS + "\n")])
    proc = background("session", "load", "g", "--vm", "ivm")
    u.expect("Type g to allow")
    u.send("no\n")
    rc2, out2, _ = finish(proc)
    check("an identity provider's session asks at every load, even with policy 'session'", rc == 0 and rc2 == 2, (out, out2))
    rc, out = tty([BIN, "session", "policy", "local", "--approval", "session"], [("Vault passphrase", PASS + "\n")])
    r = client("session", "load", "local", "--vm", "ivm")
    check("an ordinary imported session with policy 'session' loads into its VM without asking", r.returncode == 0, r.stdout + r.stderr)
    open(os.path.join(stubdir, "load-leak-next"), "w").close()
    r = client("session", "load", "local", "--vm", "ivm")
    last = json.loads(open(alog).read().splitlines()[-1])
    check("a cookie load that fails after the VM got the cookies reports the vault's own words, never the VM's error output",
          r.returncode != 0 and LEAK not in r.stdout + r.stderr and "open it once in page-mode Chrome" in r.stdout + r.stderr
          and LEAK not in open(alog).read() and last.get("op") == "session_load" and last.get("result") != "ok", (r.stdout, r.stderr))

    # --site: only the cookies those sites get, filtered on the Mac
    rc, out = tty([BIN, "import-session", "--browser", "chrome", "--site", "github.com", "--site", "localhost", "--name", "multi",
                   "--vm", "ivm", "--to-profile", "work"], [("Vault passphrase", PASS + "\n")])
    check("import-session for two sites", rc == 0 and "Sealed 3 cookies" in out, out)
    proc = background("session", "load", "multi", "--vm", "ivm", "--site", "localhost")
    try:
        u.expect("only the cookies for localhost", timeout=10)
        u.expect("Type multi to allow")
        u.send("multi\n")
    except AssertionError:
        pass
    rc, out, _ = finish(proc)
    got2 = json.load(open(os.path.join(stubdir, "loaded-cookies.json")))
    last = json.loads(open(alog).read().splitlines()[-1])
    check("session load --site localhost: the question names that scope, and only localhost's cookie goes to the VM (and the audit says so)",
          rc == 0 and [c["host_key"] for c in got2.get("cookies", [])] == ["localhost"] and js(out).get("cookies") == 1
          and last.get("op") == "session_load" and last.get("sites") == ["localhost"], (out, got2, last))
    r = client("session", "load", "multi", "--vm", "ivm", "--site", "bank.example")
    check("--site outside what the session holds is refused before anything is sent", r.returncode == 2 and "only, not bank.example" in r.stdout + r.stderr,
          r.stdout + r.stderr)

    # What a load would do is shown whole wherever it can be allowed (here, in `requests`, in macOS's dialog), or it isn't asked.
    def load_for(sites, name="multi", vm="ivm"):
        """A load of a session's cookies for these sites: the request it files (empty when it ends without one), and the command."""
        proc = background("session", "load", name, "--vm", vm, *sum((["--site", x] for x in sites), []))
        while proc.poll() is None:
            waiting = json.loads(client("requests", "--json").stdout or "{}").get("requests")
            if waiting:
                return waiting[0], proc
            time.sleep(0.2)
        return {}, proc
    under = [f"{x * 60}.{y * 60}.github.com" for x, y in ("ab", "cd", "ef")]
    n = len(calls())
    req, proc = load_for([*under, "localhost"])
    if req:
        client("deny", req["id"])
    rc, out, _ = finish(proc)
    check("a load for more sites than can be shown whole isn't asked: the last one, and the computer it's for, would be allowed unseen",
          not req and rc == 2 and "fewer sites" in js(out).get("reason", "") and not [c for c in calls()[n:] if c["kind"] == "cookies:load"],
          (req.get("summary"), rc, out))
    fits = [under[0], f"{'g' * 60}.{'h' * 30}.github.com"]
    req, proc = load_for(fits)
    rc, out = tty([BIN, "approve", req.get("id", "0" * 8), "--passphrase"], [("Vault passphrase", PASS + "\n")]) if req else (999, "")
    if rc:
        client("deny", req.get("id", "0" * 8))
    rc2, out2, _ = finish(proc)
    whole = f"load the sealed session multi into profile work (only the cookies for {', '.join(fits)}) on VM ivm, asked by "
    check("...one that fits is listed whole, and can be approved with the passphrase", req.get("summary", "").startswith(whole) and rc == rc2 == 0
          and whole in out.replace("\r\n", ""), (req.get("summary"), rc, out[-600:], out2))
    rc, out = tty([BIN, "import-session", "--browser", "chrome", "--site", "localhost", *sum((["--site", x] for x in under), []), "--name", "many",
                   "--vm", "ivm", "--to-profile", "work"], [("Vault passphrase", PASS + "\n")])
    at = len(u.text())
    proc = background("session", "load", "many", "--vm", "ivm")
    u.expect("Type many to allow")
    u.send("many\n")
    rc2, out2, _ = finish(proc)
    check("a load of all a session holds asks, however many sites it was imported for, and names the profile and the computer", rc == rc2 == 0
          and "the cookies imported for 4 sites" in u.text()[at:] and "into profile work on VM ivm?" in u.text()[at:], (rc, rc2, out2, u.text()[at:][:900]))
    # The profile's cookie store is looked at before anyone is asked, and the provider of a computer elsewhere before that look: its second
    # answer here, which names another computer, is no answer, or doesn't come until the command is stopped (from a pipe nobody writes to).
    asked, second, far = (os.path.join(td, x) for x in ("far-asked", "far-second", "far-standin"))
    open(far, "w").write(f"#!/bin/sh\n[ \"$1\" = check ] || exit 0\necho asked >> {asked}\n"
                         f"if [ $(wc -l < {asked}) = 2 ]; then exec cat {second}; fi\necho '{{\"id\": \"far-0001\"}}'\n")
    os.chmod(far, 0o755)
    open(os.path.join(sshdir, "computer-id"), "w").write("a" * 64 + "\n")
    rc, out = tty([BIN, "bind", "farvm", "--port", "22", "--host", "127.0.0.1", "--host-key-alias", "mcomp-farvm", "--tunnel", far,
                   "--tunnel-arg=proxy", "--tunnel-id", "far-0001", "--tunnel-check-arg=check", "--host-key-line", hostkey, "--fill-key",
                   sshdir + "/fill", "--fill-user", "mcfill", "--ops-key", sshdir + "/ops", "--ops-user", "cua"],
                  [("Type yes to pin", "yes\n"), ("Vault passphrase", PASS + "\n")])
    check("bind a computer behind its provider's tunnel", rc == 0, out)
    for says, want, why, what in (('{"id": "far-9999"}\n', 2, "isn't the one bound", "names another computer"),
                                  ("try later\n", 4, "couldn't be asked", "can't say which computer it is")):
        open(second, "w").write(says)
        n = len(calls())
        req, proc = load_for([], vm="farvm")
        if req:
            client("deny", req["id"])
        rc, out, _ = finish(proc)
        check(f"a load whose provider {what} at the look at the profile's cookie store: refused there, and nobody is asked", not req
              and rc == want and why in js(out).get("reason", "") and len(calls()) == n, (req.get("summary"), rc, out))
        for f in (asked, second):
            os.remove(f)
    open(os.path.join(stubdir, "remember-session-next"), "w").close()       # (the look's ssh ends with a status that no step uses)
    n = len(calls())
    req, proc = load_for([])
    if req:
        client("deny", req["id"])
    rc, out, _ = finish(proc)
    check("...and one whose look comes to nothing in the VM: it ends there, and nobody is asked", not req and rc == 4
          and "the VM couldn't load it" in js(out).get("reason", "") and [c["kind"] for c in calls()[n:]] == ["session:leak"],
          (req.get("summary"), rc, out, [c["kind"] for c in calls()[n:]]))
    os.mkfifo(second)
    n, t0 = len(open(alog).read().splitlines()), time.time()
    proc = background("session", "load", "multi", "--vm", "farvm")
    while proc.poll() is None and time.time() - t0 < 60 and not (os.path.exists(asked) and len(open(asked).readlines()) == 2):
        time.sleep(0.05)
    there = proc.poll() is None
    proc.send_signal(signal.SIGINT)
    rc, out, _ = finish(proc)
    ops = [(x["op"], x["result"]) for x in map(json.loads, open(alog).read().splitlines()[n:])]
    check("...and one that's stopped (Ctrl-C) during that look ends there: nobody is asked", there and rc == 4 and ops == [("session_load", "cancelled")],
          (there, rc, out, ops))

    # replacing keeps an identity provider's mark
    rc, out = tty([BIN, "import-session", "--browser", "chrome", "--site", "localhost", "--name", "g", "--vm", "ivm", "--to-profile", "work",
                   "--replace"], [("Vault passphrase", PASS + "\n")])
    lj = json.loads(client("list", "--json").stdout or "{}")
    g2 = next((x for x in lj.get("sessions", []) if x["name"] == "g"), {})
    check("replacing an identity provider's session keeps its mark (and approval each)", rc == 0 and g2.get("identity_provider") is True
          and g2.get("approval") == "each", (out, g2))

    # what was allowed for a session never covers the one that replaces it
    put_local = ["import-session", "--browser", "chrome", "--site", "localhost", "--name", "local", "--vm", "ivm", "--to-profile", "work", "--replace"]
    rc, out = tty([BIN, "rule", "add", "--session", "local", "--project", td, "--for", "1h", "--passphrase"], [("Vault passphrase", PASS + "\n")])
    rid = (re.findall(r"Rule ([0-9a-f]{8})", out) or ["-"])[0]
    rc2, out2 = tty([BIN, *put_local], [("Vault passphrase", PASS + "\n")])
    left = json.loads(client("rule", "list", "--json").stdout or "{}").get("rules")
    recs = [x.get("result") for x in (json.loads(l_) for l_ in open(alog)) if x.get("op") == "rule_remove" and x.get("rule_id") == rid]
    check("import-session --replace: the unattended rule for the session it replaces goes, which is said and recorded", rc == rc2 == 0
          and f"({rid})" in out2 and left == [] and recs == ["ok"], (rid, out2[-600:], left, recs))

    def asks():
        """Whether a load of the session `local` asks (answered `local unlock`)."""
        proc, asked, t0 = background("session", "load", "local", "--vm", "ivm"), False, time.time()
        while not asked and proc.poll() is None and time.time() - t0 < 60:
            try:
                asked = u.expect("Type local to allow", timeout=0.3)
                u.send("local unlock\n")
            except AssertionError:
                pass
        finish(proc)
        return asked

    def saved():
        return next((x.get("saved_at") for x in json.loads(client("list", "--json").stdout or "{}").get("sessions", []) if x["name"] == "local"), None)
    seconds = lambda t: int(time.mktime(time.strptime(t[:19], "%Y-%m-%dT%H:%M:%S")))  # noqa: E731
    clocks = clockshift.Clocks(os.path.join(td, "clocks"), BIN)
    for _ in range(8):                      # (again if the second one was saved just as the second turned, before its date was held)
        tty([BIN, *put_local], [("Vault passphrase", PASS + "\n")])
        first, stood, t0 = saved(), (asks(), asks()), time.time()
        p = ts.Pty([clocks.program, *put_local], dict(env, **clocks.env))
        p.expect("Vault passphrase")
        p.send(PASS + "\n")
        while not p.eof and time.time() - t0 < 60:      # its date stays in the second the first one was saved in
            clocks.set(date=seconds(first) - int(time.time()))
            time.sleep(0.01)
        rc = p.wait(60)
        p.close()
        if saved() == first:
            break
    again = asks()
    check("...and so does an answer that stood for it (`NAME unlock`), also when both were saved in the same second", rc == 0 and saved() == first
          and stood == (True, False) and again, (rc, first, saved(), stood, again))
    stood = [asks()]
    rc, out = tty([BIN, "session", "policy", "local", "--approval", "each"], [("Vault passphrase", PASS + "\n")])
    stood += [asks(), asks()]
    rc2, _ = tty([BIN, "session", "delete", "local"], [("Vault passphrase", PASS + "\n")])
    rc3, _ = tty([BIN, *put_local], [("Vault passphrase", PASS + "\n")])
    stood.append(asks())
    check("...session policy --approval each ends that answer, and says so; a session imported under a deleted one's name asks too",
          rc == rc2 == rc3 == 0 and "approvals already given for it have ended" in out and stood == [False, True, False, True], (out[-300:], stood))
    # An earlier version left the rule for a session it deleted.
    rc, out = tty([BIN, "rule", "add", "--session", "local", "--project", td, "--for", "1h", "--passphrase"], [("Vault passphrase", PASS + "\n")])
    rid = (re.findall(r"Rule ([0-9a-f]{8})", out) or ["-"])[0]
    t0 = time.time()
    while int(time.time()) == int(t0):          # (times are kept to the second)
        time.sleep(0.05)
    for cmd in (["session", "delete", "local"], put_local):
        tty([BIN, *cmd], [("Vault passphrase", PASS + "\n")], extra={"MCOMP_VAULT_TEST_KEEP_RULES": "1"})
    was = [x.get("id") for x in json.loads(client("rule", "list", "--json").stdout or "{}").get("rules", [])]
    rc2, out2 = tty([BIN, "session", "policy", "local", "--approval", "session"], [("Vault passphrase", PASS + "\n")])
    left = json.loads(client("rule", "list", "--json").stdout or "{}").get("rules")
    check("a rule an earlier version left for a session it deleted goes the next time the passphrase is typed, not on to the one that has its "
          "name now", rc == rc2 == 0 and was == [rid] and left == [] and rid in out2, (rid, was, left, out2[-400:]))

    # the loader itself, against a VM-side profile made here
    loader = shlex.split(load_cmd[load_cmd.index("exec python3"):])[4] if "exec python3" in load_cmd else ""
    vroot = os.path.join(td, "vmroot")
    vdb = os.path.join(vroot, "work", "Default", "Network", "Cookies")
    make_cookies(vdb, [("github.com", "user_session", "old-dummy-value"), ("keep.example", "k", "Dummy-keep")], key=LINUX_KEY)

    def run_loader(data, profile="work"):
        return subprocess.run([sys.executable, "-I", "-c", loader, vroot, profile], input=json.dumps(data).encode(), capture_output=True, timeout=60)

    r = run_loader(got)
    db = sqlite3.connect(vdb)
    rows = {(h, nme): v for h, nme, v in db.execute("SELECT host_key, name, encrypted_value FROM cookies")}
    db.close()
    dec = {k: cbc(LINUX_KEY, v[3:], decrypt=True) for k, v in rows.items()}
    check("loader: the cookies go into the profile's own store, replacing the same host/name/path, keeping the others",
          r.returncode == 0 and json.loads(r.stdout).get("cookies") == 2
          and dec.get(("github.com", "user_session")) == hashlib.sha256(b"github.com").digest() + COOKIE_GH.encode()
          and ("keep.example", "k") in dec and len(rows) == 3, (r.stderr, list(rows)))
    r = run_loader(got, profile="missing")
    check("loader: a profile the driver never opened is refused with what to do (exit 6)", r.returncode == 6 and b"open it once" in r.stderr, r.stderr)
    make_cookies(os.path.join(vroot, "keyring", "Default", "Network", "Cookies"), [("a.example", "x", "y")], key=LINUX_KEY)
    kdb = sqlite3.connect(os.path.join(vroot, "keyring", "Default", "Network", "Cookies"))
    kdb.execute("UPDATE cookies SET encrypted_value = ?", (b"v11" + b"\x00" * 32,))
    kdb.commit()
    kdb.close()
    r = run_loader(got, profile="keyring")
    check("loader: a store encrypted with a keyring is refused", r.returncode == 5 and b"keyring" in r.stderr, r.stderr)
    os.symlink(os.path.join(vroot, "work"), os.path.join(vroot, "linked"))
    r = run_loader(got, profile="linked")
    check("loader: a profile folder that is a symbolic link is refused", r.returncode == 5 and b"symbolic link" in r.stderr, r.stderr)

    u.send("\x03")
    u.wait(15)

    # Where the unlock terminal takes no typed answers, a question is as whole as anywhere: this one's first line is over 400 characters,
    # and where the cookies go comes last in it.
    long = [f"{x * 60}.{y * 36}.github.com" for x, y in ("kl", "mn", "pq")]
    rc, out = tty([BIN, "import-session", "--browser", "chrome", "--site", "github.com", "--site", long[0], "--name", "near", "--vm", "ivm",
                   "--to-profile", "work"], [("Vault passphrase", PASS + "\n")])
    u = ts.Pty([BIN, "unlock", "--for", "1h", "--touch-id"], dict(env, MCOMP_VAULT_TEST_LISTENERS=my_name, MCOMP_VAULT_TEST_PROMPT_TIMEOUT="30",
                                                                TMUX="/tmp/tmux-test/default,1,0", MCOMP_VAULT_TEST_LOCAL_AUTH="wait"))
    procs.append(u)
    u.expect("Vault passphrase: ")
    u.send(PASS + "\n")
    u.expect("unlocked until")
    for _ in range(600):
        if os.path.exists(sock):
            break
        time.sleep(0.05)
    req, proc = load_for(long[1:], "near")
    if req:
        u.expect("typed answers are refused here")
    client("deny", req.get("id", "0" * 8))
    rc2, out2, _ = finish(proc)
    client("lock")
    u.wait(15)
    check("inside tmux, a load's question is shown whole too: every site it's for, the profile and the computer", rc == 0 and bool(req) and rc2 == 2
          and f"only the cookies for {', '.join(long[1:])} (of those imported for" in u.text() and "into profile work on VM ivm?" in u.text(),
          (rc, req.get("summary"), rc2, out2, u.text()[-1500:]))

    # --- the audit log and every output -------------------------------------------------------------------
    text = open(alog).read()
    recs = [json.loads(l) for l in text.splitlines()]
    check("audit: each imported login (set/rotate with imported_from and a masked username), each import, each sealed session",
          any(x["op"] == "set" and x.get("imported_from", "").startswith("Chrome") and x.get("username_hint") for x in recs)
          and any(x["op"] == "rotate" and x.get("name") == "github.com" for x in recs)
          and sum(1 for x in recs if x["op"] == "import_passwords") >= 6
          and any(x["op"] == "import_session" and x.get("identity_provider") is True for x in recs), [x["op"] for x in recs][-20:])
    check("the audit log holds no values and no unmasked username", not any(v in text for v in VALUES + ["a.person@example.com", "dummy-user-qx7"]))
    leaked = [v for v in VALUES if any(v in o for o in outputs)]
    check(f"no value in the output of any of {len(outputs)} commands", not leaked, leaked)


if __name__ == "__main__":
    sys.exit(main())
