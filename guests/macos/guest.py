"""macOS's Python hooks (lib/guestkit; guests/README.md).

admin_password() is called by lib/hostkit/computer.py for a macOS VM on a Mac host (the guest's admin_password
feature): the setup admin's typeable password, made on the controlling Mac so its approvals can be typed from there
(the host's build takes it as it is: build.sh gs_macos_lume_seed). The same shape as build.sh's gs_macos_password:
four words from words.txt and two digits, joined by hyphens. Nothing here writes a file or prints it."""
import os
import re
import secrets

WORDS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "words.txt")
SHAPE = re.compile(r"[a-z]+(?:-[a-z]+){3}-[0-9]{2}")


def admin_password():
    with open(WORDS, encoding="ascii") as f:
        words = [w.strip() for w in f if w.strip()]
    if len(words) < 256 or not all(re.fullmatch(r"[a-z]{2,12}", w) for w in words):
        raise ValueError("guests/macos/words.txt isn't a list of 256 or more short lowercase words")
    pw = "-".join(secrets.choice(words) for _ in range(4)) + f"-{secrets.randbelow(100):02d}"
    if not SHAPE.fullmatch(pw):
        raise ValueError("the setup admin's password isn't the shape it should be")
    return pw
