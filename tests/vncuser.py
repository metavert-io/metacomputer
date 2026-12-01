"""The user's hands in the live view, for the VM tests: lib/rfb.py's client (a small VNC client that connects to a test
VM's live view the way Screen Sharing does, 127.0.0.1:VNC_PORT on this Mac, with the live-view password, and sends
pointer and key events, nothing else). x11vnc turns them into XTest events on the X server's core pointer and keyboard,
so this is the same path a person's clicks and keys take; it never reads the screen.

    with LiveView(port, password) as v:
        v.click(x, y)            # screen pixels of the VM's desktop
        v.type("text")           # ASCII letters, digits and punctuation, as keysyms
        v.key("Return")          # or "Tab", "Escape", "BackSpace", "ctrl+t"

The password is passed in by the caller (read from the test VM's own file) and kept only in this process: never in an
argument, output or log.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
from rfb import KEYSYMS, LiveView, VNCError, des_encrypt, vnc_response  # noqa: E402,F401
