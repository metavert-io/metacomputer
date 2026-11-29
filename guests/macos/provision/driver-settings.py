"""driver-settings.py HOME: Cua Driver's own settings for the desktop user (HOME/.cua-driver/config.json): its update
check off, kept with whatever the file already holds (its telemetry setting, from `cua-driver telemetry disable`).
Run by provision.sh as root with metacomputer's Python (-I); the file is then given to the user. The app is started
by LaunchServices, so an SSH command's environment never reaches it: its settings file does."""
import json
import os
import sys

home = sys.argv[1]
d = os.path.join(home, ".cua-driver")
os.makedirs(d, mode=0o700, exist_ok=True)
p = os.path.join(d, "config.json")
try:
    with open(p) as f:
        cfg = json.load(f)
    if not isinstance(cfg, dict):
        cfg = {}
except (OSError, ValueError):
    cfg = {}
cfg["update_check_enabled"] = False
tmp = p + ".tmp"
with open(tmp, "w") as f:
    json.dump(cfg, f, indent=2, sort_keys=True)
    f.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, p)
print("cua-driver settings:", ", ".join(f"{k}={v}" for k, v in sorted(cfg.items()) if not isinstance(v, (dict, list))))
