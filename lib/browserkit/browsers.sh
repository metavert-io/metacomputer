# metacomputer's browsers, as bash reads them: made from browsers/<name>/manifest.json by
# scripts/gen-browsers.py (don't edit by hand: its --check fails a copy that isn't current). Sourced by
# bin/metacomputer; data only, nothing runs.
MC_BROWSERS='firefox chrome webkit safari'
# `metacomputer browser default` takes these (their manifests' agent_default), and says them so:
MC_BROWSER_DEFAULTS='firefox chrome safari'
MC_BROWSER_DEFAULTS_OR='firefox|chrome|safari'
MC_BROWSER_DEFAULTS_LISTED='firefox | chrome | safari'
# what page and hybrid modes need (the browsers with page mode):
MC_BROWSER_PAGE='chrome'
