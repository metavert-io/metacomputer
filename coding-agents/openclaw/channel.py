"""OpenClaw's distribution: ClawHub (clawhub.ai), OpenClaw's skill registry, lists the metacomputer skill
(skills/metacomputer, as it is: ClawHub's listing is the skill's own name and description). Nothing is copied or written
for it here; at each release its owner publishes the tag's skill again (RELEASE). OpenClaw users get the MCP server and
both skills from metacomputer's installer, or from the Agent Plugins package (`openclaw plugins install
<checkout>/agent-plugin --force`)."""

COPIES = []
WRITTEN = []
LINK_TOPS = ()
# After a release's tag (scripts/release.sh --tag prints these: scripts/release-channels.py).
RELEASE = [
    {"channel": "ClawHub (clawhub.ai, OpenClaw's skill registry): the metacomputer skill",
     "steps": ["clawhub login",
               "d=$(mktemp -d) && git archive {TAG} skills/metacomputer | tar -x -C \"$d\" && clawhub skill publish "
               "\"$d/skills/metacomputer\" --slug metacomputer --name metacomputer --version {VERSION} --tags latest "
               "--changelog \"metacomputer {VERSION}\" --source-repo {REPO} --source-commit {COMMIT} --source-ref {TAG} "
               "--source-path skills/metacomputer --dry-run --json",
               "The same publish without --dry-run --json, then: clawhub logout"]},
]
