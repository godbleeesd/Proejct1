"""Offline smoke test for the installed CLI in the default Docker image."""

import json
import os
import shutil
import subprocess
from pathlib import Path


def cli(*args):
    return subprocess.check_output(["sbomfuzz", *args], text=True)


assert shutil.which("claude") is None, "default image must not include Claude Code"
assert not os.getenv("CLAUDE_CODE_OAUTH_TOKEN")
assert not os.getenv("ANTHROPIC_API_KEY")

# A missing executable cannot be remedied by sharing an account token.
for command in ("generate", "run"):
    error = subprocess.run(["sbomfuzz", command, "unused.json"], text=True, capture_output=True)
    assert error.returncode == 1 and "Claude Code CLI not found" in error.stderr, error.stderr
    assert "OAUTH_TOKEN" not in error.stderr

# Even a broken provider setting must not affect commands that never use it.
os.environ["CLAUDE_BIN"] = '"'
sample = "/examples/sample-bom.json"
rows = json.loads(cli("list", sample, "--json"))
assert len(rows) == 5
cli("plan", sample, "-o", "plan.json")
plan = json.loads(Path("plan.json").read_text())
assert len(plan["components"]) == 4
assert plan["skipped"][0]["component"]["name"] == "lodash"

cli("report", "plan.json", "-o", "report")
results = json.loads(Path("report/report.json").read_text())["components"]
statuses = {r["component"]["name"]: r["status"] for r in results}
assert statuses == {"toml": "missing", "jsoup": "missing", "cjson": "missing",
                    "zlib": "missing", "lodash": "skipped"}, statuses
markdown = Path("report/report.md").read_text()
assert "missing" in markdown and "skipped" in markdown
assert "Claude" not in markdown and "subscription" not in markdown
print("Offline CLI checks passed: list, plan, report")
