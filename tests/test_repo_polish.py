"""Item 8: SECURITY.md, CHANGELOG.md and screenshot placeholders."""
import os
import re

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
read = lambda p: open(os.path.join(ROOT, p)).read()  # noqa: E731

sec = read("SECURITY.md")
for must in ("## Supported versions", "Report a vulnerability", "private vulnerability reporting",
             "Acknowledgement:** within 7 days"):
    assert must in sec, must
log = read("CHANGELOG.md")
assert re.search(r"^## \[1\.0\.0\] - \d{4}-\d{2}-\d{2}$", log, re.M)
for must in ("Safer network defaults", "wollomatic/socket-proxy", "Portainer", "Prompt-injection", "Supply chain",
             "non-root user 10001", "non-ASCII", "Authorization: Bearer"):
    assert must in log, must
readme = read("README.md")
top = readme[:readme.index("## How it works")]
assert "TODO(screenshots)" in top and "docs/report-page.png" in top and "docs/notification.png" in top
assert top.count("<!--") == 1 and top.count("-->") == 1   # placeholders stay hidden until uncommented
assert "SECURITY.md" in readme and "CHANGELOG.md" in readme
print("ALL REPO-POLISH TESTS PASSED")
