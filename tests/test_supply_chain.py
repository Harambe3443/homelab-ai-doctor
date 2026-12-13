"""Item 5: pinned actions and images, least-privilege CI, provenance/SBOM, Dependabot, exact versions."""
import os
import re

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
read = lambda p: open(os.path.join(ROOT, p)).read()  # noqa: E731

wf = read(".github/workflows/docker.yml")
uses = re.findall(r"uses:\s*(\S+)(.*)", wf)
assert uses, "no actions found"
for ref, rest in uses:
    assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), f"not pinned to a full SHA: {ref}"
    assert re.match(r"\s*#\s*v\d+\.\d+\.\d+", rest), f"missing version comment: {ref}"
top = wf.split("jobs:")[0]
assert re.search(r"^permissions:\n  contents: read\n", top, re.M) and "packages: write" not in top
test_job, publish_job = wf.split("  publish:")[0].split("  test:")[1], wf.split("  publish:")[1]
assert "packages: write" not in test_job and "packages: write" in publish_job
assert "provenance: true" in publish_job and "sbom: true" in publish_job
assert "type=semver,pattern=v{{version}}" in publish_job   # so :v1.0.0 tags exist

dep = read(".github/dependabot.yml")
for eco in ("github-actions", "pip", "docker"):
    assert re.search(rf"package-ecosystem: {eco}\n\s+directory: /\n\s+schedule:\n\s+interval: weekly", dep), eco

reqs = [l for l in read("requirements.txt").splitlines() if l.strip()]
assert reqs and all(re.fullmatch(r"[A-Za-z0-9_.\-]+==\d+(\.\d+)+", l) for l in reqs), reqs

assert re.search(r"^FROM python:3\.12-slim@sha256:[0-9a-f]{64}$", read("Dockerfile"), re.M)
compose = read("docker-compose.yml")
img = re.search(r"image: (ghcr\.io/\S+)", compose).group(1)
assert re.search(r":v\d+\.\d+\.\d+$", img) and not img.endswith(":latest"), img
assert "Watchtower" in compose and "v1.0.0" in read("README.md")
print("ALL SUPPLY-CHAIN TESTS PASSED")
