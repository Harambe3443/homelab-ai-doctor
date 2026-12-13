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

# direct dependencies pinned exactly; the generated requirements.txt carries a hash for every package
direct = [l for l in read("requirements.in").splitlines() if l.strip() and not l.startswith("#")]
assert direct and all(re.fullmatch(r"[A-Za-z0-9_.\-]+==\d+(\.\d+)+", l) for l in direct), direct
lock = read("requirements.txt")
pinned = re.findall(r"^([A-Za-z0-9_.\-]+)==\S+ \\$", lock, re.M)
assert len(pinned) >= len(direct) and all(d.split("==")[0].lower() in [p.lower() for p in pinned] for d in direct)
blocks = re.split(r"\n(?=[A-Za-z])", lock[lock.index(pinned[0]):])
assert all("--hash=sha256:" in b for b in blocks), [b for b in blocks if "--hash" not in b]
assert "--require-hashes" in read("Dockerfile") and "--require-hashes" in read(".github/workflows/docker.yml")
# the socket proxies are pinned by digest as well as tag
proxies = re.findall(r"image: (wollomatic/socket-proxy\S*)", read("docker-compose.yml"))
assert len(proxies) == 2 and all(re.fullmatch(r"wollomatic/socket-proxy:[\d.]+@sha256:[0-9a-f]{64}", p) for p in proxies), proxies

assert re.search(r"^FROM python:3\.12-slim@sha256:[0-9a-f]{64}$", read("Dockerfile"), re.M)
compose = read("docker-compose.yml")
img = re.search(r"image: (ghcr\.io/\S+)", compose).group(1)
assert re.search(r":v\d+\.\d+\.\d+$", img) and not img.endswith(":latest"), img
assert "Watchtower" in compose
# The pinned image is the newest release, so fixes in a new version are actually deployed
newest = re.search(r"^## \[(\d+\.\d+\.\d+)\]", read("CHANGELOG.md"), re.M).group(1)
assert img.endswith(":v" + newest), (img, newest)
assert img in read("README.md"), "README should show the same pinned image as docker-compose.yml"
print("ALL SUPPLY-CHAIN TESTS PASSED")
