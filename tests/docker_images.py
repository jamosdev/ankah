"""Remove images that a test build leaves behind, and no others."""

import contextlib
import json
import subprocess


def _docker(*arguments):
    return subprocess.run(["docker", *arguments], capture_output=True, text=True)


def _identity(tag):
    found = _docker("image", "inspect", "--format", "{{.Id}}", tag)
    return found.stdout.strip() if found.returncode == 0 else None


def remove_unnamed(identity):
    """Remove an image that has no tag and no registry digest.

    `docker image rm ID` also deletes an image that has exactly one tag, so
    the names are checked first. Without --force, Docker itself refuses while
    any container, running or stopped, uses the image.
    """
    found = _docker("image", "inspect", "--format",
                    "[{{json .RepoTags}}, {{json .RepoDigests}}]", identity)
    if found.returncode or any(json.loads(found.stdout)):
        return False
    return _docker("image", "rm", identity).returncode == 0


@contextlib.contextmanager
def replacing(*tags):
    """Build TAGS inside this block, then remove the images they replaced."""
    before = {_identity(tag) for tag in tags} - {None}
    try:
        yield
    finally:
        for identity in sorted(before - {_identity(tag) for tag in tags}):
            remove_unnamed(identity)


def untag(*tags):
    """Remove TAGS. Docker deletes an image with its last tag."""
    for tag in tags:
        _docker("image", "rm", tag)
