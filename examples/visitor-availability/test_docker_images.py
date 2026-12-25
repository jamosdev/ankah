"""Check that test builds remove only the images nothing else needs.

Builds empty images on the local Docker daemon and exercises
tests/docker_images.py. A failure means that a test run leaves its images
behind, or deletes an image that a tag or a container still uses. Fix the
helper, or the caller that names the wrong tags.
"""
import os
import subprocess
import sys
import unittest
import uuid

from compose import ROOT

sys.path.append(str(ROOT / "tests"))
from docker_images import replacing, untag  # noqa: E402


def docker(*arguments, **kwargs):
    return subprocess.run(["docker", *arguments], check=True, capture_output=True, text=True, **kwargs).stdout.strip()


def exists(identity):
    return subprocess.run(["docker", "image", "inspect", identity], capture_output=True).returncode == 0


class DockerImagesTests(unittest.TestCase):
    def setUp(self):
        self.name = "ankah-image-cleanup-test-" + uuid.uuid4().hex
        self.tag = self.name + ":local"
        self.built = []
        self.addCleanup(self.remove_all)
        self.old = self.build("old")

    def remove_all(self):
        for identity in self.built:
            subprocess.run(["docker", "image", "rm", "--force", identity], capture_output=True)

    def build(self, version):
        # A provenance attestation holds a timestamp, which can change the ID.
        docker("build", "--tag", self.tag, "-", env={**os.environ, "BUILDX_NO_DEFAULT_ATTESTATIONS": "1"},
               input=f'FROM scratch\nLABEL test={self.name} version={version}\nCMD ["/none"]\n')
        identity = docker("image", "inspect", "--format", "{{.Id}}", self.tag)
        self.built.append(identity)
        return identity

    def rebuild(self, version="new"):
        with replacing(self.tag, self.name + ":never-built"):
            new = self.build(version)
        self.assertTrue(exists(new))
        return new

    def test_replaced_image_is_removed(self):
        self.assertNotEqual(self.rebuild(), self.old)
        self.assertFalse(exists(self.old))

    def test_replaced_image_is_removed_after_a_failed_build(self):
        with self.assertRaises(ZeroDivisionError), replacing(self.tag):
            self.build("new")
            raise ZeroDivisionError
        self.assertFalse(exists(self.old))

    def test_unchanged_build_keeps_its_image(self):
        self.assertEqual(self.rebuild("old"), self.old)

    def test_replaced_image_with_one_other_tag_is_kept(self):
        docker("tag", self.old, self.name + ":evidence")
        self.rebuild()
        self.assertTrue(exists(self.name + ":evidence"))

    def test_replaced_image_of_a_stopped_container_is_kept(self):
        container = docker("create", self.tag)
        self.addCleanup(docker, "rm", container)
        self.rebuild()
        self.assertTrue(exists(self.old))

    def test_image_goes_with_its_last_tag(self):
        docker("tag", self.old, self.name + ":frozen")
        untag(self.name + ":frozen")
        self.assertTrue(exists(self.old))
        untag(self.tag)
        self.assertFalse(exists(self.old))


if __name__ == "__main__":
    if {"-h", "--help"}.intersection(sys.argv[1:]):
        print(__doc__)
        raise SystemExit
    unittest.main()
