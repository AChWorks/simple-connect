"""Hermetic checks for the shell mirror builder."""
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import subprocess
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build-mirror-bundle.sh"


class MirrorBundleTests(unittest.TestCase):
    def test_shell_builder_rejects_symlinked_dist_and_preserves_external_files(self):
        with TemporaryDirectory() as directory:
            root = Path(directory) / "checkout"
            scripts = root / "scripts"
            scripts.mkdir(parents=True)
            builder = scripts / SCRIPT.name
            shutil.copyfile(SCRIPT, builder)
            external = Path(directory) / "external"
            external.mkdir()
            (root / "dist").symlink_to(external, target_is_directory=True)
            files = {
                "foreign-sentinel": b"outside data untouched",
                "simple-connect-mirror.zip": b"do not overwrite ZIP",
                "simple-connect-mirror.zip.sha256": b"do not overwrite sidecar",
            }
            for name, data in files.items():
                (external / name).write_bytes(data)
            proc = subprocess.run(["bash", str(builder)], cwd=root, check=False,
                                  text=True, capture_output=True, timeout=5)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Unsafe dist output directory", proc.stderr)
            self.assertEqual({p.name: p.read_bytes() for p in external.iterdir()}, files)
