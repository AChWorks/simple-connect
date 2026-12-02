"""Installer wiring and checkout pin checks; never executes the root installer."""
import hashlib
from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import simple_connect as sc


class BootstrapTests(unittest.TestCase):
    def test_bootstrap_hash_matches_manager(self):
        repo = Path(__file__).resolve().parents[1]
        boot = (repo / "install.sh").read_text()
        expected = hashlib.sha256((repo / "simple_connect.py").read_bytes()).hexdigest()
        self.assertIn('MANAGER_SHA256="' + expected + '"', boot)
        self.assertIn(sc.WHEEL_SHA256, boot)
        self.assertIn('DEFAULT_MIRROR="https://helpe.ir/simple-connect"', boot)
        self.assertIn('if ( : </dev/tty ) 2>/dev/null; then', boot)

    def test_bootstrap_interactive_setup_and_menu_wiring(self):
        script = (Path(__file__).resolve().parents[1] / "install.sh").read_text()
        self.assertIn('while [[ -z "$role" ]]', script)
        # Invalid choices must stay in the selection loop and produce a
        # warning on stderr containing the valid shortcuts, regardless of copy.
        case = re.search(r'(?ms)^[ \t]*case "\$choice" in[ \t]*\n(.*?)^[ \t]*esac\b', script)
        self.assertIsNotNone(case, "Missing interactive choice dispatch")
        warning = re.search(r"""(?m)^[ \t]*\*\)[ \t]*printf[ \t]+(['"])([^\r\n]*?)\1[ \t]+>&2[ \t]*;;""",
                            case.group(1))
        self.assertIsNotNone(warning, "Invalid role choice must warn on stderr and retry")
        message = warning.group(2)
        self.assertRegex(message, r"^\[WARN\]\s+\S")
        for choice in ("1", "2", "0"):
            self.assertRegex(message, rf"\b{choice}\b")
        self.assertIn('/usr/bin/python3 "$temp/simple_connect.py" setup "$role"', script)
        self.assertIn('/usr/bin/python3 "$temp/simple_connect.py" <&3', script)
        self.assertIn('else\n    /usr/bin/python3 "$temp/simple_connect.py" setup', script)
