"""Real PTY acceptance for disposable uninstalled, SERVER and CLIENT roles.

The child invokes the real role setup, menu, SSH key selection and configure
flow against isolated filesystem paths. External SSH/systemd/apt/nft operations
are blocked or simulated by role_pty_fixture.py; this is NOT a real-host test.
"""
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest

from role_pty_fixture import prepare_keys

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "role_pty_fixture.py"


class Session:
    def __init__(self, role: str, variant: str, width: int, *, seed: Path, color: bool = False):
        self.temp = tempfile.TemporaryDirectory(prefix="sc-role-pty-")
        self.root = Path(self.temp.name)
        self.master, slave = pty.openpty()
        self.transcript = b""
        self.cursor = 0
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 35, width, 0, 0))
        env = {**os.environ, "SC_PTY_FIXTURE_ROOT": str(self.root),
               "SC_PTY_FIXTURE_ROLE": role, "SC_PTY_FIXTURE_VARIANT": variant,
               "SC_PTY_FIXTURE_KEYS": str(seed),
               "TERM": "xterm-256color" if color else "dumb", "PYTHONUNBUFFERED": "1"}
        if color:
            env.pop("NO_COLOR", None)
        else:
            env["NO_COLOR"] = "1"
        self.proc = subprocess.Popen(
            [sys.executable, str(FIXTURE)],
            cwd=ROOT, stdin=slave, stdout=slave, stderr=slave,
            start_new_session=True, env=env,
        )
        os.close(slave)
        self.width = width
        self.color = color

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=4)
        os.close(self.master)
        self.temp.cleanup()

    def send(self, text: str):
        os.write(self.master, text.encode("utf-8"))

    def expect(self, needle: str, timeout: float = 15) -> str:
        pattern = needle.encode("utf-8")
        start = self.cursor
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            pos = self.transcript.find(pattern, start)
            if pos != -1:
                end = pos + len(pattern)
                segment = self.transcript[start:end].decode("utf-8", "replace")
                self.cursor = end
                return segment
            ready, _, _ = select.select([self.master], [], [], 0.12)
            if ready:
                try:
                    chunk = os.read(self.master, 32768)
                except OSError:
                    chunk = b""
                self.transcript += chunk
                if not chunk:
                    break
            if self.proc.poll() is not None and not ready:
                break
        raise AssertionError(
            f"{self.width}-col PTY missed {needle!r}, "
            f"process={self.proc.poll()}, recent={self.transcript[-3000:]!r}")

    def choose(self, option: str, until: str = "Press Enter to return to the menu") -> str:
        self.send(option + "\n")
        return self.expect(until)

    def back_to_menu(self):
        self.send("\n")
        return self.expect("\x1b[0m: " if self.color else "Choose:")

    def finish(self):
        self.send("0\n")
        rc = self.proc.wait(timeout=10)
        if rc != 0:
            raise AssertionError(
                f"Role fixture exited {rc}: {self.transcript[-2400:]!r}")

    def metadata(self, intro: str, field: str) -> str:
        match = re.search(r"(?m)^PTY_FIXTURE_" + re.escape(field) + r"=([^\r\n]+)", intro)
        if match is None:
            raise AssertionError(f"Missing role fixture field {field}: {intro[-2000:]!r}")
        return match.group(1)


class InstalledRolePTYTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        seed = tempfile.TemporaryDirectory(prefix="sc-role-pty-keys-")
        cls.addClassCleanup(seed.cleanup)
        cls.seed = Path(seed.name)
        prepare_keys(cls.seed)

    def test_narrow_dumb_terminal_full_menu_and_navigation(self):
        with Session("uninstalled", "none", 40, seed=self.seed) as session:
            main = session.expect("Choose:")
            self.assertIn("SIMPLE CONNECT", main)
            self.assertIn("NOT INSTALLED", main)
            self.assertNotIn("\x1b[", main)
            numbers = [int(value) for value in re.findall(r"(?m)^\s*(\d+)\)", main)]
            self.assertEqual(numbers, list(range(1, 13)) + [0])
            self.assertTrue(all(len(line) <= 39 for line in main.splitlines()))
            self.assertIn("Invalid option", session.choose("abc"))
            session.back_to_menu()
            access = session.choose("11", "Choose:")
            self.assertIn("SSH ACCESS", access)
            self.assertEqual([int(value) for value in re.findall(r"(?m)^\s*(\d+)\)", access)],
                             [1, 2, 3, 4, 0])
            self.assertIn("MAIN MENU", session.choose("0", "Choose:"))
            self.assertFalse((session.root / "etc" / "role").exists())
            session.finish()

    def test_server_installed_setup_repeat_menu12_and_algorithm_fallback(self):
        for width in (40, 80):
            for variant, expected in (("ed", "ED25519"), ("ec", "ECDSA"),
                                      ("rsa", "RSA"), ("none", "NO SAFE SUPPORTED")):
                with self.subTest(width=width, variant=variant), Session("server", variant, width, seed=self.seed) as s:
                    intro = s.expect("Choose:", timeout=25)
                    self.assertIn("PTY_FIXTURE_READY", intro)
                    self.assertIn("SERVER role installed", intro)
                    self.assertNotIn("\x1b[", intro)
                    self.assertIn(expected, intro)

                    repeated = s.choose("1")
                    self.assertIn("SERVER role installed", repeated)
                    self.assertIn(expected, repeated)
                    s.back_to_menu()
                    s.send("12\n")
                    default = s.expect("[y/N]")
                    self.assertIn(expected, default)
                    if variant != "none":
                        self.assertIn("UNVERIFIED", default)
                    else:
                        self.assertIn("NO SAFE SUPPORTED", default)
                    if variant != "none":
                        fp = s.metadata(intro, "FP")
                        self.assertIn(fp, default)
                    s.send("y\n")
                    advanced = s.expect("Press Enter to return to the menu")
                    self.assertIn("Public path:", advanced)
                    self.assertIn("Private pair:", advanced)
                    if variant == "ed":
                        self.assertIn("PAIR MATCH", advanced)
                    else:
                        self.assertIn("HOST KEY NOT READY", advanced)
                    if variant == "none":
                        self.assertIn("NO SAFE SUPPORTED", default)
                    s.back_to_menu()
                    denied = s.choose("3")
                    self.assertIn("CLIENT role", denied)
                    s.back_to_menu()
                    s.finish()

    def test_colored_role_pty_keeps_menu_order_and_plain_copy_ready_fingerprint(self):
        for width in (40, 80):
            with self.subTest(width=width), Session("server", "ed", width, seed=self.seed, color=True) as s:
                intro = s.expect("\x1b[0m: ", timeout=25)
                self.assertIn("\x1b[1;36m", intro)  # group headings
                self.assertIn("\x1b[1;31m", intro)  # destructive option
                # The escape sequence must never be spliced into a shortcut label.
                plain = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", intro)
                menu = plain[plain.index("MAIN MENU"):]
                values = [int(v) for v in re.findall(r"(?m)^\s+(\d+)\) ", menu)]
                self.assertEqual(values, list(range(1, 13)) + [0])
                s.send("12\n")
                display = s.expect("[y/N]")
                fp = s.metadata(intro, "FP")
                self.assertIn("\r\n" + fp + "\r\n", display,
                              "Public host fingerprint must stay a single copy-ready line.")
                self.assertIn("\x1b[1;33m", intro)  # caution in initial server summary
                s.send("n\n")
                s.expect("Press Enter to return to the menu")
                s.back_to_menu()
                s.finish()

    def test_client_bad_input_mismatch_retry_and_successful_reentry(self):
        for width in (40, 80):
            with self.subTest(width=width), Session("client", "ed", width, seed=self.seed) as s:
                intro = s.expect("Choose:", timeout=25)
                key = s.metadata(intro, "KEY")
                fp = s.metadata(intro, "FP")
                self.assertIn("Client installed (Direct/OFF)", intro)
                self.assertIn("DIRECT", intro)
                s.send("3\n")
                s.expect("1/5 SERVER")
                s.send("8.8.8.8\n")
                s.expect("2/5 SERVER")
                s.send("root\n")
                s.expect("3/5 SERVER")
                s.send("22022\n")
                s.expect("4/5 CLIENT")
                s.send("SHA256:" + "A" * 43 + "\n")
                mistake = s.expect("4/5 CLIENT")
                self.assertIn("SERVER host fingerprint", mistake)
                s.send("relative-key\n")
                invalid = s.expect("4/5 CLIENT")
                self.assertIn("Unsafe SSH identity path", invalid)
                s.send("ssh-ed25519 AAAA publickey\n")
                public = s.expect("4/5 CLIENT")
                self.assertIn("PUBLIC key text", public)
                s.send(key + "\n")
                s.expect("5/5 Trusted")
                s.send("SHA256:" + "A" * 43 + "\n")
                s.expect("Retry fingerprint entry?")
                s.send("n\n")
                cancelled = s.expect("Press Enter to return to the menu")
                self.assertIn("configuration cancelled", cancelled)
                self.assertFalse((s.root / "etc" / "config.json").exists())
                s.back_to_menu()
                s.send("3\n")
                s.expect("1/5 SERVER")
                s.send("8.8.8.8\n")
                s.expect("2/5 SERVER")
                s.send("root\n")
                s.expect("3/5 SERVER")
                s.send("22022\n")
                s.expect("4/5 CLIENT")
                s.send(key + "\n")
                s.expect("5/5 Trusted")
                s.send(fp + "\n")
                before_enrollment = s.expect("Authorize public-key enrollment")
                self.assertIn("host key pinned", before_enrollment)
                s.send("n\n")
                after_enrollment = s.expect("Test the remote SSH login")
                self.assertIn("enrollment cancelled", after_enrollment)
                s.send("n\n")
                done = s.expect("Press Enter to return to the menu")
                self.assertIn("Test HTTPS", done)
                conf = (s.root / "etc" / "ssh_config").read_text()
                self.assertIn("StrictHostKeyChecking yes", conf)
                self.assertIn("UpdateHostKeys no", conf)
                self.assertTrue((s.root / "etc" / "known_hosts").is_file())
                self.assertFalse((s.root / "enrollment-simulated").exists())
                s.back_to_menu()
                s.finish()

    def test_client_generation_needs_y_and_preserves_cancel_and_enrollment_choice(self):
        for width in (40, 80):
            with self.subTest(width=width), Session("client", "ed", width, seed=self.seed) as s:
                intro = s.expect("Choose:", timeout=25)
                fp = s.metadata(intro, "FP")
                dedicated = Path(s.metadata(intro, "DEDICATED"))
                s.send("3\n")
                s.expect("1/5 SERVER")
                s.send("8.8.8.8\n")
                s.expect("2/5 SERVER")
                s.send("root\n")
                s.expect("3/5 SERVER")
                s.send("22022\n")
                s.expect("4/5 CLIENT")
                s.send("\n")
                s.expect("[y/N]")
                s.send("\n")
                s.expect("4/5 CLIENT")
                self.assertFalse(dedicated.exists())
                s.send("-----BEGIN OPENSSH PRIVATE KEY-----\n")
                pasted = s.expect("4/5 CLIENT")
                self.assertIn("SSH key CONTENT", pasted)
                self.assertFalse(dedicated.exists())
                s.send("\n")
                s.expect("[y/N]")
                s.send("n\n")
                s.expect("4/5 CLIENT")
                self.assertFalse(dedicated.exists())
                s.send("\n")
                s.expect("[y/N]")
                s.send("y\n")
                new_key = s.expect("5/5 Trusted")
                self.assertIn("New SSH key created", new_key)
                self.assertTrue(dedicated.is_file())
                self.assertEqual(dedicated.stat().st_mode & 0o777, 0o600)
                s.send(fp + "\n")
                s.expect("Authorize public-key enrollment")
                s.send("y\n")
                enrolled = s.expect("Test the remote SSH login")
                self.assertIn("Public-key enrollment finished", enrolled)
                s.send("n\n")
                done = s.expect("Press Enter to return to the menu")
                self.assertIn("Test HTTPS", done)
                self.assertTrue((s.root / "enrollment-simulated").is_file())
                s.back_to_menu()
                s.finish()

    def test_client_cancel_ctrl_c_eof_and_non_tty_refusal(self):
        for width in (40, 80):
            with self.subTest(width=width), Session("client", "ed", width, seed=self.seed) as s:
                intro = s.expect("Choose:", timeout=25)
                s.send("3\n")
                s.expect("1/5 SERVER")
                s.send("b\n")
                cancelled = s.expect("Press Enter to return to the menu")
                self.assertIn("Setup cancelled", cancelled)
                s.back_to_menu()
                s.send("3\n")
                s.expect("1/5 SERVER")
                # Wait for the full prompt before interrupting input(), not its rendering.
                s.expect("(b=back): ")
                time.sleep(0.15)  # Let the child enter its blocking terminal read.
                s.proc.send_signal(signal.SIGINT)
                interrupted = s.expect("Press Enter to return to the menu")
                self.assertIn("Operation interrupted", interrupted)
                s.back_to_menu()
                self.assertFalse((s.root / "etc" / "config.json").exists())
                s.send("3\n")
                s.expect("1/5 SERVER")
                s.send("\x04")
                response = s.expect("Input ended")
                self.assertIn("Input ended", response)
                self.assertEqual(s.proc.wait(timeout=8), 0)
        with tempfile.TemporaryDirectory() as d:
            out = subprocess.run([sys.executable, str(FIXTURE)], cwd=ROOT,
                 env={**os.environ, "SC_PTY_FIXTURE_ROOT": d,
                      "SC_PTY_FIXTURE_ROLE": "client", "SC_PTY_FIXTURE_VARIANT": "ed", "SC_PTY_FIXTURE_KEYS": str(self.seed),
                      "NO_COLOR": "1", "TERM": "dumb"},
                 stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=25)
            self.assertEqual(out.returncode, 1, out.stderr[-1200:])
            self.assertIn("requires a terminal", out.stdout)


if __name__ == "__main__":
    unittest.main()
