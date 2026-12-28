#!/usr/bin/env python3
"""Upstream-merge regression guardrail tests (Muse A1-A7 invariants).

Run automatically in CI and after every `git merge upstream/main` to catch
silent semantic regressions (e.g., upstream re-introducing an auto-update
hook call, re-enabling memory-merge/chatlog-rotate, or weakening security
primitives).
"""
import os
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MuseInvariantsTests(unittest.TestCase):
    def _read(self, rel):
        return (ROOT / rel).read_text(encoding="utf-8")

    def test_a1_no_automatic_update_or_subscribe_calls_in_hooks_or_dispatcher(self):
        for sh in (ROOT / "examples" / "muse-hook").glob("*.sh"):
            text = sh.read_text(encoding="utf-8")
            # Strip pure comments so explanatory comments never false-positive
            active = "\n".join(
                ln for ln in text.splitlines() if not ln.lstrip().startswith("#")
            )
            self.assertNotIn("version-check", active, sh.name)
            self.assertNotIn("update-to", active, sh.name)
            self.assertNotIn("subscribe", active, sh.name)
            self.assertNotIn("update-offer-check", active, sh.name)

    def test_a1_a6_agents_md_has_no_subscribe_triggers_or_chatlog_logging(self):
        agents = self._read("AGENTS.md")
        self.assertNotIn("subscribe_ask.json", agents)
        self.assertNotIn("ilink.py subscribe", agents)
        self.assertNotIn("ilink.py update-to", agents)
        self.assertNotIn("log the exchange", agents)
        self.assertNotIn("Write-back merge is automatic", agents)
        self.assertIn("read-snapshot", agents)
        self.assertIn("append-memory-event", agents)
        self.assertIn("ROLE_SWITCH", agents)

    def test_a2_a3_a5_dispatcher_tasks_contract(self):
        dispatch = self._read("examples/muse-hook/ilink-dispatch.sh")
        m = re.search(r'^TASKS="([^"]+)"', dispatch, re.MULTILINE)
        self.assertIsNotNone(m, "TASKS line missing in ilink-dispatch.sh")
        tasks = m.group(1).split()
        self.assertIn("media-prune", tasks)
        self.assertIn("context-refresh", tasks)
        self.assertNotIn("memory-merge", tasks)
        self.assertNotIn("chatlog-rotate", tasks)
        active = "\n".join(
            ln for ln in dispatch.splitlines() if not ln.lstrip().startswith("#")
        )
        self.assertNotIn("DUE:memory-merge", active)
        self.assertNotIn("rotate-chatlog", active)
        self.assertIn("prune-state", active)

    def test_a7_hook_scripts_enforce_umask_077_and_lf_line_endings(self):
        for sh in (ROOT / "examples" / "muse-hook").glob("*.sh"):
            raw = sh.read_bytes()
            self.assertNotIn(b"\r", raw, f"CRLF found in {sh.name}")
            self.assertIn("umask 077", raw.decode("utf-8"), f"umask 077 missing in {sh.name}")
        for py in list(ROOT.glob("*.py")) + list((ROOT / "tests").glob("*.py")):
            self.assertNotIn(b"\r", py.read_bytes(), f"CRLF found in {py.name}")

    def test_a7_upstream_security_primitives_present_in_ilink(self):
        src = self._read("ilink.py")
        for symbol in (
            "class _NoRedirectHandler",
            "def _validate_upload_url",
            "def _validate_media_url",
            "def _atomic_write",
            "os.O_EXCL",
            "os.fsync",
            "import muse_ext",
        ):
            self.assertIn(symbol, src, f"missing security primitive: {symbol}")

    def test_b2_a7_and_upstream_sync_docs_exist(self):
        for rel in (
            "docs/muse-window-rotation.md",
            "docs/backup-inventory.md",
            "docs/UPSTREAM_SYNC.md",
        ):
            self.assertTrue((ROOT / rel).is_file(), f"missing doc: {rel}")

    def test_v134_b_level_risk_mitigations_present(self):
        agents = self._read("AGENTS.md")
        for needle in (
            "seen_corrupt_failing",
            "ledger_corrupt",
            "downlink_dead",
            "daemon_stale",
            '"mixed_roles":true',
            "ONLY\n  merge newer messages whose `role` matches",
            "end the turn\n    immediately without calling `ilink-warm-wait.sh`",
        ):
            self.assertIn(needle, agents, f"AGENTS.md missing v1.3.4 mitigation: {needle!r}")
        watch = self._read("examples/muse-hook/ilink-watch.sh")
        self.assertIn('[[ "$out" == SEEN_CORRUPT* ]]', watch)
        self.assertIn('[ -z "$out" ] || [[ "$out" == POLL_ERROR* ]]', watch)
        self.assertIn("DOWNLINK_DEAD=", watch)
        self.assertIn('wake "downlink_dead"', watch)
        self.assertIn("pending_mixed_roles", watch)
        self.assertIn("proc_pending_cross_role", watch)
        self.assertIn(r'\"mixed_roles\":true', watch)


if __name__ == "__main__":
    unittest.main()
