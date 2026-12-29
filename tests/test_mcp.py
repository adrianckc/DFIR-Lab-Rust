"""Actual protocol integration against the built Rust binary and fixed synthetic inputs."""
import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

sys.path.insert(0, str(Path(__file__).absolute().parents[1]))
import mcp_server as adapter

ROOT = adapter.ROOT
EXPECTED = {
    "journal": (8, 6, 2, 2),
    "auth": (7, 5, 0, 2),
    "audit": (10, 8, 1, 2),
}

class ReviewTests(unittest.TestCase):
    def test_direct_cli_parity(self):
        for fixture, counts in EXPECTED.items():
            name, _, flags = adapter.FIXTURES[fixture]
            with tempfile.TemporaryDirectory() as parent:
                case = Path(parent) / "case"
                receipt = Path(parent) / "receipt"
                subprocess.run([adapter.BINARY, "analyze", case, fixture, ROOT / "fixtures" / name, *flags, "--receipt", receipt], check=True, capture_output=True, timeout=15)
                subprocess.run([adapter.BINARY, "verify-v3", case, "--receipt", receipt], check=True, capture_output=True, timeout=15)
                report = json.loads((case / "report.json").read_text())
                actual = adapter.review(adapter.Request(fixture=fixture))
                self.assertEqual(actual["timeline"], [{k: x[k] for k in ("id", "utc", "kind", "missing")} for x in report["observations"]])
                self.assertEqual(actual["candidates"], report["candidates"])
                self.assertEqual(actual["issues"], report["issues"])
                self.assertEqual(tuple(actual["counts"][k] for k in ("physical_lines", "observations", "candidates", "issues")), counts)
                self.assertEqual(actual["integrity"]["receipt_trust"], "unsigned_ephemeral")
                self.assertTrue(actual["integrity"]["replay_verified"])
                self.assertTrue(actual["integrity"]["receipt_verified"])

    def test_cleanup_success_and_failure(self):
        seen = []
        original = adapter.command
        def track(binary, args, cwd, capture=False):
            seen.append(cwd)
            return original(binary, args, cwd, capture)
        with patch.object(adapter, "command", side_effect=track):
            adapter.review(adapter.Request(fixture="journal"))
        self.assertTrue(seen)
        self.assertTrue(all(not p.exists() for p in seen))
        def fail(binary, args, cwd, capture=False):
            seen.append(cwd)
            if args[0] == "verify-v3":
                raise subprocess.CalledProcessError(2, args)
            return original(binary, args, cwd, capture)
        with patch.object(adapter, "command", side_effect=fail):
            with self.assertRaises(subprocess.CalledProcessError):
                adapter.review(adapter.Request(fixture="journal"))
        self.assertTrue(all(not p.exists() for p in seen))

    def test_reject_modified_fixture_and_binary(self):
        with tempfile.TemporaryDirectory() as parent:
            folder = Path(parent)
            (folder / "fixtures").mkdir()
            (folder / "fixtures" / "v3-journal.jsonl").write_bytes(b"modified")
            with patch.object(adapter, "ROOT", folder), patch.object(adapter, "command") as run:
                with self.assertRaises(ValueError):
                    adapter.review(adapter.Request(fixture="journal"))
                run.assert_not_called()
            with patch.object(adapter, "BINARY", folder / "missing"):
                with self.assertRaises(OSError):
                    adapter.review(adapter.Request(fixture="journal"))
            large = folder / "large"
            large.write_bytes(b"x" * 8193)
            with self.assertRaises(ValueError):
                adapter.bounded_read(large, 8192)
    def test_reject_symlink(self):
        with tempfile.TemporaryDirectory() as parent:
            folder = Path(parent)
            large = folder / "target"
            large.write_bytes(b"synthetic")
            redirect = folder / "redirect"
            try:
                redirect.symlink_to(large)
            except OSError:
                self.skipTest("OS does not permit symlink creation")
            with self.assertRaises(ValueError):
                adapter.checked_path(redirect)

    def test_reject_wrong_version_and_timeout(self):
        def wrong(binary, args, cwd, capture=False):
            return subprocess.CompletedProcess(args, 0, b"dfir-lab 0.0.0")
        with patch.object(adapter, "command", side_effect=wrong) as run:
            with self.assertRaises(ValueError):
                adapter.review(adapter.Request(fixture="journal"))
            self.assertEqual(run.call_count, 1)
        with patch.object(adapter, "command", side_effect=subprocess.TimeoutExpired("fixed", 15)):
            with self.assertRaises(subprocess.TimeoutExpired):
                adapter.review(adapter.Request(fixture="journal"))

    def test_reparse_attribute_guard(self):
        from types import SimpleNamespace
        with patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=0o100600, st_file_attributes=0x400)):
            with self.assertRaises(ValueError):
                adapter.checked_path(adapter.BINARY)

    def test_actual_sdk_protocol(self):
        async def exercise():
            params = StdioServerParameters(command=sys.executable, args=["-I", str(ROOT / "mcp_server.py")], cwd=str(ROOT))
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = (await session.list_tools()).tools
                    self.assertEqual([t.name for t in tools], ["review_synthetic_case"])
                    self.assertFalse(tools[0].inputSchema["additionalProperties"])
                    self.assertEqual(set(tools[0].outputSchema["required"]), {"fixture", "synthetic_only", "integrity", "counts", "timeline", "candidates", "issues", "truncated", "warning"})
                    self.assertTrue(tools[0].annotations.readOnlyHint)
                    self.assertFalse(tools[0].annotations.openWorldHint)
                    self.assertFalse(tools[0].annotations.destructiveHint)
                    self.assertTrue(tools[0].annotations.idempotentHint)
                    for fixture in EXPECTED:
                        result = await session.call_tool(tools[0].name, {"request": {"fixture": fixture}})
                        self.assertFalse(result.isError, result)
                        self.assertEqual(result.structuredContent, adapter.review(adapter.Request(fixture=fixture)))
                        raw = json.dumps(result.structuredContent)
                        for forbidden in ("demofox", "synthetic-fox", "192.0.2.70", "report.html", "evidence.raw", str(ROOT)):
                            self.assertNotIn(forbidden, raw)
                    limited = await session.call_tool(tools[0].name, {"request": {"fixture": "journal", "limit": 1}})
                    self.assertFalse(limited.isError, limited)
                    self.assertTrue(limited.structuredContent["truncated"])
                    self.assertEqual(len(limited.structuredContent["timeline"]), 1)
                    for args in (
                        {"request": {"fixture": "../../PRIVATE"}},
                        {"request": {"fixture": "journal", "path": "../../PRIVATE"}},
                        {"request": {"fixture": "journal"}, "path": "../../PRIVATE"},
                        {"request": {"fixture": "journal", "limit": 33}},
                        {"request": {"fixture": "journal", "limit": 0}},
                        {"request": {"fixture": "journal", "limit": "1"}},
                        {}, {"request": "journal"},
                    ):
                        result = await session.call_tool(tools[0].name, args)
                        self.assertTrue(result.isError, args)
                        self.assertNotIn("PRIVATE", str(result))
        asyncio.run(asyncio.wait_for(exercise(), timeout=90))

if __name__ == "__main__":
    unittest.main()
