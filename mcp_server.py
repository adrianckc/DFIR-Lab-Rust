"""Optional, local, synthetic-only DFIR MCP adapter."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from typing import Literal

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.fastmcp.server import Settings
from mcp.types import ToolAnnotations
from pydantic import BaseModel, ConfigDict, Field

ROOT = Path(os.path.abspath(__file__)).parent
VERSION = "dfir-lab 0.3.1"
BINARY = ROOT / "target" / "release" / ("dfir-lab.exe" if os.name == "nt" else "dfir-lab")
Fixture = Literal["journal", "auth", "audit"]
FIXTURES = {
    "journal": ("v3-journal.jsonl", "07771a65120bbfd4a6193c44510fb2781e44581cfc4dd8315bdc62dc0c6bb481", ()),
    "auth": ("v3-auth.txt", "492708592030f72dd37e5485c1c8f945d11c718ff58be440ee97a7e760e62703", ("--year", "2025", "--offset", "+08:00", "--boot", "lab-boot")),
    "audit": ("v3-audit.txt", "3368a984192fccd95bd6ee09e6caf46346949d2597ba70cd10987ef28934f2d1", ("--boot", "lab-boot")),
}
LIMIT = 32
MAX_REPORT = 128 * 1024
WARNING = "Synthetic review claims only; counts do not prove compromise, causation, command completion or safety. Unsigned receipt is not provenance or chain of custody."

class Request(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    fixture: Fixture
    limit: int = Field(default=LIMIT, ge=1, le=LIMIT)

class DerivedModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

class Integrity(DerivedModel):
    engine_version: Literal["dfir-lab 0.3.1"]
    replay_verified: Literal[True]
    receipt_verified: Literal[True]
    receipt_trust: Literal["unsigned_ephemeral"]

class Counts(DerivedModel):
    physical_lines: int = Field(ge=0, le=30_000)
    observations: int = Field(ge=0, le=LIMIT)
    candidates: int = Field(ge=0, le=LIMIT)
    issues: int = Field(ge=0, le=LIMIT)
    omitted_candidates: int = Field(ge=0, le=30_000)

class Observation(DerivedModel):
    id: str
    utc: str
    kind: str
    missing: list[str] = Field(max_length=5)

class Candidate(DerivedModel):
    id: str
    rule: str
    evidence: list[str] = Field(max_length=11)

class Issue(DerivedModel):
    id: str
    reason: str

class ReviewResult(DerivedModel):
    fixture: Fixture
    synthetic_only: Literal[True]
    integrity: Integrity
    counts: Counts
    timeline: list[Observation] = Field(max_length=LIMIT)
    candidates: list[Candidate] = Field(max_length=LIMIT)
    issues: list[Issue] = Field(max_length=LIMIT)
    truncated: bool
    warning: str

def checked_path(path: Path, directory: bool = False) -> Path:
    """Reject symlinks/reparse points, including ancestors, on trusted stable paths."""
    for entry in (path, *path.parents):
        info = entry.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("redirected path")
        if entry == path and not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
            raise ValueError("wrong file type")
        if entry != path and not stat.S_ISDIR(info.st_mode):
            raise ValueError("wrong parent type")
    return path

def bounded_read(path: Path, cap: int) -> bytes:
    checked_path(path)
    with path.open("rb") as stream:
        value = stream.read(cap + 1)
    if len(value) > cap:
        raise ValueError("size cap")
    return value

def command(binary: Path, args: list[str], cwd: Path, capture=False):
    # Trusted fixed executable; never invoke a shell or inherit credential variables.
    env = {key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR") if key in os.environ}
    return subprocess.run(
        [str(binary), *args], cwd=cwd, env=env, shell=False,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=15, check=True,
    )

def safe_token(value, pattern):
    if not isinstance(value, str) or re.fullmatch(pattern, value) is None:
        raise ValueError("invalid derived field")
    return value

def short_list(rows, size):
    if not isinstance(rows, list) or len(rows) > size:
        raise ValueError("invalid derived list")
    return rows

def project(report: dict, fixture: Fixture, limit: int) -> dict:
    observations = short_list(report["observations"], LIMIT)
    candidates = short_list(report["candidates"], LIMIT)
    issues = short_list(report["issues"], LIMIT)
    for number in (report["lines"], report["omitted_candidates"]):
        if type(number) is not int or not 0 <= number <= 30_000:
            raise ValueError("invalid count")
    line = r"L\d{6}"
    token = r"[a-z_]{1,48}"
    utc = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?\+00:00"
    return {
        "fixture": fixture,
        "synthetic_only": True,
        "integrity": {"engine_version": VERSION, "replay_verified": True, "receipt_verified": True, "receipt_trust": "unsigned_ephemeral"},
        "counts": {"physical_lines": report["lines"], "observations": len(observations), "candidates": len(candidates), "issues": len(issues), "omitted_candidates": report["omitted_candidates"]},
        "timeline": [{"id": safe_token(x["id"], line), "utc": safe_token(x["utc"], utc), "kind": safe_token(x["kind"], token), "missing": [safe_token(v, token) for v in short_list(x["missing"], 5)]} for x in observations[:limit]],
        "candidates": [{"id": safe_token(x["id"], r"C\d{4}"), "rule": safe_token(x["rule"], token), "evidence": [safe_token(v, line) for v in short_list(x["evidence"], 11)]} for x in candidates[:limit]],
        "issues": [{"id": safe_token(x["id"], line), "reason": safe_token(x["reason"], token)} for x in issues[:limit]],
        "truncated": any(len(rows) > limit for rows in (observations, candidates, issues)),
        "warning": WARNING,
    }

def review(request: Request) -> dict:
    filename, expected_hash, args = FIXTURES[request.fixture]
    raw = bounded_read(ROOT / "fixtures" / filename, 8192)
    if hashlib.sha256(raw).hexdigest() != expected_hash:
        raise ValueError("fixture mismatch")
    binary = checked_path(BINARY)
    # TemporaryDirectory owns this folder. Only the synthetic bytes are copied.
    with tempfile.TemporaryDirectory(prefix="dfir-mcp-") as directory:
        tmp = checked_path(Path(directory), directory=True)
        if command(binary, ["--version"], tmp, capture=True).stdout.strip() != VERSION.encode("ascii"):
            raise ValueError("wrong engine version")
        source = tmp / "fixture"
        source.write_bytes(raw)
        case, receipt = tmp / "case", tmp / "receipt.sha256"
        command(binary, ["analyze", str(case), request.fixture, str(source), *args, "--receipt", str(receipt)], tmp)
        command(binary, ["verify-v3", str(case), "--receipt", str(receipt)], tmp)
        report = json.loads(bounded_read(case / "report.json", MAX_REPORT))
        if report["source_sha256"] != expected_hash:
            raise ValueError("report fixture mismatch")
        result = project(report, request.fixture, request.limit)
        if len(json.dumps(result).encode("utf-8")) > 16 * 1024:
            raise ValueError("output cap")
    if Path(directory).exists():
        raise ValueError("temporary cleanup failed")
    return result

class StrictMCP(FastMCP):
    async def list_tools(self):
        tools = await super().list_tools()
        for tool in tools:
            tool.inputSchema["additionalProperties"] = False
        return tools

    async def call_tool(self, name, arguments):
        # SDK FastMCP normally accepts extras and may echo invalid arguments.
        # Reject them before SDK conversion or dispatch.
        try:
            if name != "review_synthetic_case" or not isinstance(arguments, dict) or set(arguments) != {"request"}:
                raise ValueError("invalid tool call")
            request = Request.model_validate(arguments["request"], strict=True)
        except Exception:
            raise ToolError("Invalid synthetic review request.") from None
        return await super().call_tool(name, {"request": request.model_dump()})

sdk_config = Settings.model_config
Settings.model_config = {**sdk_config, "env_file": None}
try:
    server = StrictMCP("DFIR Synthetic Review", log_level="WARNING")
finally:
    Settings.model_config = sdk_config

@server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                        idempotentHint=True, openWorldHint=False))
def review_synthetic_case(request: Request) -> ReviewResult:
    """Replay one bundled synthetic fixture using the local Rust binary; return bounded derived review fields."""
    try:
        return ReviewResult.model_validate(review(request))
    except Exception:
        raise ToolError("Synthetic review unavailable or rejected. Check the trusted local build and bundled fixtures.") from None

if __name__ == "__main__":
    server.run(transport="stdio")
