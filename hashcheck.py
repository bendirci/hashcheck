#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""hashcheck — hash local files and look up their SHA-256 on VirusTotal.

Exit codes:
  0  all files processed without hard errors (rate limits only fail with --strict)
  1  at least one lookup failed, or rate limit hit with --strict
  2  usage / missing API key / no files / CSV write error
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

try:
    import requests
except ImportError:
    print("Install requests first: python -m pip install requests", file=sys.stderr)
    raise SystemExit(1)

# Enable ANSI colors on Windows consoles
if os.name == "nt":
    os.system("")

RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"

VT_URL = "https://www.virustotal.com/api/v3/files/{}"
CACHE_FILE = Path.home() / ".vt_hash_cache.json"
CACHE_TTL_HOURS = 24
DEFAULT_DELAY = 15.0  # matches free-tier 4 req/min


# ---------- core ----------
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_cache() -> dict:
    try:
        data = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {}


def save_cache(cache: dict) -> None:
    """Write cache atomically with owner-only permissions (0600)."""
    try:
        CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(CACHE_FILE.parent), prefix=".vt_hash_cache.", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as tmp:
                json.dump(cache, tmp, indent=2)
            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                pass
            os.replace(tmp_name, CACHE_FILE)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    except OSError:
        pass


def cache_valid(entry: dict) -> bool:
    if not isinstance(entry, dict):
        return False
    try:
        age = datetime.now() - datetime.fromisoformat(entry["ts"])
        return age.total_seconds() < CACHE_TTL_HOURS * 3600
    except (KeyError, ValueError, TypeError):
        return False


def cache_usable(entry: dict | None) -> bool:
    """True if entry is fresh and has a usable payload."""
    if not cache_valid(entry):
        return False
    payload = entry.get("payload") if isinstance(entry, dict) else None
    if not isinstance(payload, dict):
        return False
    return payload.get("message") == "No report found" or "malicious" in payload


def vt_lookup(file_hash: str, api_key: str, cache: dict | None = None):
    if cache is not None and file_hash in cache and cache_usable(cache[file_hash]):
        entry = cache[file_hash]
        payload = entry["payload"]
        if payload.get("message") == "No report found":
            return "cached_unknown", payload
        return "cached", payload

    try:
        r = requests.get(
            VT_URL.format(file_hash),
            headers={"x-apikey": api_key},
            timeout=30,
        )
    except requests.RequestException as e:
        return "error", f"Network error: {e}"

    if r.status_code == 404:
        payload = {"message": "No report found"}
        if cache is not None:
            cache[file_hash] = {"ts": datetime.now().isoformat(), "payload": payload}
        return "unknown", payload
    if r.status_code == 401:
        return "error", "API key rejected — check it was copied correctly"
    if r.status_code == 429:
        retry_after_raw = r.headers.get("Retry-After")
        retry_after = None
        if retry_after_raw:
            try:
                retry_after = float(retry_after_raw)
            except ValueError:
                retry_after = None
        msg = "Rate limit reached — try again later"
        if retry_after is not None:
            msg += f" (Retry-After: {retry_after:g}s)"
        return "rate_limited", {"message": msg, "retry_after": retry_after}

    try:
        r.raise_for_status()
        attrs = r.json()["data"]["attributes"]
        stats = attrs.get("last_analysis_stats", {})
        engines = attrs.get("last_analysis_results", {})
        payload = {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "undetected": stats.get("undetected", 0),
            "harmless": stats.get("harmless", 0),
            "name": attrs.get("meaningful_name", ""),
            "type": attrs.get("type_description", ""),
            "engines": {
                name: info.get("result") or info.get("category", "")
                for name, info in engines.items()
                if info.get("category") in ("malicious", "suspicious")
            },
        }
        if cache is not None:
            cache[file_hash] = {"ts": datetime.now().isoformat(), "payload": payload}
        return "found", payload
    except (requests.RequestException, ValueError, KeyError) as e:
        return "error", f"Report unreadable: {e}"


# ---------- cli ----------
def collect_files(paths: list[str], folder: str | None) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()

    def add(p: Path):
        try:
            key = p.resolve()
        except OSError:
            key = p
        if key not in seen:
            seen.add(key)
            files.append(p)

    for raw in paths:
        path = Path(raw)
        if path.is_file():
            add(path)
        else:
            print(f"{DIM}Skip (not found): {raw}{RESET}", file=sys.stderr)

    if folder:
        folder_path = Path(folder)
        if not folder_path.is_dir():
            print(f"{DIM}Skip (folder not found): {folder}{RESET}", file=sys.stderr)
        else:
            for p in sorted(folder_path.rglob("*")):
                if p.is_file():
                    add(p)

    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hashcheck",
        description="Hash local files and look up their SHA-256 on VirusTotal. "
                    "Only the hash is sent — never the file. "
                    "Exit code 1 on hard errors (or rate limits with --strict).",
    )
    parser.add_argument("files", nargs="*", help="Files to check")
    parser.add_argument("--folder", help="Recursively add all files in a folder")
    parser.add_argument("--api-key", help="VirusTotal API key "
                                          "(or set VT_API_KEY env var)")
    parser.add_argument("--csv", help="Write results to a CSV file")
    parser.add_argument("--no-cache", action="store_true",
                        help="Ignore the local cache")
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY,
                        help=f"Seconds between live API lookups "
                             f"(default {DEFAULT_DELAY}, 0 disables regular spacing; "
                             f"Retry-After is still respected)")
    parser.add_argument("--strict", action="store_true",
                        help="Treat rate limits as errors (exit 1)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Show per-engine detections")
    parser.add_argument("--json", action="store_true",
                        help="Output JSON instead of a table")
    parser.add_argument("--self-test", action="store_true",
                        help="Run offline self-tests and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_tests()

    api_key = args.api_key or os.environ.get("VT_API_KEY")
    if not api_key:
        print("Error: no API key. Pass --api-key or set VT_API_KEY.",
              file=sys.stderr)
        return 2

    files = collect_files(args.files, args.folder)
    if not files:
        print("No files to check.", file=sys.stderr)
        return 2

    cache = None if args.no_cache else load_cache()
    cache_snapshot = dict(cache) if cache is not None else {}
    results = []
    last_live_ts: float | None = None
    next_delay = args.delay
    had_error = False
    had_rate_limit = False

    for path in files:
        try:
            h = sha256_file(path)
            cached_hit = cache is not None and h in cache and cache_usable(cache[h])
            if next_delay > 0 and not cached_hit and last_live_ts is not None:
                elapsed = time.monotonic() - last_live_ts
                wait = next_delay - elapsed
                if wait > 0:
                    time.sleep(wait)
            status, payload = vt_lookup(h, api_key, cache)
        except OSError as e:
            h, status, payload = "", "file_error", f"Cannot read: {e}"

        if status == "rate_limited":
            had_rate_limit = True
            last_live_ts = time.monotonic()
            retry_after = payload.get("retry_after") if isinstance(payload, dict) else None
            if retry_after is not None:
                next_delay = max(args.delay, retry_after)
            else:
                next_delay = max(args.delay, DEFAULT_DELAY)
        elif status in ("found", "unknown"):
            last_live_ts = time.monotonic()
            next_delay = args.delay
        elif status == "error":
            had_error = True
            last_live_ts = time.monotonic()
        elif status == "file_error":
            had_error = True

        results.append((path, h, status, payload))

        if not args.json:
            name = f"{BOLD}{path.name}{RESET}"
            if status in ("found", "cached") and "malicious" in payload:
                mal = payload["malicious"]
                susp = payload["suspicious"]
                tag_label = "FOUND" if status == "found" else "CACHE"
                tag_color = RED if (mal or susp) else GREEN
                tag = f"{tag_color}{tag_label}{RESET}"

                print(f"{name}  {DIM}{h}{RESET}  {tag}  "
                      f"{RED if mal else GREEN}malicious={mal}{RESET} "
                      f"{RED if susp else GREEN}suspicious={susp}{RESET} "
                      f"undetected={payload['undetected']} "
                      f"harmless={payload['harmless']}")

                if args.verbose and payload.get("engines"):
                    for eng, res in sorted(payload["engines"].items()):
                        print(f"    {RED}{eng}{RESET}: {res}")
            elif status in ("unknown", "cached_unknown"):
                label = "CACHE" if status == "cached_unknown" else "UNKNOWN"
                print(f"{name}  {DIM}{h}{RESET}  {YELLOW}{label}{RESET}  "
                      f"{YELLOW}{payload['message']}{RESET}")
            elif status == "rate_limited":
                print(f"{name}  {DIM}{h or '—'}{RESET}  {YELLOW}LIMIT{RESET}  "
                      f"{YELLOW}{payload['message']}{RESET}")
            else:
                print(f"{name}  {DIM}{h or '—'}{RESET}  {DIM}ERROR{RESET}  {payload}")

    if cache is not None and cache != cache_snapshot:
        save_cache(cache)

    if args.json:
        out = [
            {
                "file": str(p),
                "sha256": h,
                "status": s,
                "payload": payload if isinstance(payload, dict) else str(payload),
            }
            for p, h, s, payload in results
        ]
        print(json.dumps(out, indent=2))

    if args.csv:
        try:
            with open(args.csv, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["file", "sha256", "status", "malicious",
                            "suspicious", "undetected", "harmless"])
                for p, h, s, payload in results:
                    if isinstance(payload, dict) and "malicious" in payload:
                        w.writerow([str(p), h, s, payload["malicious"],
                                    payload["suspicious"], payload["undetected"],
                                    payload["harmless"]])
                    else:
                        w.writerow([str(p), h, s, "", "", "", ""])
        except OSError as e:
            print(f"Error: could not write CSV: {e}", file=sys.stderr)
            return 2

    if had_error or (args.strict and had_rate_limit):
        return 1
    return 0


# ---------- self-tests ----------
def run_self_tests() -> int:
    import tempfile as tmp_mod
    from unittest.mock import Mock, patch

    passed = 0
    failed = 0

    def check(name, condition):
        nonlocal passed, failed
        if condition:
            passed += 1
            print(f"  {GREEN}PASS{RESET}  {name}")
        else:
            failed += 1
            print(f"  {RED}FAIL{RESET}  {name}")

    print("Running offline self-tests...\n")

    with tmp_mod.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        f = tmp_path / "hello.txt"
        f.write_bytes(b"hello")
        check("sha256 of 'hello'",
              sha256_file(f) == hashlib.sha256(b"hello").hexdigest())

        empty = tmp_path / "empty"
        empty.write_bytes(b"")
        check("sha256 of empty file",
              sha256_file(empty) == hashlib.sha256(b"").hexdigest())

        big = tmp_path / "big.bin"
        data = b"x" * (3 * 1024 * 1024)
        big.write_bytes(data)
        check("sha256 of 3 MB file",
              sha256_file(big) == hashlib.sha256(data).hexdigest())

    check("cache valid (fresh)",
          cache_valid({"ts": datetime.now().isoformat()}) is True)
    old = datetime.now().replace(year=2000).isoformat()
    check("cache expired", cache_valid({"ts": old}) is False)
    check("cache missing", cache_valid({}) is False)
    check("cache invalid date", cache_valid({"ts": "not-a-date"}) is False)
    check("cache non-dict", cache_valid(["not", "a", "dict"]) is False)
    check("cache usable with payload",
          cache_usable({"ts": datetime.now().isoformat(),
                        "payload": {"malicious": 0}}) is True)
    check("cache unusable without payload",
          cache_usable({"ts": datetime.now().isoformat()}) is False)

    fake_found = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 5, "suspicious": 1,
                                        "undetected": 50, "harmless": 4},
                "last_analysis_results": {
                    "EngineA": {"category": "malicious", "result": "Trojan.X"},
                    "EngineB": {"category": "harmless", "result": "clean"},
                },
                "meaningful_name": "test.bin",
                "type_description": "PE32 executable",
            }
        }
    }

    def make_response(code, data=None, headers=None):
        r = Mock()
        r.status_code = code
        r.json.return_value = data or {}
        r.headers = headers or {}
        r.raise_for_status = Mock()
        return r

    with patch(f"{__name__}.requests.get",
               return_value=make_response(200, fake_found)):
        status, payload = vt_lookup("abc", "fake")
        check("lookup found", status == "found" and payload["malicious"] == 5)
        check("lookup engines", "EngineA" in payload["engines"])

    with patch(f"{__name__}.requests.get", return_value=make_response(404)):
        status, payload = vt_lookup("abc", "fake")
        check("lookup unknown (404)",
              status == "unknown" and "No report" in payload["message"])

    with patch(f"{__name__}.requests.get", return_value=make_response(401)):
        status, payload = vt_lookup("abc", "fake")
        check("lookup bad key (401)",
              status == "error" and "API key" in payload)

    with patch(f"{__name__}.requests.get",
               return_value=make_response(429, headers={"Retry-After": "30"})):
        status, payload = vt_lookup("abc", "fake")
        check("lookup rate limit (429)",
              status == "rate_limited"
              and payload["retry_after"] == 30.0
              and "Retry-After: 30s" in payload["message"])

    with patch(f"{__name__}.requests.get",
               side_effect=requests.RequestException("boom")):
        status, payload = vt_lookup("abc", "fake")
        check("lookup network error",
              status == "error" and "Network error" in payload)

    fake_cache = {
        "abc": {"ts": datetime.now().isoformat(),
                "payload": {"malicious": 0, "suspicious": 0,
                            "undetected": 0, "harmless": 0}}
    }
    with patch(f"{__name__}.requests.get") as m:
        status, payload = vt_lookup("abc", "fake", fake_cache)
        check("lookup cached", status == "cached" and not m.called)

    fake_cache_unknown = {
        "abc": {"ts": datetime.now().isoformat(),
                "payload": {"message": "No report found"}}
    }
    with patch(f"{__name__}.requests.get") as m:
        status, payload = vt_lookup("abc", "fake", fake_cache_unknown)
        check("lookup cached unknown",
              status == "cached_unknown" and not m.called)

    fake_cache_corrupt = {
        "abc": {"ts": datetime.now().isoformat()}
    }
    with patch(f"{__name__}.requests.get",
               return_value=make_response(404)) as m:
        status, payload = vt_lookup("abc", "fake", fake_cache_corrupt)
        check("lookup corrupt cache falls through",
              status == "unknown" and m.called)

    with tmp_mod.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        cache_file = tmp_path / "cache.json"
        test_file = tmp_path / "sample.txt"
        test_file.write_text("snapshot test")
        new_hash = sha256_file(test_file)

        old_entry = {"oldhash": {"ts": datetime.now().replace(year=2000).isoformat(),
                                 "payload": {"malicious": 99}}}
        cache_file.write_text(json.dumps(old_entry), encoding="utf-8")

        with patch.object(sys.modules[__name__], "CACHE_FILE", cache_file):
            with patch(f"{__name__}.requests.get",
                       return_value=make_response(200, fake_found)):
                rc = main(["--api-key", "fake", str(test_file)])
            saved = json.loads(cache_file.read_text(encoding="utf-8"))
            check("cache snapshot saves new hash",
                  rc == 0 and "oldhash" in saved and new_hash in saved
                  and saved[new_hash]["payload"]["malicious"] == 5)

    with tmp_mod.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        missing_file = tmp_path / "does_not_exist.txt"
        with patch.object(sys.modules[__name__], "CACHE_FILE", tmp_path / "c.json"):
            rc = main(["--api-key", "fake", str(missing_file)])
            check("missing file returns exit 2", rc == 2)

    with tmp_mod.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        (tmp_path / "a.txt").write_text("a")
        (tmp_path / "b.txt").write_text("b")
        sub = tmp_path / "sub"
        sub.mkdir()
        (sub / "c.txt").write_text("c")

        got = collect_files([str(tmp_path / "a.txt")], None)
        check("collect single file",
              {f.name for f in got} == {"a.txt"})

        got = collect_files([str(tmp_path / "missing.txt")], None)
        check("collect skips missing", len(got) == 0)

        got = collect_files([], str(tmp_path))
        check("collect folder recursive",
              {f.name for f in got} == {"a.txt", "b.txt", "c.txt"})

        got = collect_files([str(tmp_path / "a.txt")], str(tmp_path))
        check("collect dedupes file + folder",
              len(got) == 3 and sum(1 for f in got if f.name == "a.txt") == 1)

        got = collect_files([], str(tmp_path / "no_such_folder"))
        check("collect missing folder returns empty", len(got) == 0)

    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())