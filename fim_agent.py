"""
FIM Sentinel - Enterprise Real-Time Endpoint Monitoring Agent
Supports Windows & Linux. Single-Primitive SHA-256 Integrity Verification.

Features:
1. Directory & specific file monitoring.
2. Watchdog kernel-level filesystem events with atomic write debouncing.
3. Fallback high-performance debounced polling when watchdog is absent.
4. Persistent baseline cache (fim_agent_baselines.json) — never silently overwritten.
5. Duplicate alert suppression for repeated rapid saves.
6. Temporary file and editor noise filtering (.tmp, .swp, ~*, .lock).
7. Real-time telemetry sync with FIM Sentinel Web Dashboard (/api/agent/event).
8. Real-time mobile & desktop notifications via Telegram & Discord.
"""
import os
import sys
import time
import json
import socket
import hashlib
import fnmatch
import difflib
import logging
import argparse
import threading
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List, Set

# Attempt to import real-time alerts
try:
    from alerts import dispatch_tamper_alert, get_alert_config
except ImportError:
    def dispatch_tamper_alert(*args, **kwargs):
        pass
    def get_alert_config():
        return {}

# Attempt to import watchdog for OS kernel file events
try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    WATCHDOG_AVAILABLE = True
except ImportError:
    WATCHDOG_AVAILABLE = False


# Temporary files, editor artifacts, and metadata to ignore
IGNORE_PATTERNS = [
    "*.tmp", "*.temp", "*.swp", "*.swo", "*.lock", "*.~*", "*.bak",
    "*.crdownload", "~*", ".#*", "4913", ".goutputstream-*",
    "*.pyc", "__pycache__", ".git*", ".vscode*", ".idea*",
    "fim_agent_baselines.json", "fim_database.sqlite3*", "*.snap"
]


def is_ignored_path(path: Path) -> bool:
    """Checks whether a file path matches temporary file or metadata ignore patterns."""
    name = path.name
    for pat in IGNORE_PATTERNS:
        if fnmatch.fnmatch(name, pat):
            return True
    # Also ignore hidden files or git directories in path segments
    for part in path.parts:
        if part in (".git", "__pycache__", ".vscode", ".idea", "node_modules", ".fim_vault"):
            return True
    return False


def calculate_sha256(filepath: Path) -> Optional[str]:
    """Calculates single SHA-256 cryptographic digest in 64KB blocks."""
    h = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return None


def read_text_safe(filepath: Path, max_bytes: int = 65536) -> Optional[str]:
    """Safely reads file content if it is UTF-8 text."""
    try:
        with open(filepath, "rb") as f:
            raw = f.read(max_bytes)
        if b"\x00" in raw[:8192]:
            return None  # Binary file
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return None


class BaselineStore:
    """Manages persistent trusted baseline storage on disk."""
    def __init__(self, store_path: Path):
        self.store_path = store_path.resolve()
        self.baselines: Dict[str, Dict[str, Any]] = {}
        self.load()

    def load(self):
        if self.store_path.exists():
            try:
                with open(self.store_path, "r", encoding="utf-8") as f:
                    self.baselines = json.load(f)
            except Exception as e:
                print(f"[!] Warning: Could not read baseline file {self.store_path}: {e}")
                self.baselines = {}
        else:
            self.baselines = {}

    def save(self):
        try:
            with open(self.store_path, "w", encoding="utf-8") as f:
                json.dump(self.baselines, f, indent=2)
        except Exception as e:
            print(f"[!] Error saving baseline file: {e}")

    def get_baseline(self, filepath_str: str) -> Optional[str]:
        entry = self.baselines.get(filepath_str)
        if entry:
            return entry.get("sha256")
        return None

    def set_baseline(self, filepath_str: str, sha256_hash: str, file_size: int, content: Optional[str] = None):
        self.baselines[filepath_str] = {
            "sha256": sha256_hash,
            "size": file_size,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "content_snapshot": content if content and len(content) <= 32768 else None
        }
        self.save()


class FIMAgent:
    """
    Enterprise Endpoint Real-Time Sentinel Agent.
    Monitors files and folders, verifies against persistent trusted baselines,
    detects tampering, and streams telemetry to central dashboard.
    """
    def __init__(self,
                 watch_dir: Optional[str] = "./monitored_folder",
                 watch_files: Optional[List[str]] = None,
                 server_url: str = "http://localhost:5000",
                 token: str = "",
                 baseline_file: str = "fim_agent_baselines.json",
                 debounce_seconds: float = 0.5):
        self.watch_dir = Path(watch_dir).resolve() if watch_dir else None
        self.watch_files: List[Path] = [Path(f).resolve() for f in (watch_files or [])]
        self.server_url = server_url.rstrip("/")
        self.token = token
        self.hostname = socket.gethostname()
        self.store = BaselineStore(Path(baseline_file))
        self.debounce_seconds = debounce_seconds

        # In-memory tracking for debounce & duplicate alert suppression
        self.last_alerted_hashes: Dict[str, str] = {}
        self.pending_events: Dict[str, float] = {}
        self.lock = threading.Lock()
        self.running = False

    def initialize_baselines(self):
        """Scans targets, registers baselines for any un-baselined files."""
        print(f"\n[+] Sentinel Node Host: {self.hostname}")
        print(f"[+] Server Dashboard:   {self.server_url}")

        targets: List[Path] = []
        if self.watch_dir:
            self.watch_dir.mkdir(parents=True, exist_ok=True)
            print(f"[+] Watch Directory:    {self.watch_dir}")
            # Ensure sample file if empty
            sample = self.watch_dir / "sample_service.cfg"
            if not sample.exists() and len(list(self.watch_dir.glob("*"))) == 0:
                with open(sample, "w", encoding="utf-8") as f:
                    f.write("# FIM Sentinel Protected Asset\nENV=production\nPORT=443\nSECURE_CHANNEL=TLSv1.3\nAUTH_STRICT=True\n")
                print(f"[+] Initialized sample asset: {sample.name}")

            for p in self.watch_dir.iterdir():
                if p.is_file() and not is_ignored_path(p):
                    targets.append(p)

        for wf in self.watch_files:
            if wf.is_file() and not is_ignored_path(wf):
                targets.append(wf)

        print(f"\n[*] Scanning & locking trusted SHA-256 baselines ({len(targets)} targets)...")
        for p in targets:
            p_str = str(p)
            current_hash = calculate_sha256(p)
            if not current_hash:
                continue

            existing_baseline = self.store.get_baseline(p_str)
            if not existing_baseline:
                content = read_text_safe(p)
                self.store.set_baseline(p_str, current_hash, p.stat().st_size, content)
                print(f"  🔒 Baseline Locked: {p.name}")
                print(f"     SHA-256: {current_hash}")
                # Register with central server
                self.sync_event_to_server({
                    "hostname": self.hostname,
                    "file_path": p_str,
                    "file_name": p.name,
                    "event_type": "CREATED",
                    "sha256": current_hash,
                    "baseline_sha256": current_hash,
                    "file_size": p.stat().st_size,
                    "diff_summary": "Initial baseline established"
                })
            else:
                print(f"  ✓ Existing Baseline Verified: {p.name} ({existing_baseline[:16]}...)")

    def handle_file_event(self, path: Path, event_type: str = "MODIFIED"):
        """Evaluates an OS file event against persistent baseline."""
        if is_ignored_path(path):
            return

        p_str = str(path)
        fname = path.name

        # Case 1: DELETED
        if event_type == "DELETED" or not path.exists():
            stored_baseline = self.store.get_baseline(p_str)
            if stored_baseline:
                if self.last_alerted_hashes.get(p_str) == "__DELETED__":
                    return  # Suppress duplicate deletion alert

                self.last_alerted_hashes[p_str] = "__DELETED__"
                self.on_asset_deleted(p_str, fname, stored_baseline)
            return

        # Case 2: CREATED or MODIFIED
        current_hash = calculate_sha256(path)
        if not current_hash:
            return  # File might be locked by another process during write

        stored_baseline = self.store.get_baseline(p_str)

        # New file detected in monitored folder
        if not stored_baseline:
            content = read_text_safe(path)
            size = path.stat().st_size
            self.store.set_baseline(p_str, current_hash, size, content)
            print(f"\n[+] NEW ASSET DETECTED: '{fname}'")
            print(f"    Auto-baselined SHA-256: {current_hash}")
            self.sync_event_to_server({
                "hostname": self.hostname,
                "file_path": p_str,
                "file_name": fname,
                "event_type": "CREATED",
                "sha256": current_hash,
                "baseline_sha256": current_hash,
                "file_size": size,
                "diff_summary": "New file created in monitored scope"
            })
            return

        # Check against stored baseline
        if current_hash == stored_baseline:
            # File is clean / restored to baseline
            if self.last_alerted_hashes.get(p_str) not in (None, stored_baseline):
                print(f"\n[✓] ASSET RESTORED: '{fname}' matches trusted baseline.")
                self.last_alerted_hashes[p_str] = stored_baseline
                self.sync_event_to_server({
                    "hostname": self.hostname,
                    "file_path": p_str,
                    "file_name": fname,
                    "event_type": "UNCHANGED",
                    "sha256": current_hash,
                    "baseline_sha256": stored_baseline,
                    "file_size": path.stat().st_size,
                    "diff_summary": "File restored to verified baseline"
                })
            return

        # TAMPERING DETECTED: current_hash != stored_baseline
        # Duplicate alert check:
        if self.last_alerted_hashes.get(p_str) == current_hash:
            return  # Duplicate alert suppressed

        self.last_alerted_hashes[p_str] = current_hash
        # NEVER replace stored_baseline! Keep original intact.
        self.on_asset_tampered(path, fname, stored_baseline, current_hash)

    def on_asset_tampered(self, path: Path, fname: str, old_hash: str, new_hash: str):
        """Processes confirmed tampering event, displays SOC alert, and notifies endpoints."""
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print("\n" + "!" * 70)
        print("🚨 [CRITICAL ALERT] FILE TAMPERING DETECTED IN REAL TIME!")
        print(f"📁 Target Asset:      {fname}")
        print(f"📍 Full Path:         {path}")
        print(f"⏰ Detection Time:    {now_str}")
        print(f"🔒 Trusted Baseline:  {old_hash}")
        print(f"⚡ Tampered SHA-256:  {new_hash}")
        print("!" * 70)

        # Generate line diff if text file
        current_content = read_text_safe(path)
        base_entry = self.store.baselines.get(str(path), {})
        base_content = base_entry.get("content_snapshot")

        raw_diff = ""
        diff_summary = "Cryptographic SHA-256 mismatch against trusted baseline."
        if base_content is not None and current_content is not None:
            diff_lines = list(difflib.unified_diff(
                base_content.splitlines(keepends=True),
                current_content.splitlines(keepends=True),
                fromfile="baseline",
                tofile="current",
                n=2
            ))
            raw_diff = "".join(diff_lines)
            added = sum(1 for l in diff_lines if l.startswith("+") and not l.startswith("+++"))
            deleted = sum(1 for l in diff_lines if l.startswith("-") and not l.startswith("---"))
            diff_summary = f"Lines modified: +{added} / -{deleted}"
            if raw_diff:
                print("\n[Forensic Delta Preview]")
                for line in diff_lines[:8]:
                    print(line.rstrip())
                if len(diff_lines) > 8:
                    print(f"... and {len(diff_lines) - 8} more lines")

        # 1. Real-time push alert (Telegram / Discord)
        dispatch_tamper_alert(
            file_name=fname,
            event_type="MODIFIED",
            risk_level="HIGH",
            risk_score=85,
            diff_summary=diff_summary,
            source=f"Endpoint Sentinel ({self.hostname})"
        )

        # 2. Sync to Central Dashboard
        self.sync_event_to_server({
            "hostname": self.hostname,
            "file_path": str(path),
            "file_name": fname,
            "event_type": "MODIFIED",
            "sha256": new_hash,
            "baseline_sha256": old_hash,
            "file_size": path.stat().st_size if path.exists() else 0,
            "diff_summary": diff_summary,
            "raw_diff": raw_diff,
            "content_snippet": current_content[:32768] if current_content else ""
        })

    def on_asset_deleted(self, p_str: str, fname: str, old_hash: str):
        """Processes missing or deleted asset."""
        print("\n" + "!" * 70)
        print(f"🚨 [CRITICAL ALERT] PROTECTED ASSET DELETED OR REMOVED: '{fname}'")
        print(f"🔒 Baseline SHA-256: {old_hash}")
        print("!" * 70)

        dispatch_tamper_alert(
            file_name=fname,
            event_type="DELETED",
            risk_level="HIGH",
            risk_score=90,
            diff_summary="File removed from filesystem",
            source=f"Endpoint Sentinel ({self.hostname})"
        )

        self.sync_event_to_server({
            "hostname": self.hostname,
            "file_path": p_str,
            "file_name": fname,
            "event_type": "DELETED",
            "sha256": "",
            "baseline_sha256": old_hash,
            "file_size": 0,
            "diff_summary": "File removed from filesystem",
            "raw_diff": "--- Asset removed from filesystem ---"
        })

    def rebaseline(self, filepath_str: str, reason: str = "Authorized update"):
        """Explicit authorized baseline approval."""
        p = Path(filepath_str).resolve()
        if not p.is_file():
            print(f"[!] File not found: {p}")
            return False

        h = calculate_sha256(p)
        if not h:
            print(f"[!] Could not read file: {p}")
            return False

        content = read_text_safe(p)
        size = p.stat().st_size
        self.store.set_baseline(str(p), h, size, content)
        self.last_alerted_hashes[str(p)] = h
        print(f"\n[✓] Asset Re-Baselined: {p.name}")
        print(f"    New Trusted SHA-256: {h}")
        print(f"    Approval Reason:     {reason}")

        # Sync rebaseline to dashboard
        self.sync_event_to_server({
            "hostname": self.hostname,
            "file_path": str(p),
            "file_name": p.name,
            "event_type": "UNCHANGED",
            "sha256": h,
            "baseline_sha256": h,
            "file_size": size,
            "diff_summary": f"Authorized re-baseline: {reason}"
        })
        return True

    def sync_event_to_server(self, payload: Dict[str, Any]):
        """Streams event telemetry to central web dashboard."""
        url = f"{self.server_url}/api/agent/event"
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"FIM-Sentinel-Agent/{self.hostname}"
        }
        if self.token:
            headers["X-FIM-Token"] = self.token

        def _post():
            try:
                data = json.dumps(payload).encode("utf-8")
                req = urllib.request.Request(url, data=data, headers=headers)
                with urllib.request.urlopen(req, timeout=3) as resp:
                    if resp.status == 200:
                        pass
            except urllib.error.URLError:
                # Server offline or unreachable; silently continue local monitoring
                pass
            except Exception:
                pass

        threading.Thread(target=_post, daemon=True).start()

    def send_heartbeat(self):
        """Sends periodic heartbeat ping to dashboard."""
        url = f"{self.server_url}/api/agent/heartbeat"
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"FIM-Sentinel-Agent/{self.hostname}"
        }
        if self.token:
            headers["X-FIM-Token"] = self.token

        payload = {
            "hostname": self.hostname,
            "os": sys.platform,
            "monitored_count": len(self.store.baselines)
        }

        try:
            data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(url, data=data, headers=headers)
            with urllib.request.urlopen(req, timeout=2):
                pass
        except Exception:
            pass

    def start_heartbeat_loop(self):
        """Runs background thread sending heartbeats every 25 seconds."""
        def _loop():
            while self.running:
                self.send_heartbeat()
                time.sleep(25)
        t = threading.Thread(target=_loop, daemon=True)
        t.start()

    def run_watchdog(self):
        """Runs kernel-level file monitoring using Watchdog observer."""
        class SentinelHandler(FileSystemEventHandler):
            def __init__(self, agent):
                self.agent = agent

            def on_any_event(self, event):
                if event.is_directory:
                    return
                src = Path(event.src_path)
                etype = event.event_type.upper()
                if etype in ("MODIFIED", "CREATED", "DELETED", "MOVED"):
                    with self.agent.lock:
                        self.agent.pending_events[str(src)] = (time.time(), etype)

        handler = SentinelHandler(self)
        observer = Observer()
        if self.watch_dir and self.watch_dir.exists():
            observer.schedule(handler, str(self.watch_dir), recursive=False)

        observer.start()
        print("\n[✓] OS Kernel Watchdog Engine: ACTIVE (Low Latency)")
        print("[✓] Edit any monitored file and save (Ctrl+S) to test real-time detection.")
        print("[✓] Press Ctrl+C to terminate Sentinel Agent.\n")

        try:
            while self.running:
                # Debounce processing
                now = time.time()
                to_process = []
                with self.lock:
                    for p_str, (evt_time, etype) in list(self.pending_events.items()):
                        if now - evt_time >= self.debounce_seconds:
                            to_process.append((Path(p_str), etype))
                            del self.pending_events[p_str]

                for path, etype in to_process:
                    self.handle_file_event(path, etype)

                time.sleep(0.1)
        finally:
            observer.stop()
            observer.join()

    def run_polling(self, interval: float = 1.0):
        """Fallback debounced polling loop checking mtime, size, and hash."""
        print(f"\n[✓] Polling Engine: ACTIVE (Interval: {interval}s)")
        print("[✓] Edit any monitored file and save (Ctrl+S) to test real-time detection.")
        print("[✓] Press Ctrl+C to terminate Sentinel Agent.\n")

        file_mtimes: Dict[str, float] = {}

        while self.running:
            targets: List[Path] = []
            if self.watch_dir and self.watch_dir.exists():
                for p in self.watch_dir.iterdir():
                    if p.is_file() and not is_ignored_path(p):
                        targets.append(p)
            for wf in self.watch_files:
                if wf.is_file() and not is_ignored_path(wf):
                    targets.append(wf)

            current_paths = {str(p) for p in targets}

            # Check deleted
            for p_str in list(self.store.baselines.keys()):
                if p_str not in current_paths:
                    self.handle_file_event(Path(p_str), "DELETED")

            # Check modified / created
            for p in targets:
                p_str = str(p)
                try:
                    mtime = p.stat().st_mtime
                except OSError:
                    continue

                if file_mtimes.get(p_str) != mtime:
                    file_mtimes[p_str] = mtime
                    self.handle_file_event(p, "MODIFIED")

            time.sleep(interval)

    def start(self, interval: float = 1.0):
        """Launches agent with watchdog if available, else polling."""
        print("=" * 70)
        print("   🛡️  FIM SENTINEL - ENTERPRISE REAL-TIME MONITORING AGENT")
        print("       Single-Primitive SHA-256 Cryptographic Watchdog")
        print("=" * 70)

        self.initialize_baselines()
        self.running = True
        self.start_heartbeat_loop()

        cfg = get_alert_config()
        tg_status = "ENABLED ✅" if cfg.get("telegram_enabled") else "DISABLED (Set in Dashboard)"
        dc_status = "ENABLED ✅" if cfg.get("discord_enabled") else "DISABLED (Set in Dashboard)"
        print(f"\n[🔔 Push Alerts] Telegram: {tg_status}")
        print(f"[🔔 Push Alerts] Discord:  {dc_status}")

        try:
            if WATCHDOG_AVAILABLE and self.watch_dir:
                self.run_watchdog()
            else:
                self.run_polling(interval=interval)
        except KeyboardInterrupt:
            self.running = False
            print("\n[-] FIM Sentinel Agent terminated by operator.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="FIM Sentinel Enterprise Endpoint Real-Time Integrity Agent"
    )
    parser.add_argument("--dir", default="./monitored_folder", help="Directory path to monitor")
    parser.add_argument("--files", nargs="*", default=[], help="Specific individual files to monitor")
    parser.add_argument("--server", default="http://localhost:5000", help="FIM Sentinel Web Dashboard URL")
    parser.add_argument("--token", default="", help="Shared authentication token")
    parser.add_argument("--baselines", default="fim_agent_baselines.json", help="Persistent baseline JSON cache path")
    parser.add_argument("--interval", type=float, default=1.0, help="Polling interval in seconds")
    parser.add_argument("--rebaseline", default="", help="Explicitly re-baseline a file asset (e.g. --rebaseline path/to/file)")
    parser.add_argument("--reason", default="Authorized update", help="Reason for re-baselining")
    args = parser.parse_args()

    agent = FIMAgent(
        watch_dir=args.dir,
        watch_files=args.files,
        server_url=args.server,
        token=args.token,
        baseline_file=args.baselines
    )

    if args.rebaseline:
        agent.rebaseline(args.rebaseline, reason=args.reason)
    else:
        agent.start(interval=args.interval)
