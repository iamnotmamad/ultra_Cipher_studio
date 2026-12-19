"""Local security posture check (advisory only — results never block the user).

1.x flagged legitimate developer tools (devenv.exe, Process Explorer…) as
threats and refused key generation. This version reports findings with
severities and lets the user decide.
"""

from __future__ import annotations

import sys
from dataclasses import asdict, dataclass

# Debuggers, memory scrapers and keylogger-class tools only. Deliberately NOT
# included: explorer.exe, devenv.exe, procexp.exe and other legitimate tools.
SUSPICIOUS_PROCESSES = {
    "ollydbg.exe", "x64dbg.exe", "x32dbg.exe", "windbg.exe", "ida.exe", "ida64.exe",
    "immunitydebugger.exe", "hookdump.exe", "apimonitor.exe", "apispy.exe",
    "keylogger.exe", "spytech.exe", "refog.exe", "perfectkeylogger.exe",
    "blazingtools.exe", "goldenkeylogger.exe", "cheatengine-x86_64.exe",
    "cheatengine.exe", "dumpcap.exe",
}


@dataclass
class Finding:
    severity: str  # "info" | "warning"
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


def debugger_attached() -> bool:
    return sys.gettrace() is not None


def suspicious_processes() -> list[str]:
    try:
        import psutil
    except ImportError:
        return []
    found = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name in SUSPICIOUS_PROCESSES:
                found.append(f"{name} (PID {proc.info.get('pid')})")
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return sorted(found)


def run_security_check(*, check_processes: bool = True) -> list[Finding]:
    findings: list[Finding] = []
    if debugger_attached():
        findings.append(Finding("warning", "A Python tracer/debugger is attached to this process."))
    if check_processes:
        try:
            import psutil  # noqa: F401
        except ImportError:
            findings.append(Finding("info", "psutil is not installed; process scan skipped (pip install 'ultra-cipher-pro[security]')."))
        else:
            for proc in suspicious_processes():
                findings.append(Finding("warning", f"Suspicious process running: {proc}"))
    if not findings:
        findings.append(Finding("info", "No immediate threats detected."))
    return findings
