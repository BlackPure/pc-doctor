"""Core diagnostic, benchmark, and safety modules for the pc-doctor Antigravity plugin."""

from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent.parent
CONFIG_PATH = PLUGIN_ROOT / "config" / "invariants.json"
DEFAULT_BACKUP_ROOT = Path(r"C:\PC_Audit_Backups\pc-doctor")
