"""Core diagnostic, benchmark, tweak catalog, driver advisor, stress profiler, and safety modules for pc-doctor."""

from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent.parent
CONFIG_PATH = PLUGIN_ROOT / "config" / "invariants.json"
TWEAK_CATALOG_PATH = PLUGIN_ROOT / "config" / "tweak_catalog.json"
DEFAULT_BACKUP_ROOT = Path(r"C:\PC_Audit_Backups\pc-doctor")
