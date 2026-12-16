"""Unit tests for the mappings CSV sync check used by run_mappings_check."""

import importlib.util
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[4]
MODULE_PATH = REPO_ROOT / "utils" / "workflow" / "check_mappings.py"


def _load_module():
    """Load the workflow helper, which is not part of the installable package."""
    spec = importlib.util.spec_from_file_location("check_mappings", MODULE_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load {MODULE_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_mappings = _load_module()

BASELINE_MD = """# CISA Google Workspace Secure Configuration Baseline for Test

## 1. First Group

### Policies

#### GWS.TEST.1.1v1
Something SHALL be configured.

- _Rationale:_ Because.
- _Last modified:_ January 2026
"""


def _write_baselines(directory: Path, ids):
    """Create a baseline file with the given control numbers."""
    directory.mkdir()
    body = BASELINE_MD
    for number in ids[1:]:
        body += (f"\n#### GWS.TEST.1.{number}v1\nSomething SHALL be "
                 "configured.\n\n- _Rationale:_ Because.\n"
                 "- _Last modified:_ January 2026\n")
    (directory / "test.md").write_text(body, encoding="utf-8")
    (directory / "README.md").write_text("# readme\n", encoding="utf-8")


def _write_csv(path: Path, ids):
    lines = ["scuba-control-id,nist-800-53-control-id"]
    lines += [f"{control_id},AC-1" for control_id in ids]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_discover_products_skips_non_baselines(tmp_path):
    """README and removed policies are not products."""
    _write_baselines(tmp_path / "baselines", [1])
    (tmp_path / "baselines" / "removedpolicies.md").write_text("x")
    assert check_mappings.discover_products(tmp_path / "baselines") == ["test"]


def test_in_sync_passes(tmp_path):
    """A CSV matching the baselines passes."""
    _write_baselines(tmp_path / "baselines", [1, 2])
    (tmp_path / "mappings").mkdir()
    _write_csv(tmp_path / "mappings" / "m.csv",
               ["GWS.TEST.1.1v1", "GWS.TEST.1.2v1"])
    check_mappings.check_all(tmp_path / "baselines", tmp_path / "mappings")


def test_missing_and_extra_ids_reported(tmp_path):
    """Both missing and extra IDs appear in the error."""
    _write_baselines(tmp_path / "baselines", [1, 2])
    (tmp_path / "mappings").mkdir()
    _write_csv(tmp_path / "mappings" / "m.csv",
               ["GWS.TEST.1.1v1", "GWS.TEST.9.9v1"])
    with pytest.raises(check_mappings.MappingsOutOfSyncError) as exc:
        check_mappings.check_all(tmp_path / "baselines",
                                 tmp_path / "mappings")
    message = str(exc.value)
    assert "GWS.TEST.1.2v1" in message
    assert "GWS.TEST.9.9v1" in message


def test_missing_id_column_raises(tmp_path):
    """A CSV without the ID column is rejected."""
    csv_path = tmp_path / "bad.csv"
    csv_path.write_text("a,b\n1,2\n", encoding="utf-8")
    with pytest.raises(check_mappings.MappingsOutOfSyncError):
        check_mappings.get_csv_ids(csv_path)


def test_real_mappings_in_sync():
    """The repository's own mappings must match its baselines."""
    check_mappings.check_all()
