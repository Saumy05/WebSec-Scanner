"""Regenerate examples/sample-report.{html,json} by scanning the bundled test fixture.

    python scripts/generate_sample_report.py

The fixture is an intentionally vulnerable app bound to 127.0.0.1 only.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # backend/
EXAMPLES = ROOT.parent / "examples"
sys.path.insert(0, str(ROOT))

from tests.fixtures.vulnerable_app import VulnerableServer  # noqa: E402
from websec_scanner.cli import main  # noqa: E402

with VulnerableServer(port=18080) as server:
    sys.exit(main([server.url, "--delay", "0", "--html", str(EXAMPLES / "sample-report.html"),
                   "--json", str(EXAMPLES / "sample-report.json")]) in (0, 1) and 0)
