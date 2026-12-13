"""Standalone verification script checking schemas, examples, dataset, transcripts, and pytest."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from aion_context.__main__ import cmd_evaluate_dataset, cmd_validate_examples  # noqa: E402
from aion_context.pipeline.resolver import ContextResolver  # noqa: E402


def main() -> int:
    print("1. Validating all 7 valid request examples against Pydantic & JSON Schema...")
    rc = cmd_validate_examples(ROOT / "examples" / "valid_requests")
    if rc != 0:
        return rc

    print("2. Evaluating all questions in dataset/questions.json...")
    rc = cmd_evaluate_dataset(ROOT / "dataset" / "questions.json")
    if rc != 0:
        return rc

    print("3. Verifying persisted transcripts match live ContextResolver...")
    resolver = ContextResolver()
    rows = json.loads((ROOT / "transcripts" / "transcripts.json").read_text(encoding="utf-8"))
    for entry in rows:
        live = resolver.resolve(entry["transcript"]["question"]).model_dump(mode="json")
        if live != entry["transcript"]:
            print(f"Transcript mismatch: {entry['transcript_id']}")
            return 1
    print(f"Verified {len(rows)} transcripts match live execution.")

    print("4. Running full pytest suite...")
    proc = subprocess.run([sys.executable, "-m", "pytest", str(ROOT / "tests")], cwd=ROOT)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
