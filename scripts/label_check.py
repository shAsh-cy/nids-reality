"""Compare our NFStream labels with the authors' corrected CICFlowMeter release.

Usage: label_check.py CICIDS2017_improved.zip
"""

import json
import sys
import zipfile
from collections import Counter
from pathlib import Path

import pandas as pd

from nids_reality.application.reporting import markdown


def reference_counts(archive: Path) -> Counter[str]:
    """Count the labels in the authors' release."""
    counts: Counter[str] = Counter()
    with zipfile.ZipFile(archive) as bundle:
        for name in bundle.namelist():
            with bundle.open(name) as handle:
                labels = pd.read_csv(handle, usecols=["Label"])["Label"]
            counts.update(labels.str.lower().value_counts().to_dict())
    return counts


def main() -> None:
    """Write results/label_check.md."""
    reference = reference_counts(Path(sys.argv[1]))
    report = json.loads(Path("results/labelling_cicids2017.json").read_text())
    ours = Counter({k.lower(): v for k, v in report["per_attack"].items()})
    names = sorted(
        (set(reference) | set(ours)) - {"benign"} - {n for n in reference if "attempted" in n}
    )
    rows = [[n, f"{reference[n]:,}", f"{ours[n]:,}"] for n in names]
    table = markdown(["attack", "authors (fixed CICFlowMeter)", "ours (NFStream)"], rows)
    Path("results/label_check.md").write_text(table)
    records = [{"attack": n, "authors": reference[n], "ours": ours[n]} for n in names]
    Path("results/label_check.json").write_text(json.dumps(records, indent=1))
    print(table)
    print("all reference labels:", dict(reference))


if __name__ == "__main__":
    main()
