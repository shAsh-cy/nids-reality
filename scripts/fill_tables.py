"""Insert generated tables into the documents, between their table markers.

Run after ``nids report``. Running it again replaces the old tables.
"""

import re
from pathlib import Path

DOCUMENTS = ("README.md", "docs/paper/paper.md")
SOURCES = {
    "headline": Path("results/tables/headline_tpr_oracle.md"),
    "headline_auc": Path("results/tables/headline_auc.md"),
    "deployed_fpr": Path("results/tables/headline_fpr_deployed.md"),
    "label_check": Path("results/label_check.md"),
}
MARKER = re.compile(r"(<!-- table:(\w+) -->)(?:\n.*?<!-- /table -->)?", re.DOTALL)


def _table(match: re.Match[str]) -> str:
    name = match.group(2)
    path = SOURCES.get(name, Path(f"results/tables/{name}.md"))
    body = path.read_text().strip() if path.exists() else "*Not run yet.*"
    return f"{match.group(1)}\n{body}\n<!-- /table -->"


def main() -> None:
    """Fill every document."""
    for name in DOCUMENTS:
        path = Path(name)
        path.write_text(MARKER.sub(_table, path.read_text()))
        print("filled", name)


if __name__ == "__main__":
    main()
