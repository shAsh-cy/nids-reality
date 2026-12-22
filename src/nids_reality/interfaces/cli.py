"""Command line entry point."""

import argparse
import json
import logging
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from nids_reality.application.llm_comparison import SampleSizes
from nids_reality.bootstrap.container import Container
from nids_reality.bootstrap.report import write_report


class JsonFormatter(logging.Formatter):
    """Structured log lines."""

    def format(self, record: logging.LogRecord) -> str:
        """Render one record as JSON."""
        entry = {"time": self.formatTime(record), "level": record.levelname,
                 "event": record.getMessage()}  # fmt: skip
        extras = {k: getattr(record, k) for k in ("capture", "flows") if hasattr(record, k)}
        return json.dumps(entry | extras)


def _extract(container: Container, args: argparse.Namespace) -> None:
    pipeline = container.extraction(delete_pcaps=args.delete_pcaps)
    for name in args.names:
        print(f"{name}: {pipeline.run(container.source(name), args.shard)} new flows")


def _label(container: Container, args: argparse.Namespace) -> None:
    for name in args.names:
        report = container.labelling().run(name, container.labeller(name))
        target = args.root / "results" / f"labelling_{name}.json"
        target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps(asdict(report), indent=1))
        print(
            f"{name}: {report.raw} flows, {report.kept} kept "
            f"({report.duplicate_share:.1%} duplicates), {report.attempted} attempted"
        )


def _run(container: Container, args: argparse.Namespace) -> None:
    runner = container.runner(args.models or container.models.names())
    for scheme in args.names or container.schemes.names():
        runner.run(container.schemes.get(scheme)(), container.study.seeds)


def _compare(container: Container, args: argparse.Namespace) -> None:
    print(container.compare_llm(args.model, SampleSizes(args.calibration, args.size), args.names))


def _report(container: Container, args: argparse.Namespace) -> None:
    results = container.results().all()
    for path in write_report(results, args.root):
        print(path)


def _shard(text: str) -> tuple[int, int]:
    index, count = text.split("/")
    return int(index), int(count)


def build_parser() -> argparse.ArgumentParser:
    """Describe the command line."""
    parser = argparse.ArgumentParser(prog="nids", description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    commands = parser.add_subparsers(required=True)
    extract = commands.add_parser("extract", help="download PCAPs and build flows")
    extract.add_argument("names", nargs="+")
    extract.add_argument("--delete-pcaps", action="store_true")
    extract.add_argument("--shard", type=_shard, default=(0, 1), help="i/n: every n-th capture")
    extract.set_defaults(action=_extract)
    label = commands.add_parser("label", help="label and deduplicate datasets")
    label.add_argument("names", nargs="+")
    label.set_defaults(action=_label)
    run = commands.add_parser("run", help="run experiments")
    run.add_argument("names", nargs="*", metavar="scheme")
    run.add_argument("--models", nargs="*")
    run.set_defaults(action=_run)
    compare = commands.add_parser("compare-llm", help="compare a local LLM with trees")
    compare.add_argument("names", nargs="+", metavar="scheme")
    compare.add_argument("--model", default="qwen2.5:7b-instruct")
    compare.add_argument("--size", type=int, default=200, help="test flows per split")
    compare.add_argument("--calibration", type=int, default=100, help="threshold flows per split")
    compare.set_defaults(action=_compare)
    commands.add_parser("report", help="regenerate tables and figures").set_defaults(action=_report)
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    """Run one command."""
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    args = build_parser().parse_args(argv)
    args.action(Container(args.root), args)
