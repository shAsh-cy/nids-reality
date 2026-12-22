"""Typed configuration. Pydantic validates YAML here and hands plain domain objects inward."""

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from nids_reality.domain.capture import Capture
from nids_reality.domain.labelling import Comparison, Condition, Endpoints, LabelRule, RuleBook
from nids_reality.domain.taxonomy import AttackFamily, AttackTaxonomy

_SYMBOLS = {"==": Comparison.EQ, ">": Comparison.GT, ">=": Comparison.GE,
            "<": Comparison.LT, "<=": Comparison.LE}  # fmt: skip


class Strict(BaseModel):
    """Rejects unknown keys so that typos fail loudly."""

    model_config = ConfigDict(extra="forbid", frozen=True, coerce_numbers_to_str=True)


class FileEntry(Strict):
    """One hashed file."""

    day: Any
    name: str
    sha256: str


class HashedFilesConfig(Strict):
    """Dataset made of whole files."""

    name: str
    kind: Literal["hashed_files"]
    base_url: str
    files: list[FileEntry]

    def to_captures(self) -> list[Capture]:
        """Convert to domain captures."""
        return [
            Capture(self.name, str(f.day), f.name, self.base_url + f.name, f.sha256)
            for f in self.files
        ]


class ArchiveEntry(Strict):
    """One day's archive and the hosts attacked on that day."""

    day: Any
    path: str
    attack_hosts: list[str]


class SkippedMember(Strict):
    """A capture that is deliberately left out, and why."""

    day: Any
    member: str
    reason: str


class ZipMembersConfig(Strict):
    """Dataset made of members of remote archives."""

    name: str
    kind: Literal["zip_members"]
    base_url: str
    benign_hosts: list[str]
    archives: list[ArchiveEntry]
    skip: list[SkippedMember] = []

    def to_archives(self) -> dict[str, tuple[str, list[str]]]:
        """Map each day to its archive URL and selected hosts."""
        return {
            str(a.day): (self.base_url + a.path, [*a.attack_hosts, *self.benign_hosts])
            for a in self.archives
        }

    def to_skipped(self) -> set[tuple[str, str]]:
        """Return the (day, member) pairs to leave out."""
        return {(str(s.day), s.member) for s in self.skip}


class LocalFilesConfig(Strict):
    """Dataset made of PCAPs that already exist on disk (own lab)."""

    name: str
    kind: Literal["local_files"]
    directory: str


class DatasetConfig(Strict):
    """Any dataset, selected by ``kind``."""

    spec: HashedFilesConfig | ZipMembersConfig | LocalFilesConfig = Field(discriminator="kind")


class RuleEntry(Strict):
    """One labelling rule as written in YAML."""

    attack: str
    start: int
    end: int
    src: list[str] = []
    dst: list[str] = []
    src_ports: list[int] = []
    dst_ports: list[int] = []
    not_src_ports: list[int] = []
    protocol: int | None = None
    where: list[str] = []
    attempted: bool = False

    def to_domain(self) -> LabelRule:
        """Convert to a domain rule."""
        endpoints = Endpoints(
            frozenset(self.src), frozenset(self.dst), frozenset(self.src_ports),
            frozenset(self.dst_ports), frozenset(self.not_src_ports),
        )  # fmt: skip
        return LabelRule(
            self.attack, self.start, self.end, endpoints,
            tuple(_condition(w) for w in self.where), self.protocol, self.attempted,
        )  # fmt: skip


class RuleFile(Strict):
    """A labelling file; aliases only hold YAML anchors."""

    aliases: dict[str, Any] = {}
    rules: list[RuleEntry]


class ExporterConfig(Strict):
    """Flow exporter settings."""

    idle_timeout_s: int
    active_timeout_s: int


class LimitsConfig(Strict):
    """Sample caps."""

    train: int
    validation: int
    test: int


class StudyConfig(Strict):
    """The whole study."""

    exporter: ExporterConfig
    seeds: list[int]
    target_fpr: float
    limits: LimitsConfig
    datasets: list[str]
    temporal_first_test_day: dict[str, str]
    models: dict[str, dict[str, dict[str, Any]]]


def _condition(text: str) -> Condition:
    column, symbol, value = text.split()
    return Condition(column, _SYMBOLS[symbol], float(value))


def _read(path: Path) -> Any:  # noqa: ANN401 - raw YAML is validated by the caller
    return yaml.safe_load(path.read_text())


def load_study(root: Path) -> StudyConfig:
    """Load the study definition."""
    return StudyConfig.model_validate(_read(root / "study.yaml"))


def load_dataset(root: Path, name: str) -> HashedFilesConfig | ZipMembersConfig | LocalFilesConfig:
    """Load one dataset definition."""
    return DatasetConfig(spec=_read(root / "datasets" / f"{name}.yaml")).spec


def load_rules(root: Path, name: str) -> RuleBook:
    """Load the labelling rules of a dataset."""
    parsed = RuleFile.model_validate(_read(root / "labelling" / f"{name}.yaml"))
    return RuleBook([r.to_domain() for r in parsed.rules])


def load_taxonomy(root: Path) -> AttackTaxonomy:
    """Load the shared taxonomy."""
    raw = _read(root / "taxonomy.yaml")
    return AttackTaxonomy({name: AttackFamily(family) for name, family in raw.items()})
