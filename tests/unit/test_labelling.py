import numpy as np
import pytest

from nids_reality.adapters.labellers.exact_deduplicator import ExactDeduplicator
from nids_reality.adapters.labellers.rule_labeller import RuleLabeller
from nids_reality.domain.errors import DomainError, UnknownAttackError
from nids_reality.domain.flow_table import FlowTable, LabelledFlowTable
from nids_reality.domain.labelling import Comparison, Condition, Endpoints, LabelRule, RuleBook
from nids_reality.domain.taxonomy import AttackFamily, AttackTaxonomy
from tests.conftest import make_frame, make_labelled


def rule(**changes):
    options = {"attack": "Hulk", "start_ms": 1000, "end_ms": 2000, "endpoints": Endpoints()}
    return LabelRule(**(options | changes))


def test_window_is_inclusive_and_everything_else_stays_unlabelled(flows):
    attack, attempted = RuleBook([rule()]).assign(flows)
    assert attack.tolist() == ["", "Hulk", "Hulk", ""]
    assert not attempted.any()


def test_later_rule_overrides_earlier_one():
    frame = make_frame(src2dst_bytes=np.array([5, 0, 5, 5], dtype=np.float32))
    empty = Condition("src2dst_bytes", Comparison.EQ, 0)
    book = RuleBook([rule(), rule(conditions=(empty,), attempted=True)])
    _, attempted = book.assign(FlowTable(frame))
    assert attempted.tolist() == [False, True, False, False]


@pytest.mark.parametrize(
    ("endpoints", "expected"),
    [
        (Endpoints(src_ips=frozenset({"10.0.0.9"})), 0),
        (Endpoints(dst_ips=frozenset({"10.0.0.2"}), dst_ports=frozenset({80})), 2),
        (Endpoints(src_ports=frozenset({1001})), 1),
        (Endpoints(not_src_ports=frozenset({1001})), 1),
    ],
)
def test_endpoints(flows, endpoints, expected):
    assert rule(endpoints=endpoints).matches(flows.frame).sum() == expected


def test_protocol_must_match(flows):
    assert not rule(protocol=17).matches(flows.frame).any()


def test_rules_also_match_flows_seen_from_the_server_side():
    """Regression: NFStream sometimes takes the server as source; such attacks were benign."""
    frame = make_frame(
        src_ip="10.0.0.2", dst_ip="10.0.0.1", src_port=80, dst_port=np.arange(4) + 1000,
        dst2src_bytes=np.array([9, 9, 0, 9], dtype=np.float32),
    )  # fmt: skip
    ends = Endpoints(
        src_ips=frozenset({"10.0.0.1"}), dst_ports=frozenset({80}), not_src_ports=frozenset({1001})
    )
    sent = Condition("src2dst_bytes", Comparison.GT, 0)
    match = rule(start_ms=0, end_ms=9000, endpoints=ends, conditions=(sent,)).matches(frame)
    assert match.tolist() == [True, False, False, True]


def test_rules_reject_nonsense():
    with pytest.raises(DomainError):
        rule(end_ms=1000)
    with pytest.raises(DomainError):
        Condition("no_such_column", Comparison.EQ, 0)


def test_attempted_attacks_count_as_benign_but_keep_their_name(flows):
    taxonomy = AttackTaxonomy({"Hulk": AttackFamily.DOS})
    labelled = RuleLabeller(RuleBook([rule(attempted=True)]), taxonomy).label(flows)
    assert set(labelled.families) == {"benign"}
    assert labelled.origins.tolist() == ["benign", "dos", "dos", "benign"]
    assert labelled.frame["attack"].tolist() == ["", "Hulk", "Hulk", ""]


def test_taxonomy_refuses_to_guess(flows):
    with pytest.raises(UnknownAttackError):
        RuleLabeller(RuleBook([rule()]), AttackTaxonomy({})).label(flows)


def test_deduplication_ignores_identifiers_but_not_labels():
    table = make_labelled(["benign", "benign", "dos"], src2dst_bytes=np.zeros(3, np.float32))
    assert ExactDeduplicator().deduplicate(table).families.tolist() == ["benign", "dos"]


def test_tables_validate_their_schema():
    with pytest.raises(DomainError, match="lacks columns"):
        FlowTable(make_frame().drop(columns="protocol"))
    with pytest.raises(DomainError, match="missing values"):
        FlowTable(make_frame(protocol=np.nan))
    with pytest.raises(DomainError, match="unknown attack"):
        LabelledFlowTable(make_labelled(["benign"]).frame.assign(family="martian"))
