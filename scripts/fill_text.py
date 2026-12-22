"""Fill the {{MARKER}} sentences of the documents with numbers from the results.

Run once after ``nids report``; it replaces the markers.
"""

import json
from pathlib import Path
from typing import Any

DOCUMENTS = (
    "README.md",
    "docs/paper/paper.md",
    "docs/blog/your-99-9-ids-is-a-dataset-artefact.md",
)
DATA: dict[str, Any] = json.loads(Path("results/dashboard.json").read_text())
NAMES = {"cicids2017": "CIC-IDS2017", "csecicids2018": "CSE-CIC-IDS2018"}
MODELS = {
    "decision_tree": "decision tree",
    "random_forest": "random forest",
    "xgboost": "XGBoost",
    "isolation_forest": "Isolation Forest",
    "mlp": "neural network",
}
LLM_NAME = "qwen2.5:7b-instruct"


def percent(value: float) -> str:
    """Format a share so that a small value never looks like zero."""
    return f"{value:.1%}" if value >= 0.0005 or value == 0 else "under 0.05%"


def summary(train_on: str, scheme: str, model: str, measure: str = "tpr_oracle") -> float:
    """Return one mean from the summary."""
    for row in DATA["summary"]:
        if (row["train_on"], row["scheme"], row["model"]) == (train_on, scheme, model):
            return float(row[measure]["mean"])
    raise KeyError((train_on, scheme, model))


def rows(scheme: str, **where: str) -> list[dict[str, Any]]:
    """Return the arrangements of a scheme that match."""
    chosen = [r for r in DATA["arrangements"] if r["scheme"] == scheme]
    return [r for r in chosen if all(r[k] == v for k, v in where.items())]


def extreme(scheme: str, measure: str, pick: Any = max) -> dict[str, Any]:  # noqa: ANN401
    """Return the arrangement with the highest or lowest mean."""
    return pick(rows(scheme), key=lambda r: r[measure]["mean"])  # type: ignore[no-any-return]


def chain() -> dict[str, str]:
    """Return XGBoost's detection for 2017 under every scheme."""
    schemes = ("original_random", "corrected_random", "temporal", "leave_one_family_out",
               "cross_dataset", "lab")  # fmt: skip
    return {s: percent(summary("cicids2017", s, "xgboost")) for s in schemes}


def hidden_families() -> tuple[int, int]:
    """Count hidden families that XGBoost finds in less than 5% of cases, and all of them."""
    cells = rows("leave_one_family_out", model="xgboost")
    return sum(r["tpr_oracle"]["mean"] < 0.05 for r in cells), len(cells)


def llm() -> dict[str, str]:
    """Describe the language-model pilot."""
    if not DATA["llm"]:
        text = "The language model pilot has not been run yet."
        return dict.fromkeys(("README_LLM", "RESULTS_LLM_COMPARISON", "BLOG_LLM"), text)
    table = DATA["llm"]
    parts, cost = [], []
    for split in sorted({r["split"] for r in table}):
        group = {r["model"]: r for r in table if r["split"] == split}
        model, same = group[LLM_NAME], group["xgboost (same 14 values)"]
        parts.append(
            f"`{split}`: ROC AUC {model['auc']:.2f} for the language model and {same['auc']:.2f} "
            f"for XGBoost on the same 14 values, balanced macro-F1 {model['balanced_f1']:.2f} "
            f"and {same['balanced_f1']:.2f}"
        )
        cost.append((model, same))
    slow = sum(m["seconds_per_flow"] for m, _ in cost) / len(cost)
    fast = sum(s["seconds_per_flow"] for _, s in cost) / len(cost)
    tokens = sum(m["tokens_per_flow"] for m, _ in cost) / len(cost)
    flows = cost[0][0]["flows"]
    price = (
        f"It needed {slow:.1f} seconds and about {tokens:.0f} tokens per flow on a laptop CPU; "
        f"XGBoost needed {fast * 1000:.1f} milliseconds, which is about {slow / fast:,.0f} times "
        "faster."
    )
    better = sum(m["auc"] > s["auc"] for m, s in cost)
    verdict = f"The language model had the higher ROC AUC in {better} of {len(cost)} tests."
    caution = (
        f"With one seed and {flows} test flows per split, these are indications, not a ranking."
    )
    body = f"{'. '.join(parts)}. {verdict} {price} {caution}"
    return {
        "README_LLM": f"**Language model pilot** (`{LLM_NAME}`, few-shot, CPU). {body}",
        "RESULTS_LLM_COMPARISON": body,
        "BLOG_LLM": f"{verdict} {price} {caution}",
    }


def texts() -> dict[str, str]:
    """Build every sentence."""
    c = chain()
    low, total = hidden_families()
    best_cross = extreme("cross_dataset", "tpr_oracle")
    best_lab = extreme("lab", "tpr_oracle")
    worst_fpr = extreme("cross_dataset", "fpr_deployed")
    worst_model = MODELS[worst_fpr["model"]]
    ratio = worst_fpr["fpr_deployed"]["mean"] / 0.001
    rf, mlp = (
        [summary(d, "cross_dataset", m, "auc") for d in NAMES] for m in ("random_forest", "mlp")
    )
    xgb = [summary(d, "cross_dataset", "xgboost", "auc") for d in NAMES]
    checks = {r["attack"]: r for r in DATA["label_check"]}
    hulk = checks["dos hulk"]
    exact = [n for n, r in checks.items() if r["authors"] == r["ours"]]
    late = {d: percent(summary(d, "temporal", "xgboost")) for d in NAMES}
    late_rf = percent(summary("csecicids2018", "temporal", "random_forest"))
    collapse = (
        f"XGBoost trained on CIC-IDS2017 finds {c['corrected_random']} of attacks at 0.1% false "
        f"positives on a random split. That falls to {c['leave_one_family_out']} on average when "
        f"one attack family is hidden from training, {c['cross_dataset']} on the other public "
        f"dataset and {c['lab']} on our own lab traffic. It stays at {c['temporal']} on later days of "
        "the same dataset, whose new attacks are mostly DDoS, a close relative of the DoS attacks "
        "in training."
    )
    no_drop = (
        f"Correcting the data did not lower the random-split score ({c['original_random']} with "
        f"the published files, {c['corrected_random']} after correction)."
    )
    cross_best = (
        f"The best result across datasets is {percent(best_cross['tpr_oracle']['mean'])} "
        f"({MODELS[best_cross['model']]}, trained on {NAMES[best_cross['train_on']]})."
    )
    fpr = (
        f"With a threshold carried over from validation data, the {worst_model} trained on "
        f"{NAMES[worst_fpr['train_on']]} raised false alarms on "
        f"{percent(worst_fpr['fpr_deployed']['mean'])} of benign flows in the other dataset, "
        f"{ratio:.0f} times the planned 0.1%."
    )
    auc = (
        f"ROC AUC across datasets stays at {xgb[0]:.2f} and {xgb[1]:.2f} for XGBoost, "
        f"{rf[0]:.2f} and {rf[1]:.2f} for the random forest, and {mlp[0]:.2f} and {mlp[1]:.2f} "
        "for the neural network (trained on 2017 and on 2018). The ranking therefore keeps some "
        "signal, but not where an analyst would need it, at very few false alarms."
    )
    found = sorted(
        (
            r
            for r in rows("leave_one_family_out", model="xgboost")
            if r["tpr_oracle"]["mean"] >= 0.05
        ),
        key=lambda r: -r["tpr_oracle"]["mean"],
    )
    better = ", ".join(
        f"{r['held_out'].replace('_', ' ')} in {NAMES[r['train_on']]} "
        f"({percent(r['tpr_oracle']['mean'])})"
        for r in found
    )
    families = (
        f"XGBoost finds under 5% of the attacks in {low} of {total} hidden-family tests. It does "
        f"better on {better}. DoS and DDoS are closely related, and hiding one leaves the other in "
        "training, which most likely explains the high values."
    )
    label = (
        f"{len(exact)} of {len(checks)} attack types match the published count exactly. DoS Hulk "
        f"has {hulk['ours']:,} flows against {hulk['authors']:,}. Slow DoS attacks are split into "
        "more flows, because NFStream ends a flow after 60 quiet seconds. Heartbleed, Infiltration "
        "and Slowhttptest differ most in relative terms."
    )
    lab = (
        f"No model finds more than {percent(best_lab['tpr_oracle']['mean'])} of the lab attacks at "
        "0.1% false positives. The lab is small and scripted, so this shows that the models do not "
        "transfer to this traffic, not how they would do in a company."
    )
    return llm() | {
        "README_RESULT": f"**Not reliably.** {collapse} {no_drop} These "
        "detectors break on attacks and networks unlike the ones they were trained on.",
        "ABSTRACT_RESULTS": f"{collapse} {no_drop} {fpr}",
        "RESULTS_LABEL_CHECK": label,
        "RESULTS_HEADLINE": f"{collapse} {no_drop} The two setups differ in features, labels, flow "
        "construction and duplicates at once, so the small difference has no single cause. The "
        "tree ensembles are at least as good as the neural network in both random splits.",
        "RESULTS_TEMPORAL": f"XGBoost keeps {late['cicids2017']} on the later days of 2017, where "
        "most attack flows are DDoS and DoS was part of the training data. On the later days of "
        f"2018 it finds {late['csecicids2018']} on average, with a large spread between seeds, "
        f"and the random forest {late_rf}. These days hold only attack families absent from "
        "training, so the result depends on how similar a new attack is to a known one.",
        "RESULTS_LEAVE_ONE_FAMILY_OUT": families,
        "RESULTS_CROSS_DATASET": f"{cross_best} {auc} {fpr}",
        "RESULTS_LAB": lab,
        "BLOG_SUMMARY": f"The short version: {collapse} {no_drop}",
        "BLOG_LABEL_CHECK": f"In the end I had {hulk['ours']:,} Hulk flows, against "
        f"{hulk['authors']:,} in the authors' corrected release.",
        "BLOG_UNSEEN_FAMILIES": families,
        "BLOG_CROSS_DATASET": cross_best,
        "BLOG_LAB": lab,
        "BLOG_DEPLOYED_FALSE_POSITIVES": fpr,
        "BLOG_CONCLUSION": "A high score on a random split shows that a model can recognise a "
        "recording. It does not show that the model can find an attack. Before I trust a "
        "detector now, I ask three things: which attacks were missing from training, which network "
        "it was tested on, and how the alarm threshold was chosen.",
    }


def main() -> None:
    """Replace every marker."""
    for name in DOCUMENTS:
        path = Path(name)
        content = path.read_text()
        for marker, text in texts().items():
            content = content.replace(f"{{{{{marker}}}}}", text)
        path.write_text(content)
        print(name, "left:", content.count("{{"))


if __name__ == "__main__":
    main()
