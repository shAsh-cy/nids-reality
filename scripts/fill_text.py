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
LAB_MIX = (  # counted in data/datasets/lab.parquet, which is not part of the repository
    "About 99% of these attack flows are HTTP floods, Slowloris or web probes. Only 21 port scan "
    "and 29 password guessing flows remain after deduplication, so the number says little about "
    "those two."
)
FAMILIES = {"ddos": "DDoS", "dos": "DoS"}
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
    parts, slow, fast, tokens, beaten = [], [], [], [], []
    for split in sorted({r["split"] for r in DATA["llm"]}):
        group = {r["model"]: r for r in DATA["llm"] if r["split"] == split}
        model, same = group[LLM_NAME], group["xgboost (same 14 values)"]
        source, target = (NAMES[n] for n in split.split(":")[1].split("->"))
        parts.append(
            f"With examples from {source} and tests on {target}, its ROC AUC was "
            f"{model['auc']:.2f}, against {same['auc']:.3f} for XGBoost on the same 14 values"
        )
        beaten += [n for n, r in group.items() if n != LLM_NAME and r["auc"] < model["auc"]]
        slow.append(model["seconds_per_flow"])
        fast.append(same["seconds_per_flow"])
        tokens.append(model["tokens_per_flow"])
    flows = group[LLM_NAME]["flows"]
    trees = len(parts) * (len(group) - 1)
    verdict = f"The language model ranked flows better in {len(beaten)} of {trees} comparisons"
    verdict += f" with trees ({', '.join(beaten)})." if beaten else " with trees."
    factor = int(f"{sum(slow) / sum(fast):.0e}".split("e")[0]) * 10 ** int(
        f"{sum(slow) / sum(fast):.0e}".split("e")[1]
    )
    price = (
        f"It needed about {sum(slow) / len(slow):.0f} seconds and {sum(tokens) / len(tokens):.0f} "
        f"tokens per flow on a laptop CPU that was also doing other work. XGBoost was roughly "
        f"{factor:,} times faster."
    )
    caution = (
        f"This is one model, one prompt, one seed and {flows} test flows per split, half of them "
        "attacks, so it is an indication and not comparable with the main tables."
    )
    body = f"{'. '.join(parts)}. {verdict} {price} {caution}"
    return {
        "README_LLM": f"**Language model pilot** (`{LLM_NAME}`, a few examples in the prompt). {body}",
        "RESULTS_LLM_COMPARISON": body,
        "BLOG_LLM": body.replace("its ROC AUC was", "the language model's ROC AUC was", 1),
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
    weak = [summary("cicids2017", "cross_dataset", m, "auc")
            for m in ("decision_tree", "isolation_forest")]  # fmt: skip
    checks = {r["attack"]: r for r in DATA["label_check"]}
    hulk = checks["dos hulk"]
    exact = [n for n, r in checks.items() if r["authors"] == r["ours"]]
    late = {d: summary(d, "temporal", "xgboost") for d in NAMES}
    carried = {
        m: (summary("csecicids2018", "temporal", m, "tpr_deployed"),
            summary("csecicids2018", "temporal", m, "fpr_deployed"))
        for m in ("random_forest", "xgboost")
    }  # fmt: skip
    late_rf = summary("csecicids2018", "temporal", "random_forest")
    collapse = (
        f"XGBoost trained on CIC-IDS2017 finds {c['corrected_random']} of attacks at 0.1% false "
        f"positives on a random split. That falls to {c['leave_one_family_out']} on average when "
        f"one attack family is hidden from training, {c['cross_dataset']} on the other public "
        f"dataset and {c['lab']} on our own lab traffic. It stays at {c['temporal']} on later days "
        "of the same dataset, whose new attacks are mostly DDoS. The same test on "
        "CSE-CIC-IDS2018, where the later attacks are also mostly DDoS, gives only "
        f"{percent(late['csecicids2018'])}."
    )
    no_drop = (
        f"Correcting the data did not lower the random-split score ({c['original_random']} with "
        f"the published files, {c['corrected_random']} after correction)."
    )
    spread = best_cross["tpr_oracle"]["sd"] * 100
    cross_best = (
        "At 0.1% false positives, the best average result across datasets is "
        f"{percent(best_cross['tpr_oracle']['mean'])} ({MODELS[best_cross['model']]}, trained on "
        f"{NAMES[best_cross['train_on']]}, ± {spread:.1f} points between seeds)."
    )
    lowest_fpr = extreme("cross_dataset", "fpr_deployed", min)["fpr_deployed"]["mean"]
    fpr = (
        "With a threshold carried over from validation data, the false-positive rate in the other "
        f"dataset was {percent(lowest_fpr)} to {percent(worst_fpr['fpr_deployed']['mean'])} "
        f"instead of the planned 0.1%. The worst case was the {worst_model} trained on "
        f"{NAMES[worst_fpr['train_on']]}: {percent(worst_fpr['fpr_deployed']['mean'])}, "
        f"{ratio:.0f} times the plan, while it found "
        f"{percent(worst_fpr['tpr_deployed']['mean'])} of the attacks."
    )
    auc = (
        f"ROC AUC across datasets stays at {xgb[0]:.2f} and {xgb[1]:.2f} for XGBoost, "
        f"{rf[0]:.2f} and {rf[1]:.2f} for the random forest, and {mlp[0]:.2f} and {mlp[1]:.2f} "
        "for the neural network (trained on 2017 and on 2018). For these three models the ranking "
        "keeps some signal, but not where an analyst would need it, at very few false alarms. "
        f"Trained on 2017, the decision tree ({weak[0]:.2f}) and the Isolation Forest "
        f"({weak[1]:.2f}) are close to chance."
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
        f"{FAMILIES.get(r['held_out'], r['held_out'].replace('_', ' '))} in {NAMES[r['train_on']]} "
        f"({percent(r['tpr_oracle']['mean'])})"
        for r in found
    )
    dos = {r["train_on"]: r["tpr_oracle"] for r in rows("leave_one_family_out", model="xgboost",
                                                         held_out="dos")}  # fmt: skip
    families = (
        f"At 0.1% false positives, XGBoost finds under 5% of the attacks in {low} of {total} "
        f"hidden-family tests. It does better on {better}. DoS and DDoS are related, and hiding "
        "one leaves the other in training. This may help, but it is not a full explanation: DoS in "
        f"CSE-CIC-IDS2018 is found only {percent(dos['csecicids2018']['mean'])} of the time "
        "although DDoS stays in training, and the DoS result in CIC-IDS2017 varies widely between "
        f"seeds (± {dos['cicids2017']['sd'] * 100:.1f} points)."
    )
    label = (
        f"{len(exact)} of {len(checks)} attack types match the published count exactly. DoS Hulk "
        f"has {hulk['ours']:,} flows against {hulk['authors']:,}. Slow DoS attacks are split into "
        "more flows, because NFStream ends a flow after 60 quiet seconds. Heartbleed, Infiltration "
        "and Slowhttptest differ most in relative terms."
    )
    lab_auc = max(r["auc"]["mean"] for r in rows("lab", model="random_forest"))
    lab = (
        "On average over seeds, no model finds more than "
        f"{percent(best_lab['tpr_oracle']['mean'])} of the lab attacks at 0.1% false positives. "
        f"{LAB_MIX} The random forest still ranks lab attacks well above benign flows overall (ROC "
        f"AUC up to {lab_auc:.2f}), but not at so few false alarms. The lab is small and scripted, "
        "so this does not show how the models would do in a company."
    )
    return llm() | {
        "README_RESULT": f"**Not reliably.** {collapse} {no_drop} At a "
        "budget of 0.1% false positives, these detectors miss most attacks from unseen families "
        "and other networks, with exceptions such as DDoS when only that family was hidden. With more false alarms, some attack "
        "types do transfer.",
        "ABSTRACT_RESULTS": f"{collapse} {no_drop} {fpr}",
        "RESULTS_LABEL_CHECK": label,
        "RESULTS_HEADLINE": f"{collapse} {no_drop} The two setups differ in features, labels, flow "
        "construction and duplicates at once, so the small difference has no single cause. The "
        "tree ensembles score higher than the neural network in all three random splits.",
        "RESULTS_TEMPORAL": f"XGBoost keeps {percent(late['cicids2017'])} on the later days of "
        f"2017. On the later days of 2018 it finds {percent(late['csecicids2018'])} on average, "
        f"with a large spread between seeds, and the random forest {percent(late_rf)}. Both later "
        "periods are mostly DDoS, with DoS in training, so similarity between attacks does not "
        "explain the difference. The 2018 result is very sensitive to the threshold: with the "
        "threshold carried over from validation data, the random forest finds "
        f"{percent(carried['random_forest'][0])} at {carried['random_forest'][1]:.2%} false "
        f"positives and XGBoost {percent(carried['xgboost'][0])} at {carried['xgboost'][1]:.2%}.",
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
        "recording. Better labels did not change that. What changed the result was the test: the "
        "artefact is the random split of one dataset. Before I trust a "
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
