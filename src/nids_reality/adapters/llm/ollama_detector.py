"""A local language model behind the same port as every other detector."""

import json
import logging
import time
import urllib.request
from collections.abc import Callable, Mapping
from string import Template
from typing import Any

import numpy as np

from nids_reality.adapters.llm.flow_text import describe
from nids_reality.domain.comparison import Usage
from nids_reality.domain.evaluation import Scores
from nids_reality.domain.samples import Samples

log = logging.getLogger(__name__)
_URL = "http://127.0.0.1:11434/api/generate"
_SCHEMA = {
    "type": "object",
    "properties": {"suspicion": {"type": "integer", "minimum": 0, "maximum": 100}},
    "required": ["suspicion"],
}
Transport = Callable[[Mapping[str, Any]], Mapping[str, Any]]


def post_to_ollama(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    """Send one request to the local Ollama server."""
    body = json.dumps(payload).encode()
    request = urllib.request.Request(_URL, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=600) as response:  # noqa: S310 - fixed local URL
        reply: Mapping[str, Any] = json.load(response)
    return reply


class OllamaDetector:
    """Few-shot prompting; the examples come from the training data only."""

    def __init__(
        self, model: str, template: str, seed: int, shots: int = 8,
        transport: Transport = post_to_ollama,
    ) -> None:  # fmt: skip
        self._model, self._template = model, Template(template)
        self._seed, self._shots, self._transport = seed, shots, transport
        self._examples = ""
        self._usage = Usage()

    @property
    def usage(self) -> Usage:
        """Return the cost accumulated so far."""
        return self._usage

    def fit(self, train: Samples) -> None:
        """Pick examples: half benign, half attacks from different families."""
        rng = np.random.default_rng(self._seed)
        benign = rng.choice(np.flatnonzero(~train.y), self._shots // 2, replace=False)
        families = rng.permutation(sorted(set(train.families[train.y])))
        chosen = np.resize(families, self._shots - len(benign))
        attacks = [rng.choice(np.flatnonzero(train.families == f)) for f in chosen]
        lines = [
            f'Flow: {describe(train, int(row))}\n{{"suspicion": {100 if train.y[row] else 0}}}'
            for row in rng.permutation([*benign, *attacks])
        ]
        self._examples = "\n".join(lines)

    def score(self, samples: Samples) -> Scores:
        """Ask the model about every flow, one request each."""
        return np.array([self._ask(describe(samples, i)) for i in range(len(samples))], np.float64)

    def _ask(self, flow: str) -> float:
        started = time.perf_counter()
        reply = self._transport({
            "model": self._model, "stream": False, "format": _SCHEMA, "keep_alive": "30m",
            "prompt": self._template.substitute(examples=self._examples, flow=flow),
            "options": {"temperature": 0, "seed": self._seed, "num_predict": 24, "num_ctx": 4096},
        })  # fmt: skip
        value = _parse(str(reply["response"]))
        self._usage += Usage(
            flows=1,
            prompt_tokens=int(reply.get("prompt_eval_count", 0)),
            output_tokens=int(reply.get("eval_count", 0)),
            seconds=time.perf_counter() - started,
            unparsable=int(value is None),
        )
        if self._usage.flows % 25 == 0:
            log.info("llm progress: %s", self._usage)
        return 0.0 if value is None else value


def _parse(text: str) -> float | None:
    try:
        return float(json.loads(text)["suspicion"])
    except (ValueError, KeyError, TypeError):
        return None
