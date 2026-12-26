"""Fine-tuned models for CI logs: where the error is, then its family. Processor only.

The files come from evaluation/finetuning and stay in .local/ci-modele. They are optional: without them the agent
keeps its signatures. The result is a hypothesis shown to people; it never changes the diagnosis nor reaches the LLM.
"""
import functools
import hashlib
import json
import logging

import numpy as np

from .ci_diagnosis import step_lines, step_output
from .ci_text import GENERIC, clean, job_excerpt, windows
from .config import LOCAL

FOLDER = LOCAL / "ci-modele"
# Shown only from this confidence: 81 % right on unseen repositories, against 63 % without a threshold (fiche.json).
FAMILY_THRESHOLD = 0.8


def readable(log, step):
    """Cleaned [(number, text)] of the lines that can hold the cause, without the general exit messages."""
    lines = [(number, clean(line.removeprefix("##[error]"))) for number, line in step_output(step_lines(log, step))]
    return [(number, text) for number, text in lines if text and not text.startswith("##[") and not GENERIC.search(text)]


class CIModel:
    def __init__(self, folder):
        from onnxruntime import InferenceSession
        from tokenizers import Tokenizer

        self.card = json.loads((folder / "fiche.json").read_text(encoding="utf-8"))
        if self.card["essai"]:
            raise ValueError("modèle d’essai, à ne pas utiliser")
        for name, digest in self.card["sha256"].items():
            if hashlib.sha256((folder / name).read_bytes()).hexdigest() != digest:
                raise ValueError(f"empreinte incorrecte pour {name}")
        self.tokenizer = Tokenizer.from_file(str(folder / "tokenizer.json"))
        self.tokenizer.no_padding()
        self.tokenizer.enable_truncation(self.card["longueur"])
        self.place, self.family = (InferenceSession(str(folder / name), providers=["CPUExecutionProvider"])
                                   for name in ("endroit.onnx", "famille.onnx"))

    @staticmethod
    def run(session, tokens):
        tokens = np.array([tokens], dtype=np.int64)
        return session.run(None, {"input_ids": tokens, "attention_mask": np.ones_like(tokens)})[0][0]

    def locate(self, lines):
        """Most likely line of [(number, text)] and the confidence of the model in it."""
        lines = lines[-self.card["lignes_max"]:]
        cut = self.card["jetons_ligne"]
        tokens = [e.ids[:cut] for e in self.tokenizer.encode_batch([text for _, text in lines], add_special_tokens=False)]
        scores = np.full(len(lines), -np.inf)
        for block, places in windows(tokens, self.card["longueur"], self.card["jeton_debut"], self.card["jeton_ligne"]):
            marks = self.run(self.place, block)
            for position, index in places:
                scores[index] = max(scores[index], marks[position, 0])
        best = int(scores.argmax())
        return (*lines[best], float(1 / (1 + np.exp(-scores[best]))))

    def classify(self, excerpt):
        marks = self.run(self.family, self.tokenizer.encode(excerpt).ids)
        odds = np.exp(marks - marks.max())
        best = int(odds.argmax())
        return self.card["familles"][best], float(odds[best] / odds.sum())

    def read(self, log, step, job):
        """Hint for one failed step, or None when its log holds nothing to read."""
        lines = readable(log, step)
        if not lines:
            return None
        number, text, sure = self.locate(lines)
        hint = {"line": number, "excerpt": text[:200], "line_confidence": sure, "family": "", "family_confidence": 0.0,
                "model": self.card["version"]}
        excerpt = job_excerpt(log, job)
        if excerpt:
            hint["family"], hint["family_confidence"] = self.classify(excerpt)
        return hint


@functools.lru_cache(maxsize=1)
def current():
    """The installed model, or None. A broken or trial model is refused once, with its reason in the log."""
    if not (FOLDER / "fiche.json").exists():
        return None
    try:
        return CIModel(FOLDER)
    except Exception as error:
        logging.warning("Modèle CI ignoré : %s", error)
        return None
