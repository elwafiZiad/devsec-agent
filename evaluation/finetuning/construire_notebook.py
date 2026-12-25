"""Assemble le notebook Kaggle à partir de notebook_source.py et de devsec/ci_text.py.

python -m evaluation.finetuning.construire_notebook
"""
import json
from pathlib import Path

HERE = Path(__file__).parent
ROOT = HERE.parents[1]
NOTEBOOK = HERE / "devsec_finetuning_ci.ipynb"


def cells(source):
    for block in source.split("# %%")[1:]:
        header, _, body = block.partition("\n")
        body = body.strip("\n")
        if header.strip() == "[markdown]":
            text = "\n".join(line[2:] if line.startswith("# ") else "" for line in body.splitlines())
            yield {"cell_type": "markdown", "metadata": {}, "source": text.splitlines(keepends=True)}
        else:
            yield {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
                   "source": body.splitlines(keepends=True)}


def build():
    source = (HERE / "notebook_source.py").read_text(encoding="utf-8")
    shared = (ROOT / "devsec" / "ci_text.py").read_text(encoding="utf-8").strip()
    if source.count("#@@ci_text@@") != 1:
        raise ValueError("Emplacement de ci_text.py introuvable")
    items = list(cells(source.replace("#@@ci_text@@", shared)))
    for number, cell in enumerate(items):
        cell["id"] = f"cellule-{number:02d}"
    return {"cells": items, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                                         "language_info": {"name": "python"},
                                         "kaggle": {"accelerator": "nvidiaTeslaT4", "isGpuEnabled": True, "isInternetEnabled": True}},
            "nbformat": 4, "nbformat_minor": 5}


if __name__ == "__main__":
    NOTEBOOK.write_text(json.dumps(build(), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(NOTEBOOK)
