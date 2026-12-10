"""On-demand explanations from a local Ollama model. Only curated evidence leaves the API."""
import json
import os
import re

import httpx
from pydantic import BaseModel, Field, ValidationError

DEFAULT_MODEL = "qwen3-vl:2b"


class Analysis(BaseModel):
    resume: str = Field(min_length=1, max_length=650)
    hypothese: str = Field(min_length=1, max_length=650)
    recommandation: str = Field(min_length=1, max_length=650)
    references: list[str] = Field(min_length=1, max_length=12)


def security_facts(detail):
    events = detail["evidence"]
    facts = {"P1": f'{detail["rule"]} · {detail["explanation"]} Total : {len(events)} événements.'}
    # Keep the sequence bounded while retaining the end of the incident.
    selected = list(enumerate(events, 1))
    if len(selected) > 9:
        selected = selected[:4] + selected[-5:]
    for index, event in selected:
        fields = [event["event_time"], event["event_type"]]
        for key in ("outcome", "status_code", "operation", "resource", "result", "old_role", "new_role"):
            if key in event:
                fields.append(str(event[key]))
        if event.get("path") == "/administration/statut":
            fields.append("consultation du statut protégé")
        if "schedule" in event:
            fields.append(event["schedule"]["status"])
        facts[f"E{index}"] = " · ".join(fields)
    return facts


def ci_facts(row, cause):
    facts = {"P1": f"Exécution GitHub {row.run_id}, tentative {row.attempt}. Diagnostic technique : {cause}."}
    number = re.match(r"Ligne (\d+) · ", row.evidence)
    assertion = re.search(r" · assert (-?\d+) == (-?\d+)(?: · |$)", row.evidence)
    if number:
        facts["P2"] = f"Journal du job en échec, ligne {number[1]}."
        if assertion:
            facts["P2"] += f" Assertion en échec : assert {assertion[1]} == {assertion[2]}."
    return facts


def generate(facts, advice):
    model = os.getenv("DEVSEC_LLM_MODEL", DEFAULT_MODEL)
    schema = Analysis.model_json_schema()
    schema["properties"]["references"]["items"]["enum"] = list(facts)
    prompt = ("Tu aides un opérateur DevSec. Réponds uniquement en français, une phrase courte par champ. "
              "Décris les faits, une hypothèse prudente et une vérification humaine. "
              "Hypothèse au conditionnel, jamais de certitude sur une attaque ou un défaut du code. Une ligne du journal ne désigne pas une ligne du code source. "
              "Utilise exclusivement les preuves fournies. Recommande le conseil technique en priorité. Cite leurs identifiants dans references. "
              "Conseil technique : " + advice + "\nPreuves : " + json.dumps(facts, ensure_ascii=False))
    # The bundled Qwen template can spend the whole output budget thinking.
    # Complete its empty reasoning prefix before constrained JSON generation.
    raw = model == DEFAULT_MODEL
    if raw:
        prompt = "<|im_start|>user\n" + prompt + "<|im_end|>\n<|im_start|>assistant\n<think>\n</think>\n"
    try:
        with httpx.Client(trust_env=False, timeout=httpx.Timeout(float(os.getenv('DEVSEC_LLM_TIMEOUT', '120')), connect=2)) as client:
            response = client.post(os.getenv("DEVSEC_OLLAMA_URL", "http://127.0.0.1:11434") + "/api/generate",
                                   json={"model": model, "prompt": prompt, "format": schema,
                                         "stream": False, "raw": raw, "think": False,
                                         "options": {"temperature": 0, "num_ctx": 3072, "num_predict": 420}})
        response.raise_for_status()
        data = response.json()
        analysis = Analysis.model_validate_json(data["response"])
        if not data.get("done") or not set(analysis.references).issubset(facts):
            raise ValueError("Réponse incomplète ou preuve inconnue")
        return {"source": "llm", "model": model, "evidence": facts, **analysis.model_dump()}
    except (httpx.HTTPError, ValueError, KeyError, TypeError, ValidationError):
        return {"source": "fallback", "model": None, "evidence": facts,
                "resume": facts["P1"], "hypothese": "Cause à vérifier avec les preuves disponibles.",
                "recommandation": advice, "references": list(facts)}
