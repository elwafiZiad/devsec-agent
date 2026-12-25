"""Import failed GitHub Actions attempts of the followed repository, using read-only requests."""
import json
import logging
import os
import shutil
import subprocess
import time

import httpx
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from . import ci_fixes, ci_model, ci_repository, ci_source
from .config import ROOT, settings
from .ci_diagnosis import classify, silent, failing_part
from .ci_excerpt import excerpt, likely
from .database import CICorrection, CIDiagnosis, CIExcerpt, CIHint, CIIncident, CIOtherJobs, database

# The project's own repository: deployments and reruns never leave it, whatever repository is followed.
REPO = ci_source.HOME
API = f"https://api.github.com/repos/{REPO}"
OWN_RUNS, OTHER_RUNS = 30, 10  # Attempts read at once. A public project can fail hundreds of times a day.
WITHOUT_TOKEN = 600  # GitHub allows 60 requests an hour without a token: the readings are then ten minutes apart.


PATIENCE = 3600  # An absent log is asked for again after an hour, or at once when the access to GitHub changes or somebody asks.
OTHER_JOBS = 4  # Logs read beyond the first failed job of a run; the other jobs are only named.
REFUSED, GONE = (401, 403), (404, 410)


def repository_git_token():
    """Token of the GitHub connection that Git keeps on this machine. The folder of DevSec need not be a Git repository."""
    if not shutil.which("git"):
        return None
    try:
        result = subprocess.run(
            ["git", "credential", "fill"], cwd=ROOT, capture_output=True, text=True,
            input=f"protocol=https\nhost=github.com\npath={REPO}.git\n\n", timeout=30,  # Slow on a busy computer.
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "Never"},
        )
    except (OSError, subprocess.SubprocessError):
        return None
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    return fields.get("password")


def credentials():
    token = os.environ.get("DEVSEC_GITHUB_TOKEN") or repository_git_token()
    return {"Authorization": f"Bearer {token}"} if token else {}


def get_json(client, path, headers, api=API, **params):
    # A renamed repository answers with a redirection; httpx keeps the token on the same host only.
    response = client.get(api + path, headers=headers, params=params, follow_redirects=True)
    response.raise_for_status()
    return response.json()


def failed_jobs(client, run_id, attempt, headers, api=API):
    """(jobs that failed, whether the run had any job at all)."""
    jobs, page = [], 1
    while True:
        found = get_json(client, f"/actions/runs/{run_id}/attempts/{attempt}/jobs", headers, api, per_page=100, page=page)["jobs"]
        jobs += found
        if len(found) < 100 or page == 10:
            return [job for job in jobs if job["conclusion"] in ("failure", "timed_out")], bool(jobs)
        page += 1


def download(client, api, job, headers):
    """(log, status): the log is None when GitHub refuses it or no longer has it."""
    response = client.get(api + f"/actions/jobs/{int(job['id'])}/logs", headers=headers)
    if response.is_redirect:
        # Signed download URL. No GitHub credentials go to the storage host.
        response = client.get(response.headers["location"], follow_redirects=True)
    if response.status_code in REFUSED + GONE and response.headers.get("x-ratelimit-remaining") != "0":
        return None, response.status_code
    response.raise_for_status()
    return response.text, response.status_code


def missing_log(status, headers):
    """Evidence kept without a log: the reason. ci_corrections says what to do about each."""
    if status in GONE:
        return f"Journal supprimé ou introuvable sur GitHub (HTTP {status})."
    if headers:
        return f"Journal refusé par GitHub : la connexion utilisée n’a pas le droit de le lire (HTTP {status})."
    return f"Journal refusé par GitHub : aucune connexion GitHub sur ce poste (HTTP {status})."


def read_hint(log, step, job):
    """Optional reading by the fine-tuned model. Its failure never blocks the import of an incident."""
    model = ci_model.current()
    try:
        return model.read(log, step, job) if model else None
    except Exception:
        logging.exception("Lecture par le modèle affiné impossible, diagnostic conservé")
        return None


def read_correction(log, step, job, category, proof):
    """Correction found in the whole log. Its failure never blocks the import of an incident."""
    try:
        return ci_fixes.correct(log, step, job, category, proof)
    except Exception:
        logging.exception("Lecture de la correction impossible, diagnostic conservé")
        return None


def locate(log, step):
    """The rules recognise no family: (category, evidence) from the most likely line, else from the command that failed."""
    line = likely(log, step)
    if line and line["sure"]:
        return "located", f"Ligne {line['line']} · {line['text']}"
    command = silent(failing_part(log, step)) or "Aucune signature reconnue dans le journal de l’étape."
    return "unknown", f"Ligne {line['line']} · {line['text']} · dernière ligne affichée. {command}" if line else command


def read_job(client, api, job, headers):
    """Everything read about one failed job, as plain values."""
    step = next((s for s in job["steps"] if s["conclusion"] in ("failure", "timed_out")), {"name": job["name"]})
    found = {"job": job["name"], "step": step["name"], "test": "", "hint": None, "fix": None, "lines": []}
    log, status = download(client, api, job, headers)
    if log is None:
        return {**found, "category": "unavailable", "proof": missing_log(status, headers), "refused": status in REFUSED}
    category, test, proof = classify(log, step, job["name"])
    fix = read_correction(log, step, job["name"], category, proof)
    if fix and fix["evidence"]:
        # The diagnosis had read nothing in this log: the rule names the cause and its line.
        category, proof = fix["category"], fix["evidence"]
    hint = read_hint(log, step, job["name"])
    if category == "unknown":
        category, proof = locate(log, step)
    return {**found, "category": category, "test": test, "proof": proof, "hint": hint, "fix": fix, "lines": excerpt(log, step, proof),
            "requirements": ci_repository.installed_files(log), "setting": ci_repository.setting(log, step, job["name"]) if category == "dependency" else None}


def refused_workflow(run):
    """A failed run without any job: GitHub could not start it from its workflow file."""
    path = run.get("path") or ""
    named = f" {path}" if ci_source.WORKFLOW.fullmatch(path.removeprefix(".github/workflows/")) else ""
    return {"job": "", "step": "", "category": "configuration", "test": "", "hint": None, "lines": [],
            "proof": f"Aucun job n’a démarré : GitHub a très probablement refusé le fichier de workflow{named}.",
            "fix": {"text": f"Ouvrir l’exécution sur GitHub : la page cite la ligne refusée. Vérifier ensuite l’indentation, les clés et les expressions du fichier{named or ' de workflow'}.",
                    "command": f"actionlint{named}"}}


def brief(found):
    """What is kept of a second failed job."""
    return {"job": found["job"], "step": found["step"], "category": found["category"], "evidence": found["proof"], "correction": (found["fix"] or {}).get("text", "")}


def family_of(job):
    """« test (3.10, ubuntu) » and « test (3.12, windows) » are one job of the workflow run on two settings."""
    step = next((s["name"] for s in job["steps"] if s["conclusion"] in ("failure", "timed_out")), "")
    return job["name"].split(" (")[0], step


def read_others(client, api, jobs, first, headers):
    """The other failed jobs of the run. One log is read for each kind of job; its other settings are only counted."""
    groups = {}
    for job in jobs:
        groups.setdefault(family_of(job), []).append(job)
    same = groups.pop(family_of(first), [first])
    others = [{"job": job["name"], "step": "", "category": "same", "evidence": "", "correction": ""} for job in same if job is not first]
    for number, group in enumerate(groups.values()):
        named = {"job": group[0]["name"], "step": family_of(group[0])[1], "category": "unread", "evidence": "", "correction": ""}
        if headers and number < OTHER_JOBS:  # Without a connection GitHub refuses these logs too.
            try:
                named = brief(read_job(client, api, group[0], headers))
            except httpx.HTTPError as error:
                logging.warning("Journal d’un autre job non lu (%s)", type(error).__name__)
        others += [named] + [{**named, "job": job["name"], "category": "same", "evidence": "", "correction": ""} for job in group[1:]]
    return others


def store(db, run, key, repo, found, others, now):
    """Write one reading. A reading that says less than the one already kept changes nothing but its date."""
    incident = db.get(CIIncident, key, with_for_update=True)
    diagnosis = db.get(CIDiagnosis, key)
    if incident is None:
        incident = CIIncident(run_id=key[0], attempt=key[1], repo=repo, branch=run["head_branch"] or "", sha=run["head_sha"], updated=run["updated_at"])
        db.add(incident)
    category = found["category"]
    if category == "unavailable" and diagnosis and diagnosis.category != "unavailable":
        diagnosis.checked_at = now
        if not found["refused"]:
            db.merge(CICorrection(run_id=key[0], attempt=key[1], text="", command="", rules=ci_fixes.VERSION_OF_RULES))
            if not db.get(CIExcerpt, key):
                db.merge(CIExcerpt(run_id=key[0], attempt=key[1], lines="[]"))
        return
    if category in ("unavailable", "unknown", "located") and incident.test:
        # A previous importer retained a pytest result before the log expired.
        category = "test"
    else:
        incident.job, incident.step = found["job"], found["step"]
        incident.test, incident.evidence = found["test"], found["proof"]
    db.flush()
    if diagnosis is None:
        diagnosis = CIDiagnosis(run_id=key[0], attempt=key[1])
        db.add(diagnosis)
    diagnosis.category, diagnosis.checked_at = category, now
    if found["hint"]:
        db.merge(CIHint(run_id=key[0], attempt=key[1], **found["hint"]))
    if category != "unavailable":
        fix = found["fix"] or {}
        db.merge(CIExcerpt(run_id=key[0], attempt=key[1], lines=json.dumps(found["lines"], ensure_ascii=False)))
        db.merge(CICorrection(run_id=key[0], attempt=key[1], text=fix.get("text") or "", command=fix.get("command") or "", rules=ci_fixes.VERSION_OF_RULES))
    db.merge(CIOtherJobs(run_id=key[0], attempt=key[1], jobs=json.dumps(others, ensure_ascii=False)))
    db.flush()


def refusal(exc, headers):
    """What the operator can do about an answer of GitHub, and the number of seconds to wait before asking again."""
    if isinstance(exc, httpx.HTTPStatusError):
        status, limits = exc.response.status_code, exc.response.headers
        if status in (403, 429) and (limits.get("x-ratelimit-remaining") == "0" or limits.get("retry-after")):
            reset, after = limits.get("x-ratelimit-reset", ""), limits.get("retry-after", "")
            wait = int(after) if after.isdigit() else max(60, int(reset) - int(time.time())) if reset.isdigit() else 900
            wait = min(wait, 3600)
            return (f"Limite de requêtes GitHub atteinte : nouvelle lecture dans {max(1, round(wait / 60))} min."
                    + ("" if headers else " Un jeton en lecture seule (DEVSEC_GITHUB_TOKEN) relève cette limite.")), wait
        if status == 401:
            return "GitHub refuse le jeton : vérifier DEVSEC_GITHUB_TOKEN.", 0
        if status == 404:
            return "Dépôt ou workflow introuvable" + (" avec ce jeton." if headers else ", ou dépôt privé : dans ce cas, définir DEVSEC_GITHUB_TOKEN (lecture seule)."), 0
        return f"GitHub a répondu HTTP {status}.", 0
    return "GitHub injoignable depuis cette machine." if isinstance(exc, httpx.RequestError) else f"Lecture interrompue ({type(exc).__name__}).", 0


def settled(db, key):
    """Whether a run was read with the current rules. An absent log leaves it open."""
    diagnosis, correction = db.get(CIDiagnosis, key), db.get(CICorrection, key)
    return bool(diagnosis and diagnosis.category != "unavailable" and db.get(CIExcerpt, key)
                and correction and correction.rules >= ci_fixes.VERSION_OF_RULES)


def synchronize(client, sessions, headers, since=0):
    """Read the recent failed runs of the followed repository. `since`: an absent log asked for before that date is asked for again."""
    with sessions() as db:
        repo, workflow = ci_source.current(db)
    api, home = f"https://api.github.com/repos/{repo}", ci_source.is_home(repo)
    listing = f"/actions/workflows/{workflow}/runs" if workflow else "/actions/runs"
    runs = get_json(client, listing, headers, api, status="failure", per_page=OWN_RUNS if home else OTHER_RUNS)["workflow_runs"]
    refused = 0
    for run in runs:
        key = int(run["id"]), int(run["run_attempt"])
        with sessions() as db:
            if settled(db, key):
                continue
            previous = db.get(CIDiagnosis, key)
            if previous and previous.checked_at >= max(since, time.time() - PATIENCE):
                refused += previous.category == "unavailable" and "refusé" in db.get(CIIncident, key).evidence
                continue
        failed, started = failed_jobs(client, *key, headers, api)
        if started and not failed:
            continue
        found = read_job(client, api, failed[0], headers) if failed else refused_workflow(run)
        found["fix"] = ci_repository.refine(client, api, run, headers, found)
        others = read_others(client, api, failed, failed[0], headers) if failed else []
        refused += found.get("refused", False)
        with sessions.begin() as db:
            if db.bind.dialect.name == "sqlite":
                # Take the write lock before reading, as the rules do: a later upgrade fails while they are writing.
                db.execute(text("BEGIN IMMEDIATE"))
            try:
                with db.begin_nested():
                    store(db, run, key, repo, found, others, int(time.time()))
            except IntegrityError:
                if db.get(CIDiagnosis, key) is None:
                    raise
    if refused:
        return False, ("GitHub refuse la lecture des journaux" + (" avec cette connexion : il lui faut le droit de lire ce dépôt (Actions en lecture pour un jeton)." if headers else
                       " sans connexion, même pour un dépôt public : connecter Git à GitHub sur ce poste, ou définir DEVSEC_GITHUB_TOKEN (lecture seule)."))
    return True, "Dernières exécutions en échec lues." if runs else "Aucune exécution en échec dans ce dépôt."


def follow(client, sessions, headers, state):
    """One reading of the followed repository, when it is due; its outcome is kept for the dashboard."""
    with sessions() as db:
        asked = ci_source.current(db), ci_source.last_request(db), hash(headers.get("Authorization"))
    if asked != state.get("asked"):
        # Another repository, somebody pressed « Relire maintenant », or GitHub became reachable: absent logs are asked for again.
        state.update(asked=asked, next=0, since=int(time.time()))
    elif time.time() < state.get("next", 0):
        return
    state["next"], source = 0, asked[0]
    try:
        ok, message = synchronize(client, sessions, headers, state["since"])
        if not headers:
            state["next"] = time.time() + WITHOUT_TOKEN
    except Exception as exc:
        ok, (message, wait) = False, refusal(exc, headers)
        state["next"] = time.time() + wait
        logging.warning("Lecture de %s impossible : %s", source.repo, message)
    ci_source.report(sessions, source.repo, ok, message)


def wait(sessions, state, seconds=60, step=2):
    """Until the next reading, or until somebody chooses a repository or asks for a new reading."""
    for _ in range(seconds // step):
        time.sleep(step)
        with sessions() as db:
            if (ci_source.current(db), ci_source.last_request(db)) != state.get("asked", ())[:2]:
                return


def main():
    from .deployments import synchronize_deployments
    from .reruns import synchronize_reruns

    engine, sessions = database(settings()["database_url"])
    try:
        with httpx.Client(timeout=25) as client:
            state, own = {}, 0
            while True:
                headers = credentials()
                try:
                    follow(client, sessions, headers, state)
                except Exception as exc:
                    logging.warning("Suivi du dépôt interrompu (%s)", type(exc).__name__)
                # The deployments of the project itself: without a connection they would use up the 60 requests an hour alone.
                if headers or time.time() >= own:
                    own = time.time() + WITHOUT_TOKEN
                    for sync in (synchronize_deployments, synchronize_reruns):
                        try:
                            sync(client, sessions, headers)
                        except httpx.HTTPStatusError as exc:
                            logging.warning("%s indisponible (HTTP %s)", sync.__name__, exc.response.status_code)
                        except Exception as exc:
                            logging.warning("%s interrompu (%s)", sync.__name__, type(exc).__name__)
                try:
                    wait(sessions, state)
                except Exception as exc:
                    logging.warning("Attente interrompue (%s)", type(exc).__name__)
                    time.sleep(10)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
