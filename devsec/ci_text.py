"""Extrait borné d'un journal GitHub Actions, commun à l'entraînement et à l'inférence du modèle affiné."""
import re

ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
TIME = re.compile(r"^\ufeff?\d{4}-\d\d-\d\dT[\d:.]+Z ?")
SECRET = re.compile(r"(?i)github_pat_\w+|gh[pousr]_\w{10,}|AKIA\w{12,}|-----BEGIN [^-]*KEY"
                    r"|(?:password|passwd|secret|token|api.?key|bearer|authorization)\s*[=:]\s*\S+")
REFERENCE = re.compile(r"https?://\S+|\S+@\S+\.\S+|\b[0-9a-f]{12,}\b|\b\d{4}-\d\d-\d\d[T ][\d:.,]+Z?\b")
DIAGNOSTIC = re.compile(r"error|fail|fatal|assert|exception|panic|cannot|not found|timed? ?out|unable|refused|denied"
                        r"|invalid|missing|could not|undefined|violat|mismatch|expected|traceback|no such|not supported|✕|✖|×", re.I)
NOISE = re.compile(r"^(##\[(endgroup|debug|command|section)\]|env:|shell:|with:|Post job cleanup|Cleaning up|\s*$)")
GENERIC = re.compile(r"Process completed with exit code|The operation was cancel|failed with exit code", re.I)
MAX_LINES = 30


def clean(line):
    line = ANSI.sub("", TIME.sub("", line)).rstrip()
    line = REFERENCE.sub("<ref>", SECRET.sub("<secret>", line))
    return re.sub(r"\s+", " ", line).strip()[:300]


def job_excerpt(log, job):
    """Nom du job, commande en échec, puis les lignes de diagnostic les plus proches de l'erreur. None sans erreur."""
    lines = log.splitlines()
    errors = [i for i, line in enumerate(lines) if "##[error]" in line]
    if not errors or all("cancel" in lines[i].lower() for i in errors):
        return None
    first = errors[0]
    group = next((i for i in range(first, -1, -1) if "##[group]Run " in lines[i]), None)
    command = clean(lines[group].split("##[group]Run ", 1)[1]) if group is not None else ""
    ranked = []
    for i in errors[:12]:
        text = clean(lines[i].replace("##[error]", ""))
        if text and not GENERIC.search(text):
            ranked.append((0, i, text))  # La première erreur est la plus proche de la cause.
    for i in range(first - 1, max(group or 0, first - 400), -1):
        text = clean(lines[i])
        if not text or NOISE.search(text):
            continue
        if DIAGNOSTIC.search(text):
            ranked.append((1, -i, text))
        elif first - i <= 12:
            ranked.append((2, -i, text))
    kept, seen = [], set()
    for _, _, text in sorted(ranked):
        if text.lower() not in seen:
            seen.add(text.lower())
            kept.append(text)
        if len(kept) == MAX_LINES:
            break
    return f"job: {clean(job)}\nstep: {command}\n" + "\n".join(kept)


def windows(line_tokens, size, first, marker):
    """Read the whole log in overlapping blocks of `size` tokens, with a marker in front of each line.

    Yields the tokens of a block and [(position of the marker, line index)].
    """
    start, total = 0, len(line_tokens)
    while start < total:
        block, places, index = window(line_tokens, start, size, first, marker)
        yield block, places
        if index >= total:
            break
        start = max(start + 1, index - max(1, len(places) // 5))


def window(line_tokens, start, size, first, marker):
    """Consecutive lines from `start` that fit in one block, with the index of the next line."""
    block, places, index = [first], [], start
    while index < len(line_tokens) and len(block) + len(line_tokens[index]) + 2 <= size:
        places.append((len(block), index))
        block += [marker, *line_tokens[index]]
        index += 1
    return block + [marker], places, index
