"""Short redacted excerpt of a failed step, kept with the incident so that the local model can explain the real error.

Secrets, addresses, URLs and long identifiers are removed line by line (ci_text.clean) before storage.
"""
import re

from .ci_diagnosis import OTHER_TESTS, cut_files, failing_part, step_output, step_script
from .ci_signatures import WRAPPER
from .ci_text import DIAGNOSTIC, GENERIC, NOISE, clean

MAX_LINES, MAX_WIDTH, MAX_CHARACTERS = 12, 240, 1500
BEFORE, AFTER = 5, 5  # Around the line found by the diagnosis.
CHECKOUT = re.compile(r"(?:/home/runner/work|/Users/runner/work|[A-Za-z]:[/\\]a)[/\\][^/\\\s]+[/\\][^/\\\s]+[/\\]")  # Folder of the repository on the runner.
# Beyond ci_text.SECRET: signed tokens, npm and Slack tokens, and the lines of a key in base64.
TOKEN = re.compile(r"\beyJ[\w-]{8,}\.[\w-]+(?:\.[\w-]*)?|\bnpm_\w{20,}|\bxox[a-z]-\S+"
                   r"|(?<![\w/.+-])(?=\S*\d)(?=\S*[a-z])(?=\S*[A-Z])[A-Za-z0-9+/]{50,}={0,2}(?![\w/.+-])")
OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
ADDRESS = re.compile(rf"(?<![\w.-])(?!127\.0\.0\.1|0\.0\.0\.0){OCTET}(?:\.{OCTET}){{3}}(?![\w.-])")
ACTION = re.compile(r"[\w.-]+/[\w./-]+@[\w.-]+")
# Lines that state an error by themselves, and warnings, which only hide it.
STRONG = re.compile(r"(?:\[?[\d.:#]*\]? ?)?(?:E (?=\S)|[\w.]*(?:Error|Exception)\b|(?:error|fatal|ERROR|FATAL)\b|Caused by|FAILED |--- FAIL|✕|●)")
WARNING = re.compile(r"(?i)warn(?:ing)?s?\b")
EMPTY = re.compile(r"[\W_]*$|^(?:Downloading|Collecting|Requirement already|Get:\d|Receiving objects|Resolving deltas)")


CHARSET = re.compile(r"\x1b(?:[()][A-Z0-9])?")  # « Back to the usual letters », which some terminals add after a colour.


def redact(raw):
    # <| … |> delimits the turns of the local model: a log must not be able to open one.
    text = ADDRESS.sub("<ip>", TOKEN.sub("<secret>", CHARSET.sub("", clean(raw))))
    text = CHECKOUT.sub("", text).replace("<|", "< |")
    return text if len(text) <= MAX_WIDTH else text[:MAX_WIDTH] + cut_files(raw, text[:MAX_WIDTH])


def readable(part, found=None):
    """[(number, text)] redacted, without the lines that never say why a step failed. The line `found` is always kept."""
    lines = []
    for number, raw in step_output(part):
        text = redact(raw.removeprefix("##[error]"))
        noise = GENERIC.search(text) or NOISE.search(text) or EMPTY.match(text) or text.startswith("##[") or (
            WARNING.search(text) and not STRONG.match(text))
        if text and (not noise or number == found):
            lines.append((number, text))
    return lines


def likely(log, step):
    """The line that most probably holds the error of a step in which no known message was found, or None.

    First what an action reports as its error, then the last line that states an error, then the last one that mentions one.
    `sure` is false for the last line printed, kept when no line speaks of an error. On 34 real failures without a known
    message (GHALogs, development draw), this order found the right line more often than the fine-tuned model.
    """
    part = failing_part(log, step)
    marked = {number for number, raw in step_output(part) if raw.startswith("##[error]")}
    printed = readable(part)
    lines = [(number, text) for number, text in printed if not WRAPPER.search(text)]
    for chosen in ([line for line in lines if line[0] in marked][:1], [line for line in lines if STRONG.match(line[1])][-1:],
                   [line for line in lines if DIAGNOSTIC.search(line[1])][-1:]):
        if chosen:
            return {"line": chosen[0][0], "text": chosen[0][1], "sure": True}
    return {"line": printed[-1][0], "text": printed[-1][1], "sure": False} if printed else None


def excerpt(log, step, evidence):
    """[{"line", "text"}] in the order of the log; line 0 is the command. Empty when the step printed nothing."""
    part = failing_part(log, step)
    found = re.match(r"Ligne (\d+) · ", evidence)
    lines = readable(part, int(found[1]) if found else None)
    centre = next((i for i, (number, _) in enumerate(lines) if found and number >= int(found[1])), None)
    # Most useful first: the line of the diagnosis and its surroundings, then the last errors, which correct a diagnosis
    # that stopped at the wrong place. Without a diagnosis: the errors, then the end of the step.
    errors = [i for i, (_, text) in enumerate(lines) if DIAGNOSTIC.search(text)]
    strong = [i for i in errors if STRONG.match(lines[i][1])]
    if centre is not None:
        near = [d for k in range(1, max(BEFORE, AFTER) + 1) for d in (k, -k) if -BEFORE <= d <= AFTER]
        # Several failed tests with different errors: the line of each one comes before the details of the first.
        failed = {}
        for i in strong if lines[centre][1].startswith("FAILED ") else ():
            if lines[i][1].startswith("FAILED "):
                failed.setdefault(lines[i][1].partition(" - ")[2][:60] or i, i)
        failed = list(failed.values())[:OTHER_TESTS + 1]
        order = [centre] + failed + [centre + d for d in near[:6]] + strong[:3] + strong[-3:] + [centre + d for d in near[6:]] + errors[-2:]
    else:
        order = strong[:4] + strong[-4:] + errors[-6:][::-1] + errors[:2] + list(range(len(lines) - 1, max(-1, len(lines) - 9), -1))
    kept, texts, size = set(), set(), 0
    for i in order:
        if i in kept or not 0 <= i < len(lines) or lines[i][1] in texts:
            continue
        if len(kept) == MAX_LINES or size + len(lines[i][1]) > MAX_CHARACTERS:
            break
        kept.add(i)
        texts.add(lines[i][1])
        size += len(lines[i][1])
    script = step_script(part).splitlines()[:3]
    command = script[0] if script and ACTION.fullmatch(script[0]) else redact(" ; ".join(script))
    return ([{"line": 0, "text": command}] if command else []) + [{"line": lines[i][0], "text": lines[i][1]} for i in sorted(kept)]
