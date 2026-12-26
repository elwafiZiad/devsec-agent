"""What the lines around a mere heading or count say: « There was 1 failure: », « 24 Error(s) », « 1 failing »…

Many tools end with a summary that says how many errors there are, and print the errors themselves above or below it.
Each rule starts from the summary and gives the first real error, in the words of the log.
"""
import re

from .ci_signatures import WRAPPER

ERROR_NAME = r"[\w.:\\]*(?:Error|Exception|Failure|Timeout|Panic)\b"
RULE = re.compile(r"[\W_]*$|.*-{20}$")
LOG_PREFIX = re.compile(r"^(?:\[?\d\d:\d\d:\d\d(?:[.,]\d+)?\]? |[\w.-]+_test\.go:\d+: )")
WIDTH = 170


def text_of(line):
    return re.sub(r"\s+", " ", line.removeprefix("##[error]")).strip()


def first(lines, pattern):
    """(position, match) of the first line that matches, or None."""
    return next(((i, found) for i, line in enumerate(lines) if (found := pattern.search(line))), None)


def joined(*parts):
    return " : ".join(part.strip(" :") for part in parts if part and part.strip(" :"))


def message(lines, most=1):
    """The first lines that say something, without rules, stacks and blank lines."""
    return " ".join([line for line in lines if not RULE.match(line) and not re.match(r"(?:at |in |#\d+ |File \")", line)][:most])


def next_lines(count):
    return lambda before, line, after: joined(*[line for line in after[:12] if not RULE.match(line)][:count])


def heading(before, line, after):
    """« Unchecked dependencies: », « errors parsing go.mod: »: the next line, and one more when it is short."""
    if re.search(r"^Diff in |--unpack|--configure", line) or (re.search(r":\d+:$", line) and "panicked at" not in line):
        return ""
    near = [text for text in after[:12] if not RULE.match(text) and not WRAPPER.search(text)][:2]
    return joined(*near[:2 if near and len(near[0]) < 40 else 1])


def named_then_error(name, error, reach=60):
    """A test named after the heading, then the error it met."""
    name, error = re.compile(name), re.compile(error)

    def read(before, line, after):
        found = first(after, name)
        if not found:
            return ""
        rest = after[found[0] + 1:found[0] + 1 + reach]
        met = first(rest, error)
        return joined(found[1][0], met[1][0] if met else message(rest[:6]))
    return read


def mocha(before, line, after):
    """« 1) Suite », « the test: », then the error, on separate lines."""
    found = first(after, re.compile(r"^1\) \S"))
    if not found:
        return ""
    block = [text for text in after[found[0]:found[0] + 12] if not RULE.match(text)]
    met = first(block[1:], re.compile(rf"^(?:Uncaught )?{ERROR_NAME}|expected|^Timed out"))
    return joined(*block[:met[0] + 2]) if met else joined(*block[:2])


def cypress(before, line, after):
    counted = first(before, re.compile(r"^[1-9]\d* failing"))
    return mocha([], "", before[counted[0]:]) if counted else ""


def go_test(before, line, after):
    """Go prints what a test wrote below its name; with -v, above it."""
    name = re.search(r"--- FAIL: (\S+)", line)[1]
    border = re.compile(r"^(?:--- |=== |FAIL\b|PASS\b|ok )")
    below = after[:(first(after, border) or (60,))[0]]
    above, own = [], False
    for text in before[-2000:]:
        # « === RUN », « === CONT » and « === NAME » say which test writes from there.
        turn = re.match(r"=== (\w+) +(\S+)", text)
        if turn:
            own = turn[1] != "PAUSE" and turn[2] == name
        elif own:
            above.append(text)
    for block in (below, above):
        # The testify library writes « Error: » then the values, each on its own line.
        met = first(block, re.compile(r"^Error: +\S|^Error:$"))
        if met:
            said = [text for text in block[met[0]:met[0] + 6] if not RULE.match(text)]
            stop = first(said, re.compile(r"^(?:Test|Messages|Diff):"))
            return joined(*said[:stop[0] if stop else 3][:3]).removeprefix("Error: ")
        written = [text for text in block if re.match(r"[\w.-]+_test\.go:\d+: \S|panic: ", text)]
        if written:
            # A test can also log its progress there: what it expected, or else its last words.
            return next((text for text in written if re.search(r"(?i)\b(?:want|got|expect|error|fail|unexpected|panic|not )", text)), written[-1])
    return ""


def go_package(before, line, after):
    near = before[-15:]
    met = first(near[::-1], re.compile(r"^(?:signal: |panic: |fatal error: )"))
    if met:
        return met[1].string
    failed = [i for i, text in enumerate(before) if re.match(r"--- FAIL: ", text)]
    if failed:
        return joined(before[failed[0]], go_test(before[:failed[0]], before[failed[0]], before[failed[0] + 1:]))
    return near[-1] if near and near[-1].startswith("FAIL") else ""


def ginkgo(before, line, after):
    title = message(after[:3])
    met = first(after[:40], re.compile(r"^(?:\[FAILED\]|Error:) (?!Trace)(\S.*)"))
    return joined(title, met[1][1] if met else "")


def jest(before, line, after):
    end = first(after, re.compile(r"^(?:PASS|FAIL) \S"))
    block = after[:end[0] if end else 600]
    met = first(block, re.compile(r"^● (?!Console)(?:.+ › .+|Test suite failed to run)"))
    return joined(met[1][0].removeprefix("● "), message(block[met[0] + 1:met[0] + 12])) if met else ""


def vitest(before, line, after):
    met = first(after, re.compile(r"^FAIL (\S.*)"))
    return message(after[met[0] + 1:met[0] + 6]) if met else ""


def unittest_total(before, line, after):
    met = first(before, re.compile(r"^(?:ERROR|FAIL): \S+ \(.+\)|^ERROR: \S+$"))
    return joined(met[1][0], unittest_one([], "", before[met[0] + 1:])) if met else ""


def unittest_one(before, line, after):
    end = first(after, re.compile(r"^(?:ERROR|FAIL): |^Ran \d+ tests?"))
    met = first(after[:end[0] if end else 200], re.compile(rf"^(?!File )[A-Za-z_][\w.]*(?:Error|Exception|Failure|Exit|Warning|Timeout|DoesNotExist|Interrupt)(?:: .*|$)"))
    return met[1][0] if met else ""


def above(*patterns, reach=600, last=False):
    """The first line above the summary (or the last one) that matches the first useful pattern."""
    patterns = [re.compile(pattern) for pattern in patterns]

    def read(before, line, after):
        near = before[-reach:]
        for pattern in patterns:
            met = first(near[::-1] if last else near, pattern)
            if met:
                return met[1][1] if pattern.groups else met[1][0]
        return ""
    return read


def phpstan(before, line, after):
    """A table: « Line  file », then « number  message » which can run over several lines."""
    near = before[-600:]
    file = first(near, re.compile(r"^Line (\S+)"))
    row = first(near[file[0]:], re.compile(r"^(\d+) (\S.*)")) if file else None
    if not row:
        return above(r"^\S+:\d+(?::\d+)?:? .+", r"^.*\berror\b.+")(before, line, after)
    rest = near[file[0] + row[0] + 1:][:4]
    end = first(rest, re.compile(r"^(?:\d+ |[-=_ ]+$|💡|✏|🪪|$)"))
    return f"{file[1][1]}:{row[1][1]} : " + " ".join([row[1][2], *rest[:end[0] if end else 0]])


def phpcs(before, line, after):
    file = first(before[-4:], re.compile(r"^FILE: (.+)"))
    row = first(after[:40], re.compile(r"^(\d+) \| (?:ERROR|WARNING) \| (?:\[.\] )?(.+)"))
    return joined(file[1][1] + (f":{row[1][1]}" if row else ""), row[1][2] if row else "") if file else ""


def deno(before, line, after):
    met = first(before, re.compile(r"^(?:\([\w/-]+\) |error\[[\w/-]+\]: ).+"))
    if not met:
        return ""
    place = first(before[met[0]:met[0] + 12], re.compile(r"^(?:at|-->) (\S+)"))
    return joined(met[1][0], place[1][1] if place else "")


def hook(before, line, after):
    """pre-commit: the name of the check, then what it did or said."""
    met = first(before[-4:][::-1], re.compile(r"^(.+?)\.{3,}.*Failed$"))
    said = [text for text in after[:12] if not RULE.match(text) and not re.match(r"- (?:exit code|duration|files were)", text)]
    return joined("contrôle « " + met[1][1] + " »", said[0] if said and not re.search(r"\.{3,}", said[0]) else "") if met else ""


def ninja(before, line, after):
    met = first(before[-400:], re.compile(r"^FAILED: (\S+)"))
    if not met:
        return ""
    rest = before[-400:][met[0] + 1:]
    error = first(rest, re.compile(r"\berror\b.*|undefined reference to .*|multiple definition of .*", re.I))
    return joined(met[1][1], error[1].string if error else "")


def build_script(before, line, after):
    """pip relays what the build of a package printed, up to « [end of output] »: its last line is the reason."""
    end = first(after[:400], re.compile(r"\[end of output\]"))
    if not end:
        return ""
    said = [text for text in after[:end[0]] if not RULE.match(text)]
    met = first(said[::-1], re.compile(rf"^(?:{ERROR_NAME}|error|ERROR|CMake Error|fatal)[:\s].+"))
    return met[1].string if met else said[-1] if said else ""


def gtest(before, line, after):
    test = first(before[::-1][:200], re.compile(r"^\[ RUN +\] (\S+)"))
    return joined(test[1][1] if test else "", message(after[:4], 3))


RULES = [(re.compile(trigger), read) for trigger, read in (
    (r"^\d+\) (?:Error|Failure):$", next_lines(2)),
    (r"^There (?:was|were) \d+ (?:failure|error)s?:", named_then_error(r"^1\) \S.*", r"^(?!--- |\+\+\+ |@@ )\S.*", 4)),
    (r"^[1-9]\d* failing\b", mocha),
    (r"^(?:Error: )?[1-9]\d* tests? failed\.?$", mocha),
    (r"^✖ [1-9]\d* of \d+ failed", cypress),
    (r"^• \[FAILED\]|^• Failure\b", ginkgo),
    (r"^--- FAIL: \S+", go_test),
    (r"^FAIL(?:$|\s+\S+/\S+ [\d.]+s$)", go_package),
    (r"^FAIL .*\.(?:[cm]?[jt]sx?|vue|svelte)\b", jest),
    (r"^❯ .*\.(?:[cm]?[jt]sx?|vue|svelte)\b", vitest),
    (r"^FAILED \((?:failures|errors|unexpected)", unittest_total),
    (r"^(?:FAIL|ERROR): \w+ \([\w.]+\)", unittest_one),
    (r"^\S+:\d+: Failure$", gtest),
    (r"^(?:X|Failed) [\w.]+.*\[(?:< )?[\d.,]+ ?m?s\]", named_then_error(r"^Error Message:", r"^\S.*", 3)),
    (r"^\d+ scenarios? \(", above(r"^(?:cucumber|rerun) (features/\S+ # .*)", r"^(?:cucumber|rerun|\d+\)) .*")),
    (r"^\d+ tests completed, [1-9]\d* failed", above(r"^\S.* > .+ FAILED$", reach=8000)),
    (r"^[1-9]\d* issues? found", above(r"^error [•-] .+", r"^warning [•-] .+", r"^info [•-] .+")),
    (r"^[1-9]\d* Error\(s\)", above(r"\berror [A-Z]+\d+: .+", reach=8000)),
    (r"^Found [1-9]\d* problems?", deno),
    (r"Found [1-9]\d* errors?", phpstan),
    (r"^FOUND [1-9]\d* ERRORS?", phpcs),
    (r"^- (?:files were modified by this hook|hook id: )", hook),
    (r"^ninja: build stopped", ninja),
    (r"ld returned \d|linker command failed", above(r"(?:undefined reference to|multiple definition of|cannot find -l|undefined symbol:?|duplicate symbol).*", reach=80)),
    (r"^build finished with problems", above(r"^.*\b(?:ERROR|CRITICAL): .+", r"^.*\bWARNING: .+", reach=8000)),
    (r"^AssertionError:?$", above(r"^assert .+", reach=3, last=True)),
    (r"subprocess-exited-with-error|metadata-generation-failed", build_script),
    (r"^Found formatting errors", next_lines(1)),
    (r":$", heading),
)]


def said(lines, number):
    """Text that completes the line `number` of [(number, line)] when it is only a heading or a count, or an empty string."""
    place = next((i for i, (n, _) in enumerate(lines) if n == number), None)
    if place is None:
        return ""
    line = text_of(lines[place][1])
    read = next((read for trigger, read in RULES if trigger.search(LOG_PREFIX.sub("", line))), None)
    if read is None:
        return ""
    before, after = ([text_of(text) for _, text in part if text.strip()] for part in (lines[:place], lines[place + 1:place + 800]))
    found = read(before, LOG_PREFIX.sub("", line), after)
    return "" if not found or found == line else found if len(found) <= WIDTH else found[:WIDTH - 1] + "…"
