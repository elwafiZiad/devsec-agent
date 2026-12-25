"""The command that repairs what a refused check looked at: same tool, same files, writing instead of checking.

`black --check src` becomes `black src`, `eslint . --ext .ts` becomes `eslint . --ext .ts --fix`. The command is read in the
script of the job, or in the lines where npm, tox, nox or make print what they run. It is kept only when every word is a
plain option or path: nothing a shell would interpret can enter a proposal.
"""
import re

WORD = r"[\w@.,:=/+*{}\[\]'\"-]+"
PLAIN = re.compile(rf"{WORD}(?: +{WORD})*")
# What npm, yarn, tox, nox, make or poetry print or put before the command itself.
SHOWN = re.compile(r"^(?:> |\$ |\+ |\[command\]|nox > |[\w.-]+: commands\[\d+\](?: \S+)?> ?|[\w.-]+ run-test: commands\[\d+\] \| )")
# make prints its commands bare.
ECHOED = re.compile(r"^(?:cargo(?: \+\S+)? (?:clippy|fmt)|black|ruff|isort|npx|poetry run|golangci-lint run|gofmt|clang-format)\b [^:]*$")
BEFORE = re.compile(r"^(?:(?:\w+=\S* )|(?:poetry|pdm|pipenv|uv|hatch|rye) run |(?:npx|bunx|pnpx)(?: --yes| -y| --no-install| --no)* |(?:pnpm|yarn|bun)(?: -s)?(?: exec| dlx)? (?=(?:eslint|prettier|stylelint|biome|standard|tslint)\b)"
                    r"|bundle exec |python3? -m |py -m |(?:\./)?vendor/bin/|(?:\./)?node_modules/\.bin/|php (?=\S*vendor)|dotnet tool run |\.tox/\S+/)")


def without(*flags):
    pattern = re.compile(r"(?<= )(?:%s)(?= |$)" % "|".join(flags))
    return lambda text: re.sub(r" {2,}", " ", pattern.sub("", text)).strip()


def adding(flag, after=r"$"):
    return lambda text: text if re.search(rf" {re.escape(flag)}(?: |$)", text) else re.sub(after, lambda m: f"{m[0]} {flag}", text, count=1)


def clippy(text):
    """cargo clippy --fix leaves the code alone when a warning is an error: --broken-code lifts this, and the levels asked after -- are lowered."""
    start, _, levels = text.partition(" -- ")
    kept = " ".join(f"-W {name}" for name in re.findall(r"(?:-D|--deny|-W|--warn|-F|--forbid)[ =]?([\w:-]+)", levels) if name != "warnings")
    start = re.sub(r" --message-format[= ][\w-]+", "", start)
    start = re.sub(r"\bclippy\b", "clippy --fix --broken-code --allow-dirty --allow-staged", start, count=1)
    return start + (f" -- {kept}" if kept else "")


def cargo_fmt(text):
    return re.sub(r" --(?: .*)?$", "", without("--check")(text)).strip()


# Launched by npm or composer, these tools are not in the PATH of a terminal: the command names where they are.
LAUNCHERS = {**dict.fromkeys(("Prettier", "ESLint", "Stylelint", "StandardJS", "Biome", "markdownlint"), "npx "), **dict.fromkeys(("PHP CS Fixer", "PHP_CodeSniffer", "Pint"), "vendor/bin/")}
# Run by an action that does not print its command, these two are still recognised by their messages.
ALONE = {"codespell": (r"^\S+:\d+: \S+ ==> \S+", "codespell -w"), "typos": (r"^error: `[\w-]+` should be `[\w-]+`", "typos -w")}
# (tool, its command, what it prints when it refuses the code, how the command is turned, whether it settles everything)
TWINS = [(name, re.compile(rf"(?:{command})(?= |$)"), re.compile(message, re.M), turn, whole) for name, command, message, turn, whole in (
    ("black", r"black\b", r"would (?:be )?reformat|^--- .*\n\+\+\+ ", without("--check", "--diff", "--color", "-q", "--quiet"), True),
    ("ruff format", r"ruff format\b", r"[Ww]ould (?:be )?reformat", without("--check", "--diff"), True),
    ("ruff", r"ruff(?: check)?(?! format)", r"fixable with the|\[\*\]|\b[A-Z]{1,4}\d{3} ", lambda t: adding("--fix", r"ruff(?: check)?")(without("--no-fix", "--diff")(t)), False),
    ("isort", r"isort\b", r"Imports are incorrectly sorted", without("--check-only", "--check", "-c", "--diff", "--df"), True),
    ("docformatter", r"docformatter\b", r"docformatter|^--- before", lambda t: adding("--in-place", r"docformatter")(without("--check", "-c", "--diff")(t)), True),
    ("Prettier", r"prettier\b", r"Code style issues|[Ff]orgot to run Prettier|^\[warn\] \S+\.\w+$",
     lambda t: adding("--write", r"prettier")(without("--check", "-c", "-l", "--list-different")(t)), True),
    ("ESLint", r"eslint\b", r"✖ \d+ problems?|^\s*\d+:\d+ +error ", lambda t: adding("--fix", r"eslint")(t), False),
    ("Stylelint", r"stylelint\b", r"✖|problems?", adding("--fix"), False),
    ("StandardJS", r"standard\b(?!-)", r"standard: ", adding("--fix"), False),
    ("Biome", r"biome (?:ci|check|format|lint)\b", r"Found \d+ errors?|biome", lambda t: adding("--write", r"check|format|lint")(t.replace("biome ci", "biome check")), False),
    ("rustfmt", r"cargo(?: \+[\w.-]+)? fmt\b", r"^Diff in ", cargo_fmt, True),
    ("clippy", r"cargo(?: \+[\w.-]+)?(?: hack)? clippy\b", r"clippy|could not compile|^error: ", clippy, False),
    ("gofmt", r"(?:gofmt|gofumpt|goimports)\b", r"", lambda t: adding("-w", r"^\w+")(without("-l", "-d")(t)), True),
    ("golangci-lint", r"golangci-lint run\b", r"\(\w+\)$|issues", adding("--fix", r"run"), False),
    ("clang-format", r"clang-format\S*\b", r"clang-format-violations|code should be clang", lambda t: adding("-i", r"^\S+")(without("--dry-run", "-n", "--Werror", "-Werror", "--output-replacements-xml", "-output-replacements-xml")(t)), True),
    ("RuboCop", r"rubocop\b", r"offenses?", adding("-a", r"rubocop"), False),
    ("mix format", r"mix format\b", r"mix format", without("--check-formatted", "--dry-run"), True),
    ("terraform fmt", r"(?:terraform|tofu) fmt\b", r"", without("-check(?:=true)?", "-diff", "--check"), True),
    ("dotnet format", r"dotnet format\b", r"error (?:WHITESPACE|IMPORTS|ENDOFLINE|IDE\d+|CHARSET)|[Ff]ormatted code file", without("--verify-no-changes", "--check", "--dry-run"), True),
    ("PHP CS Fixer", r"php-cs-fixer (?:fix|check)\b", r"files? that can be fixed", lambda t: without("--dry-run", "--diff", "-v+")(t.replace("fixer check", "fixer fix")), True),
    ("PHP_CodeSniffer", r"phpcs\b", r"FOUND \d+ ERRORS?", lambda t: without("-n", "-q", r"--report=\w+")(re.sub(r"phpcs\b", "phpcbf", t, count=1)), False),
    ("Pint", r"pint\b", r"style issues|FAIL", without("--test"), True),
    ("dart format", r"(?:dart|flutter) format\b", r"[1-9]\d* changed|^Changed ", without("--set-exit-if-changed", r"--output[= ]none", "-o none"), True),
    ("deno fmt", r"deno fmt\b", r"not formatted", without("--check"), True),
    ("StyLua", r"stylua\b", r"^Diff in ", without("--check"), True),
    ("shfmt", r"shfmt\b", r"", lambda t: adding("-w", r"shfmt")(without("-d", "-l")(t)), True),
    ("SwiftFormat", r"swiftformat\b", r"require formatting|would have been formatted", without("--lint", "--dryrun"), True),
    ("Spotless", r"\S*gradlew?\b.*\bspotless(?:\w*Check)?\b", r"format violations|spotless", lambda t: re.sub(r"\bspotless(\w*?)Check\b", r"spotless\1Apply", t), True),
    ("Spotless", r"\S*mvnw?\b.*\bspotless:check\b", r"format violations|spotless", lambda t: t.replace("spotless:check", "spotless:apply"), True),
    ("ktlint", r"\S*gradlew?\b.*\bktlintCheck\b", r"ktlint", lambda t: t.replace("ktlintCheck", "ktlintFormat"), False),
    ("codespell", r"codespell\b", r" ==> ", adding("-w", r"codespell"), False),
    ("typos", r"typos\b", r"should be `", adding("-w", r"typos"), False),
    ("markdownlint", r"markdownlint(?:-cli2)?\b", r"MD\d{3}", adding("--fix", r"markdownlint(?:-cli2)?"), False),
    ("Taplo", r"taplo (?:fmt|format)\b", r"not properly formatted", without("--check"), True),
)]


def commands(script, lines):
    """Commands of the step, then those its tools printed, the last ones first: the last one is the one that failed."""
    shown = [SHOWN.sub("", line) for line in lines if SHOWN.match(line) or ECHOED.match(line)]
    written = [order for order in re.split(r"\n|&&|;|\|\|?", script)]
    for order in [*reversed(shown), *reversed(written)]:
        order = re.sub(r"\s+", " ", order).strip().removesuffix(" .)").strip()
        if order and len(order) <= 220 and "://" not in order and PLAIN.fullmatch(order):
            yield order


def ordered(tool, script, lines):
    """The job's own command for a tool, as `mypy src tests`, or an empty text."""
    for order in commands(script, lines):
        bare = order
        while (more := BEFORE.match(bare)):
            bare = bare[more.end():]
        if re.match(rf"{re.escape(tool)}(?: |$)", bare):
            return re.sub(r"\.tox/\S+/|^(?:\w+=\S* )+", "", order)
    return ""


def twin(script, lines):
    """(tool, command, settles everything) for the check that refused the code, or None."""
    text = "\n".join(lines)
    seen = list(commands(script, lines))
    for name, command, message, turn, whole in TWINS:
        if not message.search(text):
            continue
        # Without a message of its own, a tool is only blamed when it ran last.
        for order in seen if message.pattern else seen[:1]:
            bare, prefix = order, ""
            while (more := BEFORE.match(bare)):
                bare, prefix = bare[more.end():], prefix + more[0]
            if not re.match(r"\.{1,2}/(?:gradlew|mvnw)", bare):
                bare = re.sub(r"^(?:/|\./|\.\./|[A-Za-z]:)\S*/(?=[\w.-]+(?: |$))", "", bare)
            bare = re.sub(r"^(eslint|prettier|stylelint)\.js\b", r"\1", bare)
            if command.match(bare):
                prefix = re.sub(r"\.tox/\S+/|\w+=\S* ", "", prefix)
                return name, (prefix or LAUNCHERS.get(name, "")) + turn(bare), whole
    return next(((name, command, False) for name, (message, command) in ALONE.items() if re.search(message, text, re.M)), None)


def refusal(script, lines):
    """Index of the first line where the tool found by twin() refuses the code, or None."""
    name = (twin(script, lines) or ("",))[0]
    for tool, _, message, *_ in TWINS:
        if tool == name and message.pattern:
            return next((i for i, line in enumerate(lines) if message.search(line)), None)
    return next((i for i, line in enumerate(lines) if name in ALONE and re.search(ALONE[name][0], line)), None)
