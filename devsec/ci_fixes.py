"""Corrections read in the whole failed step, not only in the line of the diagnosis.

A message often names the consequence: the cause is the version of a tool or of a language, or a neighbouring line. Here the
job is read with its context (command, versions of Python, Node.js, Rust and of the installed packages) and one rule per
situation gives the change to make, then the command that applies or checks it. Rules are written from real failures kept
for development (GHALogs) and from what the maintainers of these tools publish. As in ci_advice, only values captured
by a strict pattern enter a proposal. The agent runs none of them.
"""
import re

from .ci_diagnosis import ANSI, TIMESTAMP, failing_part, step_output, step_script
from .ci_packages import BINARIES, BREAKS, DISTRIBUTIONS, FIXTURES, HEAVY, OPTIONS, PYTHON_RELEASES, SYNTAX, SYSTEM
from .ci_signatures import KEPT_LINES, LAYER, fragment
from .ci_twins import ordered, refusal, twin

VERSION_OF_RULES = 3  # Stored with each correction: a higher number makes the agent read the logs again once.
NAME = r"[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?"
VERSION = r"\d+(?:\.\w+)*(?:[-+.]\w+)*"
NPM = r"@?[A-Za-z0-9][\w.-]*(?:/[\w.-]+)?"
FILE = r"[\w.@+/\\-]+"
TAIL = 80  # Without a diagnosis, only the end of the step is trusted: the rest holds messages that stopped nothing.
CHECKOUT = re.compile(r"(?:/home/runner/work|/Users/runner/work|/__w|[A-Za-z]:[/\\]a)[/\\]([\w.-]+)[/\\]\1(?:[/\\]|$)")
SECRETS = "Settings › Secrets and variables › Actions"


class Job:
    """A failed step and what the rest of the log says about the machine."""

    def __init__(self, log, step, job=""):
        part = failing_part(log, step)
        self.job, self.script = job, step_script(part)
        self.numbered = [(number, CHECKOUT.sub("", LAYER.sub("", re.sub(r"^\[\d{1,2}\] ", "", line.removeprefix("##[error]").strip()))[:2000])) for number, line in step_output(part)[-KEPT_LINES:]]
        self.lines = [line for _, line in self.numbered]
        self.text = "\n".join(self.lines)
        first = part[0][0] if part else 0
        self.before = ANSI.sub("", "\n".join(log.splitlines()[:first]))[-3_000_000:]
        self.whole = self.before + "\n" + "\n".join(line for _, line in part)
        root = CHECKOUT.search(self.whole)
        self.repository = root[1] if root else ""
        when = TIMESTAMP.match(log.lstrip("\ufeff"))
        self.day = when[1][:7] if when else "9999-12"
        self.system = "windows" if re.search(r"[A-Z]:[/\\]a[/\\]|C:\\hostedtoolcache", self.whole) else "macos" if "/Users/runner/" in self.whole else "linux"

    def last(self, *patterns):
        """Last value captured in the step, else in the rest of the log, for the first pattern that gives one."""
        for place in (self.text, self.whole):
            for pattern in patterns:
                found = re.findall(pattern, place)
                if found:
                    return found[-1]
        return ""

    @property
    def python(self):
        """Major and minor version of Python, « 3.12 »."""
        return self.last(r"[/\\]python(3\.\d+)[/\\]site-packages", r"[/\\]Python[/\\](3\.\d+)\.\d", r"CPython \((3\.\d+)", r"\bcp3?(3\.\d+)\b", r"\bPython (3\.\d+)\.\d")

    @property
    def activation(self):
        """« . .venv/bin/activate && » when the step works inside a virtual environment, else nothing."""
        found = re.search(r"(?:^|[\n;&|]) *((?:(?:source|\.) +)?[\w./\\-]*(?:bin/activate|Scripts[/\\][Aa]ctivate(?:\.ps1|\.bat)?))(?![\w.])", self.script)
        return f"{found[1]} && " if found else ""

    @property
    def node(self):
        return self.last(r"Actual: \{.*?\"node\":\"v?(\d+\.\d+\.\d+)", r"Node\.js v(\d+\.\d+\.\d+)", r"\bnode[/\\](\d+\.\d+\.\d+)[/\\]", r"\bnode: v(\d+\.\d+\.\d+)")

    @property
    def rust(self):
        """nightly, beta, stable, or a version number."""
        return self.last(r"[/\\]toolchains[/\\](nightly|beta|stable|\d+\.\d+(?:\.\d+)?)\b", r"cargo \+(nightly|beta|stable|\d+\.\d+(?:\.\d+)?)\b", r"\b(nightly|beta|stable|\d+\.\d+(?:\.\d+)?)-(?:x86_64|aarch64)-[\w-]+ (?:installed|unchanged|updated)")

    def installed(self, package):
        """Version of a Python package, as pip, poetry, conda or tox printed it."""
        name = re.sub(r"[-_.]+", "[-_.]", re.escape(package).replace(r"\-", "-").replace(r"\.", "."))
        found = re.findall(rf"(?i)(?:^|[\s,]){name}(?:-| \(|==)(\d+(?:\.\w+)*)", self.whole)
        return found[-1] if found else ""

    @property
    def names_its_packages(self):
        """Whether the job installs named packages with pip, and never a requirements file nor the project itself."""
        commands, named = re.findall(r"##\[group\]Run (.*?)(?:shell:|##\[endgroup\])", self.whole, re.S), False
        for order in re.findall(r"\bpip3? install ([^\n;&|]+)", "\n".join(commands)):
            if re.search(r"(?:^| )(?:-r|--requirement|-e|--editable|\.)", order):
                return False
            named = named or bool({word for word in order.split() if not word.startswith("-")} - {"pip", "setuptools", "wheel"})
        return named

    def file(self, *names):
        """The requirements file given to pip in the job, or the usual place."""
        found = re.findall(r"(?:-r|--requirement)[ =]?([\w./-]+\.txt)", self.script)
        return found[-1] if found else "requirements.txt"


def numbers(version):
    return tuple(int(part) for part in re.findall(r"\d+", version)[:3])


def accepts(spec, version):
    """Whether a Python version (3, 11) satisfies « >=3.8,<3.12 ». Unknown forms are ignored."""
    for operator, wanted in re.findall(r"(>=|<=|==|!=|~=|<|>|\^)\s*(\d+(?:\.\d+)*)", spec):
        bound = numbers(wanted)
        mine = version + (99,) if operator in (">=", ">", "~=", "^") else version + (0,)
        same = version[:len(bound)] == bound[:2]
        if (operator == ">=" and mine < bound or operator == ">" and mine <= bound or operator == "<" and mine >= bound
                or operator == "<=" and mine > bound and not same or operator == "==" and not same or operator == "!=" and len(bound) == 2 and same
                or operator in ("~=", "^") and (mine < bound or version[0] != bound[0])):
            return False
    return True


def allows(spec, version):
    """Whether a package version satisfies « >=1.21.1,<1.27 ». Unknown forms count as not satisfied."""
    padded = lambda text: tuple(int(part) for part in re.findall(r"\d+", text)[:4]) + (0,) * (4 - len(re.findall(r"\d+", text)[:4]))
    mine = padded(version)
    for part in spec.split(","):
        found = re.fullmatch(r"\s*(>=|<=|==|!=|~=|<|>)\s*(\d+(?:\.\d+)*)(\.\*)?\s*", part)
        if not found:
            return False
        operator, bound, count = found[1], padded(found[2]), found[2].count(".") + 1
        prefix = mine[:count] == bound[:count]
        if not {">=": mine >= bound, "<=": mine <= bound, ">": mine > bound, "<": mine < bound, "==": prefix if found[3] else mine == bound, "!=": not prefix if found[3] else mine != bound,
                "~=": mine >= bound and mine[:max(1, count - 1)] == bound[:max(1, count - 1)]}[operator]:
            return False
    return True


def nearest_python(spec, current):
    """The Python version closest to the one of the job that satisfies the specification, or None."""
    mine = numbers(current)[:2] if current else (3, 11)
    known = [numbers(version) for version in PYTHON_RELEASES]
    fits = [version for version in known if accepts(spec, version)]
    return "%d.%d" % min(fits, key=lambda version: (abs(version[1] - mine[1]), version)) if fits else None


def recent_python(job):
    """The Python just before the one of the job, when that one was published less than nine months before the run."""
    released = PYTHON_RELEASES.get(job.python)
    if not released:
        return None
    months = lambda day: int(day[:4]) * 12 + int(day[5:7])
    return "3.%d" % (int(job.python[2:]) - 1) if months(job.day) - months(released) <= 9 else None


def node_accepts(wanted, major):
    """Whether the last release of a major version of Node.js satisfies « ^14.17 || >=16 »."""
    mine = (major, 99, 99)
    for choice in wanted.split("||"):
        choice = re.sub(r"(\d[\w.]*) - (\d[\w.]*)", r">=\1 <=\2", choice)
        good = bool(choice.strip())
        for operator, text in re.findall(r"(>=|<=|<|>|\^|~|=)?\s*v?(\d+(?:\.[\dx*]+)*)", choice):
            bound = numbers(text)
            if operator in ("^", "~", "=", ""):
                good &= bound[0] == major
            elif operator in (">=", ">"):
                good &= mine >= bound
            else:
                good &= major < bound[0] or operator == "<=" and bound[0] == major or operator == "<" and bound[0] == major and any(bound[1:])
        if good:
            return True
    return False


def nearest_node(wanted, current):
    mine = numbers(current)[0] if current else 18
    known = range(8, 26, 2)
    fits = [major for major in known if node_accepts(wanted, major)]
    return min(fits, key=lambda major: (abs(major - mine) if major >= mine else 100 + mine - major)) if fits else None


def use_python(version, reason):
    return f"{reason} : demander python-version: '{version}' à actions/setup-python (ou retirer cette version de Python de la matrice)."


def distribution(module):
    return DISTRIBUTIONS.get(module, DISTRIBUTIONS.get(module.split(".")[0], module.split(".")[0]))


def system_package(name, system="linux"):
    """Package of the system that provides a header, a library or a program."""
    key = next((key for key in SYSTEM if name == key), None) or next((key for key in sorted(SYSTEM, key=len, reverse=True) if len(key) > 2 and name.startswith(key)), None)
    if not key:
        return None
    debian, brew = SYSTEM[key]
    return brew if system == "macos" else debian


def missing_system(job, name, why):
    package = system_package(name, job.system)
    if not package or job.system == "windows":
        return None
    install = f"brew install {package}" if job.system == "macos" else f"sudo apt-get update && sudo apt-get install -y {package}"
    return f"{why} : ajouter avant celle-ci une étape {install}.", install


RULES = []


def rule(families, pattern, category=None, last=False):
    """Register a rule. `families`: diagnosed categories it may correct; `category`: the one it gives when there is none."""
    def register(function):
        RULES.append((set(families.split()), re.compile(pattern, re.M), category, last, function))
        return function
    return register


# --- Python: installation -------------------------------------------------------------------------------------------------

BUILD_FAILED = r"subprocess-exited-with-error|Failed building wheel for|metadata-generation-failed|ERROR: Failed to build|ChefBuildError|Build backend raised error|Command errored out with exit status|python setup\.py \w+ did not run|Failed to build (?:one or more|installable) wheels|^× Failed to (?:download|build)"
BUILD_BLOCK = 400


@rule("dependency test build", BUILD_FAILED, "dependency")
def python_build(job, m):
    """A package without a ready-made wheel for this Python was compiled, and the compilation failed."""
    start = job.text.count("\n", 0, m.start())
    end = max((i for i, line in enumerate(job.lines) if re.search(BUILD_FAILED, line)), default=start)
    above, block = "\n".join(job.lines[:start + 1]), "\n".join(job.lines[max(0, start - BUILD_BLOCK):end + BUILD_BLOCK])
    named = re.findall(rf"(?:Failed building wheel for|Failed to build|Could not build wheels for|not a problem with poetry but with|^╰─> ) ?({NAME})(?: \(({VERSION})\))?", block, re.M)
    named = [(name, version) for name, version in named if name.lower() not in ("one", "installable", "see", "from", "wheels", "wheel", "git")]
    fetched = re.findall(rf"(?:Downloading|Using cached) (?:\S*/)?({NAME})-({VERSION})\.(?:tar\.gz|zip|tar\.bz2)", above)
    collected = [(name, version) for name, version in re.findall(rf"^\s*Collecting ({NAME})(?:\[[\w,-]+\])?(?:==({VERSION}))?", above, re.M) if name != "git"]
    name, version = (named or fetched[-1:] or collected[-1:] or [("", "")])[-1]
    if name and not version:
        version = next((v for n, v in reversed(fetched + collected) if v and re.sub(r"[-_.]+", "-", n).lower() == re.sub(r"[-_.]+", "-", name).lower()), "")
    own = name and job.repository and re.sub(r"[-_.]+", "", name).lower() == re.sub(r"[-_.]+", "", job.repository).lower()
    label = f"{name} {version}".strip() or "Un paquet"
    target = f"{name}=={version}" if version else name
    before = recent_python(job)

    if re.search(r"'use_2to3' is invalid|use_2to3 is invalid", block):
        return (f"{label} date de Python 2 et ne s'installe plus avec setuptools 58 ou plus : choisir une version plus récente de {name or 'ce paquet'}, ou installer d'abord un setuptools plus "
                f"ancien, puis ce paquet sans isolation.", f'python -m pip install "setuptools<58" wheel && python -m pip install --no-build-isolation {target}' if name else None)
    if re.search(r"'sklearn' PyPI package is deprecated", block):
        return f"Le paquet sklearn n'existe plus : écrire scikit-learn à la place de sklearn dans {job.file()}.", "python -m pip install scikit-learn"
    if re.search(r"AttributeError: cython_sources", block):
        return ("PyYAML 5.4 et 6.0 ne se compilent plus depuis Cython 3 : demander PyYAML 6.0.1 ou plus. Si une autre dépendance impose l'ancienne version, écrire cython<3 dans un fichier "
                "contraintes.txt et définir PIP_CONSTRAINT: contraintes.txt dans env:.", 'python -m pip install "PyYAML>=6.0.1"')
    limits = re.search(r"(?i)only versions ([<>=~!., \d]{3,40}?) are supported", block)
    if limits and (good := nearest_python(limits[1], job.python)):
        return use_python(good, f"{label} n'accepte que Python {limits[1].strip()}, le job utilise {job.python or 'une autre version'}"), f"python -m pip install {target}" if name else None
    if (py := re.search(r"interpreter version \((3\.\d+)\) is newer than PyO3's maximum supported version \((3\.\d+)\)", block)):
        return use_python(py[2], f"{label} est écrit en Rust et ne connaît pas encore Python {py[1]}"), "python --version"
    if re.search(r"module 'pkgutil' has no attribute 'ImpImporter'|No module named '(?:distutils|imp)'|has no attribute 'SafeConfigParser'|has no attribute 'readfp'", block):
        return use_python("3.11", f"{label} utilise des fonctions retirées de Python 3.12"), "python --version"
    module = re.search(r"(?:ModuleNotFoundError: No module named '?|ImportError: No module named '?)([\w.]+)'?", block)
    if module and not own and name and distribution(module[1]).lower() != name.lower():
        extra = distribution(module[1])
        tools = " ".join(dict.fromkeys(["setuptools", "wheel", '"cython<3"', *([extra] if extra.lower() not in ("setuptools", "wheel", "cython") else [])]))
        return (f"{label} a besoin de {extra} pour se construire, mais ne le déclare pas : pip le construit dans un environnement isolé qui ne voit pas les paquets déjà installés. "
                f"Installer d'abord ses outils de construction, puis ce paquet avec --no-build-isolation.",
                f"python -m pip install {tools} && python -m pip install --no-build-isolation {target}")
    if module and own:
        return (f"Le projet importe {module[1]} pendant sa propre construction : ajouter {distribution(module[1])} à requires, dans la partie [build-system] de pyproject.toml.",
                f"python -m pip install {distribution(module[1])}")
    removed = re.search(r"(longintrepr|pystrhex)\.h: No such file|'(PyLongObject|PyThreadState|PyFrameObject)' .{0,60}has no member named|no member named '(ob_digit|curexc_type|f_code)'", block)
    if removed and job.python and job.python != "3.10":
        return use_python("3.10" if removed[1] else recent_python(job) or "3.%d" % max(8, int(job.python[2:]) - 1), f"{label} se compile avec des éléments internes retirés de Python {'3.11' if removed[1] else job.python}"), f"python -m pip install --upgrade {name}" if name else None
    header = re.search(rf"fatal error: '?({FILE}\.h(?:pp)?)'?", block)
    python_header = header and re.search(r"longintrepr\.h|pyconfig\.h|structmember\.h", header[1])
    if header and not python_header and (found := missing_system(job, header[1], f"{label} se compile et il manque le fichier {header[1]}")):
        return found
    if re.search(r"pkg-config: not found|Trying pkg-config --exists", block) and re.search(r"mysqlclient|mariadb", block) and (found := missing_system(job, "mysqlclient", f"{label} se compile et il manque pkg-config et la bibliothèque de MySQL")):
        return found if job.system == "macos" else tuple(part.replace("install -y ", "install -y pkg-config ") for part in found)
    program = re.search(r"(mysql_config|pg_config|gdal-config|geos-config|krb5-config|xml2-config|xslt-config|curl-config|swig|cmake|ninja|ffmpeg|protoc|llvm-config|nc-config|h5cc|cups-config)\b[^\n]{0,40}(?:not found|No such file|is required)"
                        r"|(?:No such file or directory|not find|unable to execute|failed to run|install)[^\n]{0,20}['\" ](mysql_config|pg_config|gdal-config|swig|cmake|ninja|gfortran|gcc|g\+\+|cc|make)\b", block)
    if program and (found := missing_system(job, program[1] or program[2], f"{label} se compile et il manque l'outil {program[1] or program[2]}")):
        return found
    pc = re.search(r"Package '?([\w.+-]+)'?(?:,)? (?:was not found|required by|not found)|No package '([\w.+-]+)' found|Dependency \"?([\w.+-]+)\"? not found", block)
    if pc and (found := missing_system(job, pc[1] or pc[2] or pc[3], f"{label} se compile et il manque la bibliothèque {pc[1] or pc[2] or pc[3]}")):
        return found
    if re.search(r"does not support Windows", block) and name:
        return (f"{label} n'existe pas pour Windows : limiter cette dépendance avec un marqueur, {name} ; sys_platform != 'win32', dans {job.file()} ou pyproject.toml.", None)
    if re.search(r"Multiple top-level (?:packages|modules) discovered", block):
        return ("setuptools trouve plusieurs dossiers à la racine et refuse de choisir : écrire dans pyproject.toml [tool.setuptools] packages = [\"nom_du_paquet\"], ou ranger le code dans src/.",
                "python -m pip install .")
    if re.search(r"setuptools-scm was unable to detect version", block):
        return ("setuptools-scm lit la version dans l'historique Git, absent ici : ajouter fetch-depth: 0 à actions/checkout, ou définir SETUPTOOLS_SCM_PRETEND_VERSION dans env:.", "git describe --tags")
    if re.search(r"can't find Rust compiler|requires Rust|Rust toolchain|the Rust package manager, is not installed", block):
        return ((use_python(before, f"{label} n'a pas encore de paquet prêt à l'emploi pour Python {job.python}, et sa compilation demande Rust") if before else
                 f"{label} se compile avec Rust, absent de la machine : mettre pip à jour pour recevoir le paquet déjà compilé, ou installer Rust dans une étape avant celle-ci."), "python -m pip install --upgrade pip")
    if re.search(r"Cython\.Compiler\.Errors\.CompileError|Error compiling Cython file", block):
        return (f"{label} ne se compile plus avec Cython 3 : écrire cython<3 dans un fichier contraintes.txt et définir PIP_CONSTRAINT: contraintes.txt dans env:, ou choisir une version plus récente de "
                f"{name or 'ce paquet'}.", f"python -m pip install --upgrade {name}" if name else None)
    if before and name and not own:
        return (use_python(before, f"{label} n'est pas publié sous forme compilée pour Python {job.python}, sorti depuis peu, et sa compilation échoue")
                + f" Sinon, demander une version de {name} qui annonce Python {job.python}.", f"python -m pip install --upgrade --pre {name}")
    if name and not own:
        return (f"{label} n'a pas de paquet déjà compilé pour cette machine{f' et Python {job.python}' if job.python else ''}, et sa compilation échoue : demander une version de {name} publiée sous forme compilée.",
                f"python -m pip install --upgrade --only-binary {name} {name}")
    return None


@rule("dependency build", rf"(?:Could not find a version that satisfies the requirement|No matching distribution found for) ({NAME})(?:\[[\w,-]+\])?((?:[=<>!~]=?=?[\w.*+!-]+,?)*)", "dependency")
def python_missing(job, m):
    name, spec = m[1], m[2]
    versions = re.search(r"requirement " + re.escape(name) + r"[^\n]*\(from versions: ([^)\n]*)\)", job.text)
    listed = [v for v in (versions[1] if versions else "").split(", ") if re.fullmatch(VERSION, v)]
    wanted = re.search(r"==([\w.]+)", spec)
    pythons = [(v, limit) for v, limit in re.findall(rf"({VERSION}) Requires-Python ([<>=!~., \d*]+)", job.text) if wanted and v == wanted[1]]
    if pythons and (good := nearest_python(pythons[0][1], job.python)):
        older = f" Pour garder Python {job.python}, demander {name}=={listed[-1]}, la plus récente qui l'accepte." if listed else ""
        return use_python(good, f"{name} {wanted[1]} demande Python {pythons[0][1].strip()}, le job utilise {job.python or 'une version plus ancienne'}") + older, f"python -m pip install {name}{spec}"
    if not listed and versions and (before := recent_python(job)) and name.lower() in HEAVY:
        return use_python(before, f"{name} n'est pas encore publié pour Python {job.python}"), f"python -m pip install {name}{spec}"
    if not listed and versions and (glued := re.search(r"^([a-z][\w-]*[a-z])((?:pytest|flake8|sphinx|types|black|mypy|coverage|tox|requests|numpy|pandas)[\w-]*)$", name)):
        return f"{name} est la réunion de deux noms, {glued[1]} et {glued[2]} : il manque une virgule ou un retour à la ligne entre eux dans la liste des dépendances.", f"python -m pip install {glued[1]} {glued[2]}"
    if listed and spec and "(from " in job.text[m.start():m.start() + 300]:
        return (f"Aucune version publiée de {name} ne convient à {spec} pour Python {job.python or 'du job'} : écrire {name}=={listed[-1]}, la plus récente proposée, ou changer la version de Python.",
                f"python -m pip install {name}=={listed[-1]}")
    return None


@rule("dependency build", r"these package versions have conflicting dependencies|ResolutionImpossible", "dependency")
def python_conflict(job, m):
    """The pin of the project is replaced by what the other package asks."""
    pins = dict(re.findall(rf"The user requested ({NAME})(?:\[[\w,-]+\])?==({VERSION})", job.text))
    wishes = re.findall(rf"({NAME})(?:\[[\w,-]+\])? ({VERSION}) depends on ({NAME})(?:\[[\w,-]+\])?((?:[=<>!~]=?=?[\w.*+!-]+,? ?)+)", job.text)
    same = lambda a, b: re.sub(r"[-_.]+", "-", a).lower() == re.sub(r"[-_.]+", "-", b).lower()
    for owner, version, target, spec in wishes:
        pin = next(((name, value) for name, value in pins.items() if same(name, target)), None)
        spec = spec.strip(" ,")
        if pin and not same(owner, target) and not allows(spec, pin[1]):
            return (f"Conflit de versions : {owner} {version} exige {target}{spec}, alors que {pin[0]}=={pin[1]} est demandé. Remplacer {pin[0]}=={pin[1]} par {target}{spec} dans {job.file()}.",
                    f'python -m pip install "{target}{spec}"')
    return None


@rule("dependency build", rf"Package '({NAME})' requires a different Python: (\d[\d.]*) not in '([<>=!~., \d*]+)'|(?:The currently activated Python version|Current Python version \()()(\d[\d.]*)\)? is not (?:supported|allowed) by the project (?:\()?([<>=!^~., \d*|]+)", "dependency")
def python_range(job, m):
    current, spec = (m[2], m[3]) if m[1] else (m[5], m[6])
    good = nearest_python(spec, ".".join(current.split(".")[:2]))
    who = m[1] or "Le projet"
    return (use_python(good, f"{who} demande Python {spec.strip()}, le job utilise {current}"), "python --version") if good else None


@rule("dependency build", r"In --require-hashes mode, all requirements must have their versions pinned with ==", "dependency")
def python_hashes(job, m):
    named = re.search(rf"These do not:\n\s*({NAME})", job.text)
    return (f"{job.file()} donne des empreintes, mais une dépendance indirecte{f' ({named[1]})' if named else ''} n'y est pas : régénérer le fichier avec toutes les dépendances et leurs empreintes, puis le committer.",
            "pip-compile --generate-hashes --allow-unsafe")


@rule("dependency", r"externally-managed-environment", "dependency")
def python_external(job, m):
    return ("Le Python du système refuse les installations directes : utiliser actions/setup-python, ou installer dans un environnement virtuel.", "python3 -m venv .venv && .venv/bin/python -m pip install -r " + job.file())


@rule("dependency", rf"Could not open requirements file: .*?'({FILE})'", "dependency")
def python_requirements(job, m):
    return f"Le fichier {m[1]} n'existe pas à cet endroit : corriger son nom dans le workflow, ou donner working-directory: à l'étape.", "git ls-files '*requirements*.txt'"


@rule("dependency test unknown", r"Library stubs not installed for|Hint: \"python3 -m pip install (types-[\w-]+)\"", "code")
def python_stubs(job, m):
    stubs = sorted(set(re.findall(r"pip install (types-[\w-]+)", job.text)))[:6]
    return ("mypy ne connaît pas les types de ces bibliothèques : ajouter leurs paquets de types aux dépendances du job.", "python -m pip install " + " ".join(stubs)) if stubs else None


# --- Python: a library whose new version dropped something ---------------------------------------------------------------

def older(job, package, version, what):
    """Ask for a version older than the installed one: before the major or minor release that dropped `what`."""
    installed = job.installed(package)
    if not version and installed:
        parts = numbers(installed)
        version = f"<{parts[0]}" if len(parts) > 1 and parts[1] == 0 and parts[0] else "<" + ".".join(map(str, parts[:2]))
    if not version:
        return None
    shown = f" (version {installed} installée)" if installed else ""
    return (f"{package}{shown} ne fournit plus {what} : demander {package}{version} dans les dépendances du projet, ou adapter le code à la nouvelle version.", f'python -m pip install "{package}{version}"')


@rule("dependency test code", r"ImportError: cannot import name '(\w+)' from (?:partially initialized module )?'([\w.]+)' \([^)\n]*(?:site-packages|dist-packages)", "dependency")
def python_import(job, m):
    package = m[2].split(".")[0]
    if package in ("collections", "typing", "inspect", "asyncio"):
        return None
    if package == "typing_extensions":
        return "Le paquet typing_extensions installé est trop ancien : le mettre à jour dans les dépendances du job.", "python -m pip install --upgrade typing_extensions"
    known = next((version for name, thing, version in BREAKS if name == package and re.fullmatch(thing, m[1])), "")
    return older(job, distribution(package), known, m[1])


@rule("dependency test code", r"AttributeError: (?:partially initialized )?module '([\w.]+)' has no attribute '(\w+)'", "dependency")
def python_attribute(job, m):
    package = m[1].split(".")[0]
    known = next((version for name, thing, version in BREAKS if name == package and re.fullmatch(thing, m[2])), None)
    if known and known.startswith("python"):
        return use_python(known.removeprefix("python"), f"{m[1]}.{m[2]} n'existe plus dans Python {job.python}"), "python --version"
    return older(job, distribution(package), known, f"{m[1]}.{m[2]}") if known else None


@rule("dependency test code", "|".join(f"(?:{message})" for message, _, _ in [
    (r"Descriptors cannot(?: not)? be created directly", 0, 0), (r"numpy\.core\.multiarray failed to import|_ARRAY_API not found|numpy\.dtype size changed", 0, 0),
    (r"`BaseSettings` has been moved|pydantic\.errors\.PydanticImportError|PydanticUserError", 0, 0), (r"'EntryPoints' object has no attribute 'get'", 0, 0),
    (r"'DataFrame' object has no attribute '(?:append|iteritems)'", 0, 0), (r"urllib3 v2(?:\.0)? only supports OpenSSL", 0, 0), (r"X509_V_FLAG_\w+|OpenSSL_add_all_algorithms", 0, 0)]), "dependency")
def python_known(job, m):
    text = m[0]
    if text.startswith("Descriptors"):
        return ("Un fichier _pb2.py a été généré pour une version plus ancienne de protobuf : demander protobuf<3.21, ou régénérer ces fichiers avec un protoc récent.", 'python -m pip install "protobuf<3.21"')
    if "multiarray" in text or "ARRAY" in text or "dtype" in text:
        if job.day >= "2024-06":
            return "Un paquet compilé pour NumPy 1 est installé avec NumPy 2 : demander numpy<2, ou mettre ce paquet à jour.", 'python -m pip install "numpy<2"'
        return ("Un paquet a été compilé pour un NumPy plus récent que celui installé : mettre numpy à jour, puis réinstaller ce paquet.", "python -m pip install --upgrade numpy")
    if "ydantic" in text or "BaseSettings" in text:
        return "Le code est écrit pour Pydantic 1 et la version 2 est installée : demander pydantic<2, ou adapter le code (pydantic-settings pour BaseSettings).", 'python -m pip install "pydantic<2"'
    if "EntryPoints" in text:
        return "importlib-metadata 5 a retiré cette fonction : demander importlib-metadata<5, ou mettre à jour le paquet qui l'appelle.", 'python -m pip install "importlib-metadata<5"'
    if "DataFrame" in text:
        return "pandas 2 a retiré cette méthode : demander pandas<2, ou utiliser pd.concat (append) et items (iteritems).", 'python -m pip install "pandas<2"'
    if "urllib3" in text:
        return "urllib3 2 demande OpenSSL 1.1.1 : demander urllib3<2, ou une image de machine plus récente.", 'python -m pip install "urllib3<2"'
    return "pyOpenSSL est trop ancien pour la version installée de cryptography : le mettre à jour.", "python -m pip install --upgrade pyOpenSSL cryptography"


@rule("test unknown dependency", r"(?:error: )?unrecognized arguments: (--?[\w-]+)", "dependency")
def pytest_option(job, m):
    package = next((package for option, package in OPTIONS.items() if m[1].startswith(option)), None)
    if not package or not re.search(r"pytest|tox|nox", job.script + job.text):
        return None
    return f"pytest ne connaît pas l'option {m[1]} : elle vient de {package}, absent du job. Ajouter {package} aux dépendances de test.", f"python -m pip install {package}"


@rule("test", r"^E +fixture '(\w+)' not found", "dependency")
def pytest_fixture(job, m):
    package = FIXTURES.get(m[1])
    return (f"Le test demande {m[1]}, fourni par {package}, absent du job : ajouter {package} aux dépendances de test.", f"python -m pip install {package}") if package else None


@rule("test", r"async def functions are not natively supported", "dependency")
def pytest_async(job, m):
    return "pytest ne sait pas lancer de tests asynchrones seul : ajouter pytest-asyncio aux dépendances de test, avec asyncio_mode = auto dans la configuration de pytest.", "python -m pip install pytest-asyncio"


@rule("dependency test code", r"ModuleNotFoundError: No module named '([\w.]+)'", "dependency")
def python_module(job, m):
    top = m[1].split(".")[0]
    own = re.sub(r"[-_.]+", "", job.repository).lower() in (top.replace("_", "").lower(), "python" + top.replace("_", "").lower(), "py" + top.replace("_", "").lower(), top.replace("_", "").lower() + "py")
    if job.repository and own:
        return f"{top} est le projet lui-même, et il n'est pas installé dans le job : ajouter python -m pip install -e . avant cette commande.", "python -m pip install -e ."
    if top in ("distutils", "imp", "asyncore", "asynchat", "smtpd"):
        if re.search(r"site-packages|dist-packages", job.text) or top != "distutils":
            return use_python("3.11", f"Python 3.12 n'a plus le module {top}, qu'une dépendance utilise encore"), "python --version"
        return "Python 3.12 n'a plus distutils : installer setuptools, qui le fournit, ou demander python-version: '3.11'.", "python -m pip install setuptools"
    if "." in m[1] or top in ("setuptools", "pkg_resources", "tests", "test", "src", "utils", "conftest", "devsec", "evaluation"):
        return None
    package = distribution(top)
    origin = f" (module {top})" if package.lower() != top.lower() else ""
    where = "la liste deps de tox.ini" if re.search(r"\btox\b", job.script) else "la session de noxfile.py" if re.search(r"\bnox\b", job.script) else \
        "pyproject.toml, avec poetry add" if "poetry" in job.script else "la commande pip install du workflow, ou y installer le fichier qui liste les dépendances du projet" if job.names_its_packages else job.file()
    return f"Le paquet {package}{origin} est utilisé sans être installé dans le job : l'ajouter à {where}.", f"python -m pip install {package}"


# --- Rust -----------------------------------------------------------------------------------------------------------------

@rule("dependency code build", rf"package `([\w-]+) v({VERSION})`.{{0,40}}cannot be (?:built|installed) because it requires rustc (\d+\.\d+)[\d.]* or newer, while the currently active rustc version is (\d+\.\d+)", "dependency")
def rust_version(job, m):
    text = f"{m[1]} {m[2]} demande Rust {m[3]}, le job utilise {m[4]}"
    if re.search(r"cargo install", job.script) and "--locked" not in job.script:
        tool = re.search(r"cargo install (?:-+\S+ )*([\w-]+)", job.script)
        return (f"{text} : demander Rust {m[3]} ou plus dans le workflow. Sinon, ajouter --locked à cargo install, qui garde les versions choisies par l'auteur de l'outil.", f"cargo install --locked {tool[1]}" if tool else None)
    return (f"{text} : demander Rust {m[3]} au moins, ou stable, dans le workflow. Si le job vérifie justement Rust {m[4]}, garder une version plus ancienne de {m[1]} dans Cargo.lock (cargo update -p {m[1]} --precise suivi de cette version), "
            "et recommencer pour chaque paquet cité.", "rustup default stable")


@rule("dependency code", r"[`'\"]?edition20(21|24)[`'\"]? is required|this version of Cargo is older than the `20(21|24)` edition|lock file version (?:`|')?(4)", "dependency")
def rust_edition(job, m):
    need = "1.78" if m[3] else {"21": "1.56", "24": "1.85"}[m[1] or m[2]]
    return f"Une dépendance ou Cargo.lock demande un Rust plus récent que celui du job : demander Rust {need} ou plus dans le workflow.", f"rustup default {need}"


@rule("dependency code unknown", r"error\[E0463\]: can't find crate for `(rustc_\w+|std|core|test|proc_macro)`", "dependency")
def rust_crate(job, m):
    target = re.search(r"the `([\w.-]+)` target may not be installed|rustup target add ([\w.-]+)", job.text)
    if m[1].startswith("rustc_"):
        return ("Le projet utilise l'intérieur du compilateur Rust : il faut la version nightly exacte indiquée dans son fichier rust-toolchain, avec le composant rustc-dev. Ne pas forcer une nightly plus récente dans le "
                "workflow.", "rustup component add rustc-dev llvm-tools-preview")
    if target:
        return f"La cible {target[1] or target[2]} n'est pas installée : l'ajouter dans targets: de l'action qui installe Rust, ou avant la compilation.", f"rustup target add {target[1] or target[2]}"
    return None


@rule("dependency code unknown", r"error: '?cargo-(fmt|clippy|miri)(?:\.exe)?'? is not installed for the toolchain|the '(rustfmt|clippy|miri)' component|error: component '([\w-]+)' for target '[\w-]+' is unavailable for download", "dependency")
def rust_component(job, m):
    if m[3]:
        return (f"Le composant {m[3]} manque dans la version nightly du jour : utiliser Rust stable, ou fixer une nightly précédente (toolchain: nightly-AAAA-MM-JJ).", "rustup toolchain install stable --component " + m[3])
    name = {"fmt": "rustfmt"}.get(m[1], m[1]) or m[2]
    return f"Le composant {name} n'est pas installé : l'ajouter à components: de l'action qui installe Rust.", f"rustup component add {name}"


@rule("dependency code unknown", r"error: no such (?:sub)?command: `([\w-]+)`", "dependency")
def rust_command(job, m):
    return f"cargo {m[1]} vient d'un outil à part, absent du job : l'installer dans une étape avant celle-ci.", f"cargo install --locked cargo-{m[1]}"


@rule("dependency code unknown test", r"unsupported rustdoc format v(\d+)", "dependency")
def rust_rustdoc(job, m):
    tool = re.search(r"cargo(?: \+\S+)? (semver-checks|public-api|check-external-types)", job.script + job.text)
    name = f"cargo-{tool[1]}" if tool else "Cet outil"
    if job.rust == "nightly":
        return (f"{name} ne sait pas lire le format v{m[1]} écrit par cette version nightly de Rust : lancer la commande avec Rust stable, ou installer la dernière version de l'outil.", "rustup override set stable")
    return (f"{name} est trop ancien pour cette version de Rust (format v{m[1]}) : installer sa dernière version.", f"cargo install --locked --force {name}" if tool else None)


@rule("code dependency test", r"^\s*(?:##\[error\])?\s*-+> \S*[/\\]registry[/\\]src[/\\][^/\\\s]+[/\\]([\w-]+?)-(\d+\.\d+\.\d+[\w.+-]*)[/\\]", "dependency")
def rust_third_party(job, m):
    """The error is in a library of crates.io: nothing to correct in the project itself."""
    above = job.text[:m.start()]
    error = re.search(r"error(?:\[(E\d+)\])?: [^\n]*$", "\n".join(above.splitlines()[-1:]))
    if not error:
        return None
    crate, version = m[1], m[2]
    tool = re.search(r"cargo(?: \+\S+)? install((?: +[\w@.,:=/+-]+)+)", job.script)
    if tool:
        rest = tool[1].strip()
        if job.rust in ("nightly", "beta"):
            return f"{crate} {version} ne se compile pas avec Rust {job.rust} : installer cet outil avec Rust stable.", f"cargo +stable install {rest}"
        if "--locked" not in rest:
            return f"{crate} {version} ne se compile pas ici : ajouter --locked à cargo install, qui garde les versions choisies par l'auteur de l'outil.", f"cargo install --locked {rest}"
        return f"{crate} {version} ne se compile pas avec cette version de Rust : demander une version plus récente de l'outil, sans --locked.", f"cargo install {rest.replace('--locked', '').strip()}"
    if job.rust == "nightly" and error[1] in ("E0635", "E0557"):
        return (f"{crate} {version} utilise une fonction d'essai retirée des versions nightly récentes : mettre {crate} à jour dans Cargo.lock, puis le committer.", f"cargo update -p {crate}")
    if job.rust == "nightly":
        return (f"{crate} {version} ne se compile pas avec cette version nightly de Rust : mettre {crate} à jour dans Cargo.lock, ou compiler avec Rust stable (toolchain: stable).", f"cargo update -p {crate}")
    if re.match(r"\d", job.rust):
        return (f"{crate} {version} ne se compile pas avec Rust {job.rust} : demander Rust stable dans le workflow, ou garder une version plus ancienne de {crate} (cargo update -p {crate} --precise suivi de cette version).", "rustup default stable")
    return f"L'erreur est dans la bibliothèque {crate} {version}, pas dans le projet : la mettre à jour dans Cargo.lock, puis le committer.", f"cargo update -p {crate}"


@rule("dependency code unknown", r"failed to select a version for the requirement `([\w-]+) = \"([\w.^~<>=*, ]+)\"`", "dependency")
def rust_select(job, m):
    other = re.search(rf"candidate versions found which didn't match: ({VERSION})", job.text)
    owner = re.search(rf"required by package `([\w-]+) v({VERSION})(?: \((/\S+|[A-Z]:\S+)\))?", job.text)
    if not other:
        return None
    if owner and not owner[3]:
        return (f"{owner[1]} {owner[2]} demande {m[1]} {m[2]}, mais seule la version {other[1]} convient aux autres dépendances : garder une version plus ancienne de {owner[1]}, "
                f"ou mettre à jour le paquet qui retient {m[1]}.", f"cargo tree --invert {m[1]}")
    return (f"{owner[1] if owner else 'Le projet'} demande {m[1]} {m[2]}, mais seule la version {other[1]} est disponible : écrire {m[1]} = \"{other[1]}\" dans le Cargo.toml de {owner[1] if owner else 'ce paquet'}.", f"cargo update -p {m[1]}")


@rule("dependency code build unknown", r"The system library `([\w.+-]+)` required by crate|Could not find `(protoc)`|Could not find (?:directory of )?(OpenSSL)|find OpenSSL (development) headers|Unable to find (libclang)|is `(cmake)` not installed"
      r"|unable to find library -l([\w+.-]+)|cannot find -l([\w+.-]+)|Package ([\w.+-]+) was not found in the pkg-config search path|No package '([\w.+-]+)' found", "dependency")
def native_library(job, m):
    name = next(group for group in m.groups() if group)
    name = {"OpenSSL": "openssl", "development": "openssl"}.get(name, name)
    return missing_system(job, name, f"Il manque {name} sur la machine du job")


# --- Node.js ----------------------------------------------------------------------------------------------------------------

@rule("dependency", rf"(?:Expected version \"|Required: \{{\"node\":\"|requires (?:at least )?Node\.js |minimum Node\.js version of |engine \"node\" is incompatible.*version \")(?P<wanted>[\w.^~<>=|*+ -]{{1,60}})", "dependency")
def node_version(job, m):
    wanted = m["wanted"].strip()
    current = job.last(r"Got \"(\d+\.\d+\.\d+)\"") or job.node
    wanted = ">=" + wanted.lstrip("v") if re.match(r"v?\d+\.\d+", wanted) and "minimum" in m[0] + "at least" else wanted
    good = nearest_node(wanted, current)
    if re.search(r"npm (?:i|install) (?:-g|--global|--location=global) npm(?:@latest)?(?:\s|$)", job.script) and current and re.search(r"npm@\d|compatible with your version of node/npm: npm@", job.text):
        major = numbers(current)[0]
        fits = "6" if major < 14 else "9" if major < 18 else "10"
        return (f"La dernière version de npm ne marche plus avec Node.js {current} : demander une version compatible, npm@{fits}, au lieu de la dernière, ou mettre Node.js à jour.", f"npm install -g npm@{fits}")
    if not good:
        return None
    return (f"Il faut Node.js {wanted}, le job utilise {current or 'une autre version'} : donner node-version: '{good}' à actions/setup-node (et vérifier .nvmrc).", f"npx --yes node@{good} --version")


@rule("dependency test code unknown", "|".join(f"(?P<s{i}>{pattern})" for i, (pattern, _, _) in enumerate(SYNTAX)), "dependency")
def node_too_old(job, m):
    index = next(int(name[1:]) for name, value in m.groupdict().items() if value)
    _, need, what = SYNTAX[index]
    if not job.node or numbers(job.node)[0] >= need:
        return None
    return f"{what} n'existe qu'à partir de Node.js {need}, le job utilise {job.node} : donner node-version: '{need}' à actions/setup-node, ou garder une version plus ancienne du paquet qui l'utilise.", f"npx --yes node@{need} --version"


@rule("dependency test code unknown", rf"(?:ERR_REQUIRE_ESM\]?: )?(?:require\(\) of ES Module|Must use import to load ES Module:) \S*node_modules[/\\]({NPM})[/\\]", "dependency")
def node_esm(job, m):
    action = re.search(r"_actions[/\\]([\w.-]+)[/\\]([\w.-]+)[/\\]([\w.-]+)[/\\]", m[0])
    if action:
        return f"L'erreur est dans l'action {action[1]}/{action[2]} elle-même : {action[3]} ne marche plus avec les versions qu'elle installe. Prendre sa version majeure suivante dans le workflow.", f"git grep -n {action[1]}/{action[2]}@"
    known = {"chalk": "4", "node-fetch": "2", "strip-ansi": "6", "string-width": "4", "wrap-ansi": "7", "ansi-regex": "5", "ora": "5", "execa": "5", "got": "11", "nanoid": "3", "inquirer": "8", "open": "8", "find-up": "5",
             "globby": "11", "p-limit": "3", "p-map": "4", "boxen": "5", "del": "6", "conf": "10", "marked": "4", "uuid": "8", "yargs": "17", "camelcase": "6", "is-plain-obj": "3", "get-port": "5", "escape-string-regexp": "4"}.get(m[1])
    version = f"{m[1]}@{known}" if known else ""
    return (f"{m[1]} n'est plus publié que sous forme de module ES, que require() ne sait pas charger : {'installer ' + version if version else 'installer la version majeure précédente de ' + m[1]}, ou utiliser import.",
            f"npm install {version}" if version else f"npm view {m[1]} versions")


@rule("dependency", r"(?:npm ERR!|npm error) (?:cipm can only install|The `npm ci` command can only install|`npm ci` can only install)", "dependency")
def node_lockfile(job, m):
    if re.search(r"with an existing package-lock\.json|requires? an existing|with an existing", job.text):
        return ("npm ci a besoin d'un fichier package-lock.json, absent du dépôt : le créer avec la commande et le committer (vérifier qu'il n'est pas dans .gitignore), ou remplacer npm ci par npm install.", "npm install --package-lock-only")
    return "package-lock.json ne correspond plus à package.json : le régénérer avec la commande, puis le committer.", "npm install --package-lock-only"


@rule("dependency", r"code ERESOLVE", "dependency")
def node_peers(job, m):
    peer = re.search(rf"(?:Could not resolve dependency|Conflicting peer dependency)[\s\S]{{0,120}}?peer ({NPM})@\"([\w.^~<>=|*+ -]+)\" from ({NPM})@({VERSION})", job.text)
    order = re.search(r"^npm (?:ci|i|install)\b(?: -[\w-]+(?:[= ][\w./-]+)?| [\w@.^/-]+)*$", job.script, re.M)
    command = f"{order[0]} --legacy-peer-deps" if order else "npm install --legacy-peer-deps"
    who = f"{peer[3]} {peer[4]} exige {peer[1]} {peer[2].strip()}, mais le projet en demande une autre version" if peer else "Deux paquets exigent des versions incompatibles d'une même dépendance"
    return (f"{who} : ajouter --legacy-peer-deps à la commande pour garder les versions actuelles"
            + (f", ou mettre {peer[1]} à une version qui convient dans package.json." if peer else ", ou aligner les versions dans package.json."), command)


@rule("dependency unknown code test", rf"^(?:sh: \d+: |sh: line \d+: |/bin/sh: \d+: |sh: )?([\w.-]+): (?:command )?not found$|'([\w.-]+)' is not recognized as an internal", "dependency")
def missing_program(job, m):
    name = m[1] or m[2]
    if re.search(r"^(?:npm ERR|npm error|error Command failed|yarn run|> |\$ |\s*ELIFECYCLE)", job.text, re.M) and name in BINARIES:
        return (f"L'outil {name} vient du paquet {BINARIES[name]}, qui n'est pas installé : vérifier que l'installation (npm ci) passe avant cette commande, sans --production, puis l'ajouter aux dépendances de développement.",
                f"npm install --save-dev {BINARIES[name]}")
    return missing_system(job, name, f"L'outil {name} n'est pas installé")


@rule("dependency code", r"(?:ESLint couldn't find (?:the config|an eslint\.config))", "code")
def eslint_config(job, m):
    missing = re.search(rf"couldn't find the config \"({NPM})\" to extend", job.text)
    if missing:
        name = missing[1]
        package = name if name.startswith("@") or name.startswith("eslint-config") else f"eslint-config-{name}"
        return f"La configuration ESLint {name} n'est pas installée : ajouter {package} aux dépendances de développement.", f"npm install --save-dev {package}"
    return ("ESLint 9 ne lit plus les fichiers .eslintrc : garder ESLint 8 dans package.json, ou écrire un fichier eslint.config.js.", "npm install --save-dev eslint@8")


@rule("code", r"^\S*node_modules[/\\]\S+\.d\.ts[(:]\d+[,:]\d+\)?:? .*error TS\d+", "dependency")
def types_of_packages(job, m):
    return "Les erreurs de type sont dans node_modules, pas dans le projet : ajouter \"skipLibCheck\": true dans compilerOptions de tsconfig.json, ou mettre TypeScript à jour.", "npx tsc --noEmit --skipLibCheck"


@rule("test", r"snapshots? (?:failed|written|obsolete)|New snapshot was not written|Snapshot .{0,80}mismatched|toMatch(?:Inline)?Snapshot\(", "test")
def snapshots(job, m):
    if not re.search(r"^\s*(?:›|Snapshots) .*(?:failed|obsolete)|New snapshot was not written|mismatched", job.text, re.M):
        return None
    text = "Le résultat ne correspond plus au résultat enregistré (snapshot) : si le nouveau est voulu, le mettre à jour avec la commande, relire la différence, puis committer."
    if re.search(r"^FAILED \S+\.py::|=+ test session starts", job.text, re.M):
        return (text, "python -m pytest --snapshot-update") if re.search(r"^\d+ snapshots? failed|syrupy", job.text, re.M) else None
    tool = "vitest run" if re.search(r"\bvitest\b", job.text + job.script, re.I) else "jest"
    return text, f"npx {tool} -u"


@rule("test", r"snapshot assertion for '[\w.:-]+' failed|trybuild|expect_test|EXPECTED:\n┈|ACTUAL OUTPUT:", "test")
def rust_snapshots(job, m):
    if m[0].startswith("snapshot"):
        return "Le résultat ne correspond plus au résultat enregistré par insta : si le nouveau est voulu, l'accepter avec la commande, relire la différence, puis committer les fichiers .snap.", "INSTA_UPDATE=always cargo test"
    if re.search(r"ACTUAL OUTPUT:|EXPECTED:\n┈", job.text):
        return ("Les messages du compilateur ont changé avec cette version de Rust : mettre à jour les fichiers .stderr attendus avec la commande, relire la différence, puis committer.", "TRYBUILD=overwrite cargo test")
    return None


@rule("code dependency test", r"error\[E0554\]|error\[E0658\]: use of unstable (?:library )?feature [`']([\w-]+)|error\[E0658\]: ", "dependency")
def rust_unstable(job, m):
    what = f"la fonction {m[1]}" if m[1] else "une écriture"
    if "E0554" in m[0]:
        return "Le code active une fonction d'essai (#![feature]), réservée à Rust nightly : demander toolchain: nightly dans le workflow.", "rustup toolchain install nightly"
    if re.match(r"\d", job.rust):
        return f"Le code ou une dépendance utilise {what} que Rust {job.rust} ne propose pas encore : demander une version plus récente de Rust dans le workflow, ou garder la version précédente de la dépendance citée.", "rustup default stable"
    return f"Le code utilise {what} encore à l'essai : compiler avec Rust nightly, ou attendre qu'elle soit stable et la retirer du code.", "rustup toolchain install nightly"


# --- Style, types and lint: what the tool can repair, then what remains -----------------------------------------------------

def listed(places, most=4):
    shown = "; ".join(places[:most])
    return shown + (f"; et {len(places) - most} autres" if len(places) > most else "")


# Layout rules of ESLint, all repaired by --fix.
LAYOUT_RULES = {"semi", "quotes", "indent", "comma-dangle", "no-trailing-spaces", "eol-last", "space-before-function-paren", "object-curly-spacing", "array-bracket-spacing", "keyword-spacing",
                "space-before-blocks", "arrow-parens", "no-multiple-empty-lines", "no-extra-semi", "key-spacing", "comma-spacing", "space-infix-ops", "padded-blocks", "linebreak-style", "prefer-const"}


def eslint_places(job):
    """Errors of ESLint in its usual report: (file, line, rule)."""
    path, places = "", []
    for line in job.lines:
        if re.fullmatch(r"(?:[A-Za-z]:)?[\w./\\@\[\]()+-]+\.(?:[cm]?[jt]sx?|vue|svelte|astro)", line):
            path = line
        elif (found := re.match(r"(\d+):\d+ +(?:error|Error:?) .*?([@\w/-]+)$", line)):
            places.append((path, found[1], found[2]))
    return places


@rule("code", r"✖ \d+ problems? \((\d+) errors?, \d+ warnings?\)|✖ \d+ problems?", "code")
def eslint(job, m):
    places, found = eslint_places(job), twin(job.script, job.lines)
    fixable = re.search(r"(\d+) errors? and \d+ warnings? potentially fixable", job.text)
    errors, repaired = int(m[1] or 0), int(fixable[1]) if fixable else 0
    command = found[1] if found and found[0] in ("ESLint", "Stylelint") else "npx eslint . --fix"
    if not repaired and places and all(name.rsplit("/", 1)[-1] in LAYOUT_RULES for *_, name in places):
        repaired = errors  # Older reports do not count what --fix repairs.
    if not repaired:
        command = command.replace(" --fix", "")
    if not errors:
        if "too many warnings" in job.text or "max-warnings" in job.text:
            return "ESLint compte plus d'avertissements que --max-warnings n'en permet : les corriger, la commande en règle une partie seule.", command
        return None
    where = listed([f"{path or 'fichier cité'} ligne {line}, règle {name}" for path, line, name in places])
    if repaired >= errors:
        return f"ESLint refuse {errors} erreur{'s' * (errors > 1)}, que la commande corrige seule : la lancer, relire la différence, puis committer.", command
    return (f"ESLint refuse {errors} erreur{'s' * (errors > 1)}" + (f", dont {repaired} que la commande corrige seule" if repaired else ", à corriger à la main") + (f" : {where}." if where else "."), command)


@rule("code", r"error(?:\[E\d+\]|: )[^\n]*\n[^\n]*-+> [\w./\\-]+\.rs:\d+:\d+|clippy", "code")
def rust_code(job, m):
    """Clippy and compiler: the job's own command, with the automatic repair."""
    places = re.findall(r"^error(?:\[(E\d+)\])?: ([^\n]*)\n(?:##\[error\])?\s*-+> ([\w./\\-]+\.rs):(\d+):\d+", job.text, re.M)
    if not places or all(re.match(r"`[^`]+` should be `", text) for _, text, *_ in places):  # The second case is typos.
        return None
    where = listed(list(dict.fromkeys(f"{path.replace(chr(92), '/')} ligne {line}" + (f" ({code})" if code else "") for code, _, path, line in places)))
    order = twin(job.script, job.lines)
    clippy = order and order[0] == "clippy"
    lints = sorted({name.replace("-", "_") for name in re.findall(r"^= note: .*?\bclippy::([a-z][\w-]+)", job.text, re.M)} - {"all", "pedantic", "nursery", "cargo", "restriction", "style", "complexity", "perf", "correctness", "suspicious"})
    if (clippy or lints) and not any(code for code, *_ in places):
        names = f" (règles {', '.join(lints[:4])})" if lints else ""
        return (f"clippy refuse {where}{names}. La commande applique seule les corrections sûres ; reprendre le reste à la main d'après la ligne help de chaque message, puis relancer.",
                order[1] if clippy else "cargo clippy --fix --broken-code --allow-dirty --allow-staged --all-targets")
    docs = sorted(set(re.findall(r"\brustdoc::([a-z_]+)", job.text)))
    if docs and not any(code for code, *_ in places):
        how = {"redundant_explicit_links": "écrire [Nom] au lieu de [Nom](Nom)", "broken_intra_doc_links": "corriger le nom de l'élément visé, ou écrire \\[ si ce n'est pas un lien",
               "private_intra_doc_links": "ne pas lier un élément privé depuis une documentation publique", "bare_urls": "entourer l'adresse de < et >", "invalid_html_tags": "mettre le texte entre accents graves"}
        return f"rustdoc refuse la documentation, {where} : " + (" ; ".join(how[name] for name in docs if name in how) or "suivre la ligne help de chaque message") + ".", "cargo doc --no-deps"
    unused = [text for code, text, *_ in places if not code and re.match(r"unused|unnecessary|the item|variable does not need|deprecated", text)]
    if len(unused) == len(places):
        return f"Un avertissement du compilateur est traité comme une erreur : {where}. La commande applique les corrections proposées par le compilateur.", "cargo fix --broken-code --allow-dirty --allow-staged --all-targets"
    old = re.findall(r"^error: use of deprecated [\w ]+? `([\w:<>]{1,80})`(?:: .*?[`']([\w:]{2,60})[`'])?", job.text, re.M)
    if len(old) == len(places):
        changes = listed(list(dict.fromkeys(f"{name.rsplit('::', 1)[-1]} par {new}" if new else name.rsplit("::", 1)[-1] for name, new in old)))
        return (f"Une bibliothèque a rendu obsolètes des éléments utilisés dans {where}, et le job traite cet avertissement comme une erreur : remplacer {changes}, ou garder la version précédente de cette bibliothèque dans Cargo.toml.", "cargo check --all-targets")
    names = [re.search(r"`([\w:]{1,60})`", text) for _, text, *_ in places]
    about = f" sur {names[0][1]}" if names[0] else ""
    code = next((code for code, *_ in places if code), "")
    absent = next((found[1] for _, text, *_ in places if (found := re.search(r"use of (?:undeclared crate or module|unresolved module or unlinked crate) `(\w{1,60})`", text))), None)
    fields = next((found[0] for _, text, *_ in places if (found := re.match(r"missing (?:structure )?fields? ((?:`\w+`(?:, | and )?)+)", text))), None)
    if absent:
        return f"La bibliothèque {absent} est utilisée sans être déclarée : {where}. L'ajouter à Cargo.toml avec la commande (cargo add --dev pour un test), ou corriger ce nom.", f"cargo add {absent}"
    how = f"donner aussi {', '.join(re.findall(r'`(.+?)`', fields))} à ces lignes" if fields else "corriger le code à ces lignes"
    how += " ; si le nom vient d'une bibliothèque mise à jour, garder sa version précédente dans Cargo.toml" if code else ""
    return (f"Erreur du compilateur Rust{about} : {where}. {how[0].upper()}{how[1:]}.",
            f"rustc --explain {code}" if code else "cargo check --all-targets")


def quoted(paths, most=8):
    """The files of a report, or the whole folder when there are many of them."""
    names = list(dict.fromkeys(path.removeprefix("./") for path in paths))
    return " ".join(names) if len(names) <= most else "."


@rule("code", r"^(?:\d+: )?\S+?\.pyi?:\d+(?::\d+)?:? ", "code")
def python_lint(job, m):
    places = re.findall(rf"^(?:\d+: )?({FILE}\.pyi?):(\d+):\d+:? ([A-Z]{{1,4}}\d{{3,4}})\b", job.text, re.M)
    if not places:
        return None
    codes = sorted({code for *_, code in places})
    where = listed([f"{path.removeprefix('./')} ligne {line} ({code})" for path, line, code in places])
    if re.search(r"\bruff\b", job.script + job.text) or "[*]" in job.text:
        found, fixable = twin(job.script, job.lines), re.search(r"\[\*\]", job.text)
        command = found[1] if found and found[0] == "ruff" else f"ruff check --fix {quoted(path for path, *_ in places)}"
        return (f"ruff refuse {where}. " + ("La commande corrige seule les règles marquées [*] et liste ce qui reste à reprendre à la main." if fixable else "Aucune de ces règles n'a de correction automatique : reprendre ces lignes à la main."), command)
    if any(re.fullmatch(r"[CR]\d{4}|[EFW]\d{4}", code) for code in codes):
        return None
    layout = [code for code in codes if re.fullmatch(r"E1\d\d|E2\d\d|E30\d|E70[123]|W29\d|W391|W605", code)]
    meaning = [code for code in codes if re.fullmatch(r"E71[1234]|E72[12]", code)]
    names = [code for code in codes if code in ("F401", "F841")]
    where_to = quoted(path for path, _, code in places if code in layout + meaning)
    commands = ([f"python -m autopep8 --in-place --recursive {'--aggressive --aggressive ' if meaning else ''}--select={','.join(layout + meaning)} {where_to}"] if layout or meaning else []) \
        + ([f"python -m autoflake --in-place --recursive --remove-all-unused-imports --remove-unused-variables {quoted(path for path, _, code in places if code in names)}"] if names else [])
    if not commands:
        return None
    left = [code for code in codes if code not in layout + meaning + names]
    return (f"flake8 refuse {where}. La commande corrige " + ("tout" if not left else f"seule les règles {', '.join(layout + meaning + names)} ; reprendre à la main {', '.join(left[:6])}") + " ; installer d'abord autopep8 et autoflake"
            + (", et relire les comparaisons qu'elle réécrit" if meaning else "") + ".", " && ".join(commands))


@rule("code", rf"^{FILE}\.pyi?:\d+(?::\d+)?:(?: -)? error: ", "code")
def python_types(job, m):
    """mypy and pyright: what a command settles, else the lines."""
    places = re.findall(rf"^({FILE}\.pyi?):(\d+)(?::\d+)?:(?: -)? error: ([^\n]*)", job.text, re.M)
    places = [place for place in places if "site-packages" not in place[0]]
    if not places or any(code in text for *_, text in places for code in ("[C0", "[R0", "[W0")):
        return None
    where = lambda chosen: listed([f"{path.removeprefix('./')} ligne {line}" for path, line, _ in chosen])
    tool = "pyright" if re.search(r"\bpyright\b", job.script + job.text) else "mypy"
    files = quoted(path for path, *_ in places)
    again = ordered(tool, job.script, job.lines) or f"{tool} {files}"
    stubs = sorted(set(re.findall(r"pip install (types-[\w-]+)", job.text)))[:6]
    if stubs:
        return "mypy ne connaît pas les types de ces bibliothèques : ajouter leurs paquets de types aux dépendances du job.", "python -m pip install " + " ".join(stubs)
    optional = [place for place in places if re.match(r"Incompatible default for argument .*default has type \"None\"", place[2])]
    if len(optional) == len(places):
        return (f"mypy n'accepte plus une valeur par défaut None sans type optionnel : {where(optional)}. La commande ajoute Optional à ces arguments ; installer d'abord no_implicit_optional.", f"no_implicit_optional {files}")
    unused = [place for place in places if re.match(r"[Uu]nused \"type: ignore", place[2])]
    if len(unused) == len(places):
        return f"Des commentaires # type: ignore ne servent plus, car l'erreur qu'ils cachaient a disparu : les supprimer dans {where(unused)}.", again
    modules = [found[1] for *_, text in places if (found := re.match(r"(?:Cannot find implementation or library stub for module named|Skipping analyzing) \"([\w.]+)\"", text))]
    if modules and len(modules) == len(places):
        first = distribution(modules[0])
        if "missing library stubs" in job.text:
            return (f"{', '.join(sorted(set(modules))[:4])} ne donne pas ses types : écrire ignore_missing_imports = true pour ce module dans la configuration de mypy, ou installer son paquet de types s'il existe.", again)
        return (f"mypy ne trouve pas {', '.join(sorted(set(modules))[:4])} : installer {first} dans le job, ou écrire ignore_missing_imports = true pour ce module dans la configuration de mypy.", f"python -m pip install {first}")
    return f"{tool} refuse {where(places)}. Corriger le type à ces lignes ; si l'erreur est apparue sans changement du code, garder dans le job la version précédente de {tool} ou de la bibliothèque citée.", again


@rule("code", r"error TS\d+: ", "code")
def typescript(job, m):
    places = re.findall(rf"^({FILE}\.(?:[cm]?tsx?|vue))[(:](\d+)[,:]\d+\)?(?::| -)? *error TS(\d+): ", job.text, re.M)
    if places and all(code == "2578" for *_, code in places):
        return "Des commentaires @ts-expect-error ne servent plus, car l'erreur qu'ils cachaient a disparu : les supprimer dans " + listed([f"{path} ligne {line}" for path, line, _ in places]) + ".", "npx tsc --noEmit"
    return None


@rule("code unknown", r"", "code")
def formatted(job, m):
    """A formatter refused the code: the same command, without its check option, repairs it."""
    found = twin(job.script, job.lines)
    if not found or found[0] in ("clippy",):
        return None
    name, command, whole = found
    if whole:
        return f"Le code n'est pas au format de {name} : lancer la commande, avec la même version de l'outil que le job, relire les changements, puis les committer.", command
    if name in ("ESLint", "Stylelint", "ruff") or not re.search(r"\w", command):
        return (f"{name} refuse le code : la commande corrige seule une partie des règles et liste les autres avec leur fichier.", command) if name in ("Stylelint", "ruff") else None
    if name in ("codespell", "typos"):
        return spelling(job, name, command)
    places = re.findall(rf"^({FILE}):(\d+)(?::\d+)?: .*\((\w+)\)$", job.text, re.M) if name == "golangci-lint" else []
    where = " : " + listed([f"{path} ligne {line} ({lint})" for path, line, lint in dict.fromkeys(places)]) if places else ""
    return f"{name} refuse le code{where}. La commande corrige seule une partie des règles et liste les autres avec leur fichier.", command


def spelling(job, name, command):
    """codespell -w and typos -w leave a word alone when several corrections are possible."""
    words = list(dict.fromkeys(re.findall(r"^\S+:\d+: ([\w'-]{2,40}) ==> ([\w' ,-]{2,120}?),?$", job.text, re.M)
                               or [(wrong, right.replace("`", "").replace(" or ", ", ")) for wrong, right in re.findall(r"error: `([\w'-]{2,40})` should be (`[\w'-]+`(?:, `[\w'-]+`)*(?:,? or `[\w'-]+`)?)", job.text)]))
    several = [f"{wrong} ({right})" for wrong, right in words if "," in right]
    alone = [f"{wrong} par {right}" for wrong, right in words if "," not in right]
    keep = "ignore-words-list (codespell)" if name == "codespell" else "extend-words (_typos.toml)"
    return (f"{name} signale des fautes de frappe. " + (f"La commande remplace seule {listed(alone)}. " if alone else "")
            + (f"À choisir à la main, car plusieurs corrections sont possibles : {listed(several)}. " if several else "") + f"Si un mot est voulu, l'ajouter à {keep}.", command)


# --- The script of the workflow itself ---------------------------------------------------------------------------------------

@rule("unknown configuration dependency code test", r"invalid value '([\w./-]+)' for '(--?[\w-]+)[^']*'", "configuration")
def bad_value(job, m):
    near = re.search(r"a similar value exists: '([\w./-]+)'", job.text)
    allowed = re.search(r"\[possible values: ([\w., /-]+)\]", job.text)
    choice = near[1] if near else next((value for value in (allowed[1].split(", ") if allowed else []) if value.lower() == m[1].lower()), None)
    if not choice and not allowed:
        return None
    order = re.search(rf"^[^\n;|&$`]*{re.escape(m[2])}[ =]{re.escape(m[1])}[^\n;|&$`]*$", job.script, re.M) if choice else None
    fixed = re.sub(rf"({re.escape(m[2])}[ =]){re.escape(m[1])}", rf"\g<1>{choice}", order[0]).strip() if order and re.fullmatch(r"[\w@.,:=/+\" -]+", order[0].strip()) else None
    return (f"L'option {m[2]} n'accepte pas la valeur {m[1]} dans cette version de l'outil : " + (f"écrire {m[2]} {choice}." if choice else f"choisir parmi {allowed[1][:120]}."), fixed)


@rule("unknown configuration dependency code test", r"(?:unexpected argument|Found argument) '(--?[\w-]+)'|(?i:unknown (?:option|flag|argument|switch)s?):? [`'\"]?(--?[\w-]+)|unrecognized (?:option|arguments?):? [`'\"]?(--?[\w-]+)|(?i:no such option): (--?[\w-]+)", "configuration", last=True)
def bad_option(job, m):
    option = next(group for group in m.groups() if group)
    if option.split("=")[0] not in job.script and not re.search(r"similar (?:argument|option) exists", job.text):
        return None
    near = re.search(r"(?:a similar argument exists|Did you mean|perhaps you meant)[: ]*[`'\"]?(--?[\w-]+)", job.text)
    return (f"L'option {option} n'existe pas dans la version installée de l'outil : " + (f"écrire {near[1]} à la place." if near else "la retirer de la commande du workflow, ou fixer la version de l'outil qui l'acceptait."), None)


@rule("unknown dependency code test", rf"^(?:\S+: line \d+: |/bin/(?:ba)?sh: (?:\d+: |line \d+: )?|bash: |sh: \d+: )?((?:\./)?{FILE}): Permission denied$", "configuration")
def not_executable(job, m):
    path = m[1].replace("\\", "/").removeprefix("./")
    if not re.search(r"\.\w+$|gradlew$|mvnw$|/", path) or path.startswith("/"):
        return None
    return f"{path} n'est pas exécutable dans le dépôt : lui donner ce droit avec la commande, puis committer.", f"git update-index --chmod=+x {path}"


@rule("unknown dependency code", rf"working directory '([^'\n]{{1,200}})'\. No such file or directory", "configuration")
def bad_directory(job, m):
    path = CHECKOUT.sub("", m[1])
    return (f"L'étape demande le dossier {path}, qui n'existe pas dans le dépôt : corriger working-directory: dans le workflow, ou créer ce dossier dans une étape avant celle-ci.", "git ls-tree -d --name-only HEAD") if re.fullmatch(FILE, path) else None


@rule("unknown", rf"^(?:\S+: line \d+: |bash: |/bin/(?:ba)?sh: \d+: )(?:cd: )?((?:\./)?{FILE}): No such file or directory$|^(?:cp|mv|cat|chmod|tar|rm|ls|touch|install): (?:cannot (?:stat|open|access|create regular file) )?'?({FILE})'?: (?:Cannot open: )?No such file or directory$"
      rf"|can't open file '(?:\S*/)?({FILE})'|(?:ENOENT: no such file or directory, open|Could not read package\.json[^']*) '({FILE})'", "configuration", last=True)
def missing_file(job, m):
    path = next(group for group in m.groups() if group).replace("\\", "/")
    if path.startswith(("/home/", "/root/", "/Users/", "/tmp/", "/etc/", "/usr/", "/opt/", "~")) or re.match(r"(?:ls|rm):", m[0]):
        return None
    name = path.rstrip("/").rsplit("/", 1)[-1]
    return (f"{path} n'existe pas quand cette commande s'exécute : corriger ce chemin dans le workflow, donner working-directory: à l'étape, ou vérifier que l'étape qui crée ce fichier a réussi.", f"git ls-files '*{name}'")


@rule("unknown dependency", r"could not find `Cargo\.toml` in|(?:Neither 'setup\.py' nor 'pyproject\.toml' found)|no such file or directory, open '[^']*package\.json'|Could not read package\.json|go\.mod file not found in current directory|does not appear to be a Python project", "configuration")
def wrong_directory(job, m):
    name = next(name for name in ("Cargo.toml", "package.json", "go.mod", "pyproject.toml") if name in m[0] or name == "pyproject.toml")
    return (f"La commande est lancée dans un dossier sans {name} : donner working-directory: à l'étape, avec le dossier qui le contient.", f"git ls-files '*{name}'")


@rule("unknown dependency", r"uses a deprecated version of `([\w./-]+): v(\d+)`", "configuration")
def old_action(job, m):
    return f"GitHub refuse {m[1]}@v{m[2]}, retirée : écrire {m[1]}@v4 dans le workflow.", f"git grep -n {m[1]}@"


@rule("unknown", r"CodeQL (?:detected code written in .+ but|did not detect any code)", "configuration")
def codeql(job, m):
    return ("CodeQL n'a trouvé aucun code compilé dans la langue demandée : retirer cette langue de languages: (ou de la matrice), ou compiler le projet entre init et analyze quand autobuild ne le fait pas.", "git ls-files | sed 's/.*\\.//' | sort | uniq -c")


@rule("unknown code", r"No release type found in pull request title|pull request title .{0,80}(?:semantic|conventional)|Pull request has only one commit and it's not semantic", "configuration")
def semantic_title(job, m):
    return "Le titre de la pull request ne suit pas la forme attendue : le commencer par un type, par exemple fix: ou feat: ou chore:, puis relancer le contrôle.", None


@rule("unknown", r"running CI analysis while Automatic Analysis is enabled", "configuration")
def sonar_twice(job, m):
    return "SonarCloud analyse déjà ce projet tout seul : couper l'analyse automatique dans SonarCloud (Administration › Analysis Method), ou retirer cette étape.", None


@rule("unknown dependency deployment build", r"fatal: No (?:names|tags) found, cannot describe anything|fatal: No tags can describe|fatal: ambiguous argument '[^'\n]*(?:HEAD|\.\.|origin/|[0-9a-f]{7})[^'\n]*'?: unknown revision", "configuration", last=True)
def shallow(job, m):
    if job.text.count("\n", m.end()) > 12:
        return None
    return "Le job n'a reçu que le dernier commit, sans les étiquettes ni l'historique : ajouter fetch-depth: 0 (et fetch-tags: true) à actions/checkout.", "git describe --tags"


@rule("dependency unknown", r"^Crate:\s+([\w-]+)$", "dependency")
def cargo_audit(job, m):
    found = re.findall(r"^Crate:\s+([\w-]+)\nVersion:\s+([\w.+-]+)\n[\s\S]{0,600}?^(?:Solution:\s+(?:Upgrade to ([>=<^~., \w]+|)|(No fixed)))", job.text, re.M)
    if not found:
        return None
    fixable = [(name, version, wanted.replace("OR", "ou").strip()) for name, version, wanted, none in found if wanted.strip()]
    if not fixable:
        return f"Faille connue dans {found[0][0]} {found[0][1]}, sans version corrigée : remplacer cette bibliothèque, ou noter le risque accepté dans audit.toml avec le numéro RUSTSEC.", f"cargo tree --invert {found[0][0]}"
    names = list(dict.fromkeys(name for name, *_ in fixable))[:6]
    return ("Failles connues : " + listed([f"{name} {version}, corrigée dans {wanted}" for name, version, wanted in fixable]) + ". Mettre ces bibliothèques à jour dans Cargo.lock, puis le committer.", "cargo update " + " ".join(f"-p {name}" for name in names))


@rule("dependency unknown", r"^\d+ vulnerabilit(?:y|ies) \(|^\d+ vulnerabilities found|Severity: .*(?:High|Critical)", "dependency")
def node_audit(job, m):
    if not re.search(r"\b(?:npm|yarn|pnpm|improved-yarn-audit|audit-ci)\b[^\n]*\baudit\b", job.script + "\n" + "\n".join(line for line in job.lines if line.startswith(("> ", "$ ")))):
        return None
    if re.search(r"\byarn\b", job.script):
        return "Des dépendances ont des failles connues : mettre à jour les paquets listés, puis committer yarn.lock.", "yarn upgrade"
    if re.search(r"\bpnpm\b", job.script):
        return "Des dépendances ont des failles connues : la commande impose les versions corrigées dans package.json, puis réinstaller.", "pnpm audit --fix"
    return "Des dépendances ont des failles connues : la commande met à jour celles qui le peuvent sans changer de version majeure ; committer package-lock.json.", "npm audit fix"


@rule("dependency build", rf"^({NAME})-[\w.]+-r\d+:$\n\s*breaks: ", "dependency")
def alpine_pins(job, m):
    pins = re.findall(r"^([\w.+-]+?)-(\d[\w.]*-r\d+):\n\s*breaks: \S+\[[\w.+-]+=([\w.-]+)\]", job.text, re.M)
    if not pins:
        return None
    return ("Alpine ne garde qu'une version de chaque paquet, et celle du Dockerfile n'existe plus : écrire " + listed([f"{name}={new} (au lieu de {old})" for name, new, old in dict.fromkeys(pins)], 6) + ".", None)


@rule("dependency build", r"^E: Version '([\w.:~+-]+)' for '([\w.+-]+)' was not found", "dependency")
def debian_pin(job, m):
    return f"La version {m[1]} de {m[2]} n'est plus dans le dépôt du système : demander {m[2]} sans version, ou la version que montre la commande.", f"apt-cache madison {m[2]}"


@rule("code unknown test", rf"^\(({FILE}|[\w./-]+): line +(\d+)\) broken ", "code")
def sphinx_links(job, m):
    places = re.findall(r"^\(([\w./-]+): line +(\d+)\) broken ", job.text, re.M)
    return (f"Des liens de la documentation ne répondent plus : {listed([f'{path} ligne {line}' for path, line in places])}. Corriger ces adresses, ou les ajouter à linkcheck_ignore dans conf.py si le site refuse seulement les robots.", "make linkcheck")


@rule("deployment unknown", r"Can't use PEP 440 local versions", "deployment")
def pypi_local(job, m):
    return "PyPI refuse un numéro de version avec un + (version locale) : écrire local_scheme = \"no-local-version\" dans [tool.setuptools_scm] de pyproject.toml, ou publier depuis une étiquette Git.", None


@rule("deployment unknown", rf"error: ({NAME}) ({VERSION}) is already published|crate version `({VERSION})` is already uploaded|cannot publish over the previously published versions?:? ({VERSION})|File already exists", "deployment")
def already_published(job, m):
    what = f"{m[1]} {m[2]}" if m[1] else m[3] or m[4] or "Cette version"
    return f"{what} est déjà publiée, et un registre n'accepte jamais deux fois le même numéro : augmenter la version du projet avant de publier.", None


@rule("unknown", r"Some of the required to succeed jobs failed", "configuration")
def other_job(job, m):
    return "Ce job ne fait que rassembler les autres : un job requis a échoué avant lui. Ouvrir celui-là dans la même exécution.", None


@rule("unknown dependency", r"^ERROR: unknown command \"([\w-]+)\"", "configuration")
def pip_command(job, m):
    if not re.search(rf"pip3? {re.escape(m[1])}\b", job.script):
        return None
    order = re.search(rf"pip3? ({re.escape(m[1])}[\w ,.\[\]=<>~-]*)$", job.script, re.M)
    return f"pip a pris {m[1]} pour une commande : il manque install après pip dans le workflow.", f"python -m pip install {order[1]}" if order and not re.search(r"[<>]", order[1]) else None


@rule("dependency code unknown", r"package `([\w-]+)` links to the native library `([\w-]+)`, but it conflicts with", "dependency")
def rust_links(job, m):
    return f"Deux versions de {m[1]} sont demandées à la fois, ce que Cargo refuse pour une bibliothèque native : aligner la version dans tous les Cargo.toml qui la demandent.", f"cargo tree --duplicates --invert {m[1]}"


@rule("dependency code unknown", r"package `[\w-]+` depends on `([\w-]+)`, with features: `([\w, -]+)` but `[\w-]+` does not have these features", "dependency")
def rust_features(job, m):
    return f"{m[1]} n'a plus l'option {m[2]} dans la version choisie : la retirer de features dans Cargo.toml, ou garder la version précédente de {m[1]}.", f"cargo add {m[1]} --dry-run"


@rule("code test unknown", rf"^\s*File \"(?:\./)?({FILE}\.py)\", line (\d+)\n(?:(?!\s*File )[^\n]*\n){{1,3}}\s*(SyntaxError|IndentationError|TabError): ", "code")
def python_syntax(job, m):
    path = m[1]
    if "site-packages" in path or path.startswith("/"):
        return None
    return f"{path} ligne {m[2]} n'est pas du Python valide{f' pour Python {job.python}' if job.python else ''} ({m[3]}) : corriger cette ligne, ou demander une version de Python qui connaît cette écriture.", f"python -m py_compile {path}"


def correct(log, step, job="", category="unknown", evidence=""):
    """{"category", "evidence", "text", "command"} from the first rule that recognises the situation, or None.

    `evidence` is empty unless the diagnosis had read nothing in the log: the rule then also names the cause and its line.
    """
    context = Job(log, step, job)
    known = category not in ("unknown", "unavailable") and not (evidence.startswith("Commande en échec") and evidence.endswith("déduite de la commande"))
    if not known:
        context.numbered = context.numbered[-TAIL:]
        context.lines = [line for _, line in context.numbered]
        context.text = "\n".join(context.lines)
    for families, pattern, given, last, function in RULES:
        if (category if known else "unknown") not in families and (known or not given):
            continue
        matches = list(pattern.finditer(context.text)) if last else None
        match = (matches[-1] if matches else None) if last else pattern.search(context.text)
        found = function(context, match) if match else None
        if found:
            place = context.text.count("\n", 0, match.start()) if match[0] else refusal(context.script, context.lines)
            proof = ""
            if not known and place is not None and context.numbered:
                number, line = context.numbered[place]
                proof = f"Ligne {number} · {fragment(line)}"
            return {"category": given if proof else category, "evidence": proof, "text": found[0], "command": found[1]}
    return None
