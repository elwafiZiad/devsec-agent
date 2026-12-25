"""Corrections for the messages of the usual build tools: one row per message, written from real failures.

Every inserted value is captured by a strict pattern (package, version, file, line, rule, test name); the text of the
log is never repeated. A row says what to change first, then the command that applies or checks it on the
person's machine. The agent runs none of them.
"""
import re

PACKAGE = r"@?[A-Za-z0-9][\w.-]*(?:/[\w.-]+)?"
RANGE = r"[\w.^~<>=|*+ -]{1,60}"
STEM = r"(?:[A-Za-z]:)?[\w.@+/\\\[\]()-]*[\w@+\])-]"
FILE = STEM + r"\.\w+"
RUNNER = re.compile(r"^(?:/home/runner/work|/Users/runner/work|[A-Za-z]:[/\\]a)[/\\][^/\\]+[/\\][^/\\]+[/\\]|^\./")
# Header or program that a build misses -> Debian or Ubuntu package.
LIBRARIES = {"openssl": "libssl-dev", "curl": "libcurl4-openssl-dev", "Python.h": "python3-dev", "zlib.h": "zlib1g-dev", "png": "libpng-dev",
             "jpeglib.h": "libjpeg-dev", "ffi.h": "libffi-dev", "sqlite3.h": "libsqlite3-dev", "ncurses.h": "libncurses-dev", "yaml.h": "libyaml-dev",
             "libpq-fe.h": "libpq-dev", "X11": "libx11-dev", "GL": "libgl1-mesa-dev", "alsa": "libasound2-dev", "pulse": "libpulse-dev",
             "boost": "libboost-all-dev", "Eigen": "libeigen3-dev", "gtest": "libgtest-dev", "libudev.h": "libudev-dev", "libusb": "libusb-1.0-0-dev",
             "protoc": "protobuf-compiler", "ninja": "ninja-build", "cmake": "cmake", "clang-format": "clang-format", "xvfb-run": "xvfb",
             "rsync": "rsync", "jq": "jq", "gettext": "gettext", "convert": "imagemagick", "dot": "graphviz"}
SECRET_INPUT = re.compile(r"(?i)token|password|secret|key|username")
SECRETS_NOTE = " Sur une pull request venue d'un fork, GitHub ne transmet aucun secret : limiter alors cette étape à la branche du dépôt."


def short(path):
    """Path inside the repository, without the runner's own folders."""
    return RUNNER.sub("", path).replace("\\", "/")


def node(m):
    major = re.search(r"\d+", m[1])
    return (f"La version de Node.js du job est trop ancienne ou trop récente : il faut {m[1].strip()}. Dans le workflow, donner à "
            f"actions/setup-node une version compatible (node-version: '{major[0] if major else 'lts/*'}').", "node --version")


def java_test(m):
    name, method = m[1], m[2]
    return f"Rejouer {name}.{method} pour lire l'assertion complète, puis corriger le code testé ou la valeur attendue.", f"mvn test -Dtest={name.split('.')[-1]}#{method}"


def library(m):
    name = m[1]
    package = next((package for key, package in LIBRARIES.items() if name.startswith(key)), None)
    if package:
        return (f"Le fichier ou l'outil {name} n'est pas installé sur la machine du job : ajouter une étape "
                f"sudo apt-get update && sudo apt-get install -y {package} avant celle-ci.", f"sudo apt-get install -y {package}")
    return f"{name} n'est pas installé sur la machine du job : ajouter une étape qui l'installe avant celle-ci, ou corriger son nom.", None


def python_version(m):
    version = m[1]
    if version in ("3.1", "3.2") or re.fullmatch(r"3\.[1-6](?:\.\d+)?", version):
        if version == "3.1":
            return ("YAML a lu python-version: 3.10 comme le nombre 3.1 : écrire la version entre guillemets, '3.10', dans le workflow.", None)
        return (f"Python {version} n'est plus fourni pour cette image de machine : retirer cette version du workflow, ou demander "
                "runs-on: ubuntu-20.04 tant que cette image existe.", None)
    return (f"La version {version} demandée à l'action d'installation n'existe pas pour cette machine : choisir une version publiée "
            "(entre guillemets) ou changer runs-on dans le workflow.", None)


def input_missing(m):
    name = m[1]
    text = f"L'entrée {name} de l'action est vide : la donner dans le bloc with: de l'étape"
    if SECRET_INPUT.search(name):
        return text + f", à partir d'un secret créé dans Settings › Secrets and variables › Actions.{SECRETS_NOTE}", None
    return text + ", et vérifier que l'étape qui calcule cette valeur l'a bien produite.", None


def misspelt(m):
    return (f"{short(m[1])}, ligne {m[2]} : remplacer « {m[3]} » par « {m[4]} ». Si le mot est voulu, l'ajouter à ignore-words-list "
            "de codespell.", "codespell -w")


def typescript(m):
    path, line, code, rest = short(m[1]), m[2], m[3], m[4]
    named = re.search(r"'([\w$.@/-]{1,60})'", rest)
    name = named[1] if named else "ce nom"
    close = re.search(r"Did you mean (?:to write )?'([\w$.@/-]{1,60})'", rest)
    if close:
        text = f"remplacer {name} par {close[1]}"
    else:
        text = {"2304": f"{name} n'est pas défini : l'importer ou le déclarer", "2305": f"le module n'exporte pas {name} : corriger l'import ou la version du paquet",
                "2307": f"le fichier ou le paquet {name} est introuvable : corriger le chemin de l'import, ou l'ajouter au dépôt",
                "2339": f"la propriété {name} n'existe pas sur ce type : la déclarer dans le type ou corriger son nom",
                "2345": f"l'argument de type {name} ne convient pas : convertir la valeur ou corriger la signature",
                "2322": f"la valeur de type {name} ne peut pas être affectée ici : corriger la valeur ou le type déclaré",
                "2554": "le nombre d'arguments ne correspond pas à la fonction appelée : ajuster cet appel",
                "6133": f"{name} n'est jamais utilisé : le supprimer", "6192": "les imports de cette ligne sont inutilisés : les supprimer",
                "7006": f"le paramètre {name} n'a pas de type : l'écrire", "18046": f"{name} est de type unknown : vérifier son type avant de l'utiliser",
                }.get(code, f"corriger l'erreur de type TS{code}")
    return f"{path}, ligne {line} : {text}.", "npx tsc --noEmit"


def flake8(m):
    path, line, code, rest = short(m[1]), m[2], m[3], m[4]
    name = re.search(r"[`'\"]([\w.* ]{1,60})[`'\"]", rest)
    name = name[1] if name else "ce nom"
    text = {"F401": f"supprimer l'import inutilisé {name}", "F841": f"supprimer la variable inutilisée {name}", "F821": f"{name} n'est pas défini : l'importer ou corriger son nom",
            "F541": "retirer le f devant cette chaîne sans variable", "E501": "couper la ligne trop longue", "E302": "laisser deux lignes vides avant la définition",
            "E303": "retirer les lignes vides en trop", "E305": "laisser deux lignes vides après la définition", "W291": "supprimer les espaces en fin de ligne",
            "W293": "supprimer les espaces de cette ligne vide", "W292": "ajouter un retour à la ligne en fin de fichier", "W391": "supprimer les lignes vides en fin de fichier",
            "E721": "comparer les types avec isinstance()", "E711": "comparer à None avec is", "E712": "comparer un booléen avec is ou sans comparaison",
            "F811": f"{name} est défini deux fois : supprimer une des définitions"}.get(code, f"corriger ce que la règle {code} signale")
    command = f"python -m pylint --disable=all --enable={code} {path}" if re.fullmatch(r"[CEFRW]\d{4}", code) else \
        f"python -m flake8 --select {code}" if re.fullmatch(r"[CEFW]\d{3}", code) else f"ruff check --select {code} --fix"
    return f"{path}, ligne {line} : {text}.", command


def eslint(m):
    rule = m[2]
    if "/" not in rule and "-" not in rule and rule not in ("semi", "quotes", "indent", "curly", "eqeqeq"):
        return None
    where = f"{short(m[3])}, ligne {m[1]}" if m[3] else f"la ligne {m[1]}"
    return (f"ESLint refuse {where}, au nom de la règle {rule} : corriger cette ligne. La commande corrige seule les règles qui "
            "le permettent et liste les autres avec leur fichier.", "npx eslint . --fix")


def compiled(tool, command):
    def build(m):
        name = re.search(r"[‘'`\"]([\w:.<>*& ]{1,60})[’'`\"]", m[3] if m.re.groups >= 3 and m[3] else "")
        about = f" (il cite {name[1]})" if name else ""
        return f"{short(m[1])}, ligne {m[2]} : corriger l'erreur signalée par {tool}{about}, puis relancer la compilation.", command
    return build


def rustc(m):
    return (f"{short(m[1])}, ligne {m[2]} : corriger l'erreur signalée par le compilateur Rust ou clippy. cargo fix et cargo clippy --fix "
            "corrigent seuls les cas simples.", "cargo clippy --all-targets")


def go_error(m):
    path, line, rest = short(m[1]), m[2], m[3]
    unused = re.search(r"\"([\w./-]+)\" imported and not used|(\w+) declared and not used|declared and not used: (\w+)|undefined: ([\w.]+)", rest)
    if unused and unused[1]:
        text = f"supprimer l'import inutilisé {unused[1]}"
    elif unused and (unused[2] or unused[3]):
        text = f"supprimer ou utiliser la variable {unused[2] or unused[3]}"
    elif unused:
        text = f"{unused[4]} n'est pas défini : l'importer, corriger son nom ou mettre à jour le module qui le fournit"
    else:
        text = "corriger l'erreur signalée par le compilateur ou l'analyseur Go"
    return f"{path}, ligne {line} : {text}.", "go vet ./..."


def published(m):
    version = f"La version {m[1].rstrip('.')}" if m[1] else "Cette version"
    return (f"{version} est déjà publiée, et le registre refuse de la remplacer : augmenter le numéro de version du paquet avant de publier. "
            "Pour ne rien faire quand la version existe déjà, lancer l'étape seulement sur un nouveau tag.", None)


def fixed(text, command=None):
    return lambda m: (text, command)


def formatter(tool, command, more=""):
    return fixed(f"Le code n'est pas au format de {tool} : lancer la commande à la racine du dépôt, relire les changements, puis les committer.{more}", command)


NETWORK = fixed("Le job n'a pas pu joindre un serveur extérieur (panne, limite de débit ou coupure) : relancer le job. Si l'échec revient, mettre "
                "le téléchargement en cache ou ajouter une nouvelle tentative.")
PERMISSIONS = fixed("Le jeton GITHUB_TOKEN du job n'a pas le droit demandé : ajouter au job un bloc permissions: avec le droit utile (contents: write pour "
                    "pousser ou publier une version, pull-requests: write ou issues: write pour commenter, pages: write et id-token: write pour Pages)."
                    " Sur une pull request venue d'un fork, ce jeton reste en lecture seule.")
LOCKFILE = "Le fichier de verrouillage ne correspond plus à la liste des dépendances : lancer la commande, puis committer {} avec le changement."
RULES = {
    "dependency": [
        (rf"code ERESOLVE.* · peer ({PACKAGE})@\"({RANGE})\" from ({PACKAGE})@([\w.-]+)", lambda m: (
            f"{m[3]} {m[4]} exige {m[1]} {m[2].strip()}, mais le projet demande une autre version : mettre {m[1]} à une version compatible dans package.json, ou choisir "
            f"une version de {m[3]} qui accepte l'actuelle, puis committer package-lock.json. Pour débloquer le job sans changer de version : --legacy-peer-deps.",
            "npm install --legacy-peer-deps")),
        (r"code ERESOLVE|unable to resolve dependency tree", fixed(
            "Deux paquets npm exigent des versions incompatibles d'une même dépendance : aligner leurs versions dans package.json. Pour débloquer le job sans "
            "changer de version : --legacy-peer-deps.", "npm install --legacy-peer-deps")),
        (r"code EUSAGE|npm ci` can only install", fixed(LOCKFILE.format("package-lock.json"), "npm install --package-lock-only")),
        (rf"No matching version found for ({PACKAGE})@({RANGE}?)\.?(?: · |$)", lambda m: (
            f"La version {m[2]} de {m[1]} n'existe pas sur npm : choisir une version publiée dans package.json, puis committer package-lock.json.", f"npm view {m[1]} versions")),
        (rf"code EBADENGINE.* · Required: \{{\"node\":\"({RANGE})\"", node),
        (rf"The engine \"node\" is incompatible with this module\. Expected version \"({RANGE})\"", node),
        (rf"code E404.*'({PACKAGE})@({RANGE})' is not in", lambda m: (
            f"Le paquet {m[1]} est introuvable sur le registre npm : corriger son nom ou sa version dans package.json, ou donner un jeton d'accès s'il est privé.", f"npm view {m[1]}")),
        (r"0308010C|ERR_OSSL_EVP_UNSUPPORTED", fixed(
            "Cet outil de construction (souvent webpack 4) ne marche pas avec le chiffrement de Node.js 17 et plus : mettre l'outil à jour, demander node-version: '16', "
            "ou définir NODE_OPTIONS: --openssl-legacy-provider dans l'étape.", "NODE_OPTIONS=--openssl-legacy-provider npm run build")),
        (r"Your lockfile needs to be updated|lockfile would have been (?:modified|created)|YN0028", fixed(LOCKFILE.format("yarn.lock"), "yarn install")),
        (r"ERR_PNPM_OUTDATED_LOCKFILE|Cannot install with \"frozen-lockfile\"", fixed(LOCKFILE.format("pnpm-lock.yaml"), "pnpm install --no-frozen-lockfile")),
        (r"No pnpm version is specified", fixed("Aucune version de pnpm n'est indiquée : ajouter version: dans le bloc with: de pnpm/action-setup, ou le champ packageManager dans package.json.")),
        (r"Multiple versions of pnpm specified", fixed("La version de pnpm est donnée deux fois : retirer version: de pnpm/action-setup, ou packageManager de package.json.")),
        (rf"Cannot find (?:module|package) '({PACKAGE})(?:/[\w./-]*)?'|Can't resolve '({PACKAGE})(?:/[\w./-]*)?'|failed to resolve import \"({PACKAGE})", lambda m: (
            f"Le paquet {m[1] or m[2] or m[3]} est utilisé sans être installé : l'ajouter à package.json, puis committer le fichier de verrouillage.", f"npm install --save-dev {m[1] or m[2] or m[3]}")),
        (rf"Cannot find type definition file for '({PACKAGE})'|declaration file for module '({PACKAGE})'", lambda m: (
            f"Les types de {m[1] or m[2]} manquent : ajouter @types/{(m[1] or m[2]).lstrip('@').replace('/', '__')} aux dépendances de développement.",
            f"npm install --save-dev @types/{(m[1] or m[2]).lstrip('@').replace('/', '__')}")),
        (r"LOCKFILE_CONFIG_MISMATCH", fixed("Les réglages de pnpm ne correspondent plus à pnpm-lock.yaml : lancer la commande avec la version de pnpm du job, puis committer ce fichier.", "pnpm install --no-frozen-lockfile")),
        (r"minimum Node\.js version of v?([\d.]+)", node),
        (r"requires (?:r|R)uby version ([>=~ \d.]{1,20})", lambda m: (f"Le paquet demande Ruby {m[1].strip(' ,.')} : mettre à jour ruby-version dans ruby/setup-ruby, ou choisir une version plus ancienne du paquet.", "ruby --version")),
        (r"requires php[\w-]* ([\^~>=<|. \d*]{1,30})", lambda m: (f"Le paquet demande PHP {m[1].strip()} : changer php-version dans shivammathur/setup-php, ou choisir une version compatible du paquet.", "composer why-not php")),
        (r"using Swift tools version ([\d.]+) but the installed version is ([\d.]+)", lambda m: (
            f"Le paquet demande Swift {m[1]}, le job a Swift {m[2]} : choisir une version de Xcode plus récente (runs-on ou xcode-select).", "swift --version")),
        (r"manifest for ([\w./-]+(?::[\w.-]+)?) not found", lambda m: (f"L'image {m[1]} n'existe pas sur le registre : donner un tag publié.", f"docker pull {m[1]}")),
        (r"Some specified paths were not resolved|Dependencies lock file is not found|no file in .+ matched to", fixed(
            "L'action cherche un fichier de verrouillage pour le cache et ne le trouve pas : donner son chemin dans cache-dependency-path, committer ce fichier, ou retirer cache:.", "git ls-files '*lock*' '*requirements*.txt' go.sum")),
        (r"You must install or update \.NET|compatible \.NET (?:Core )?SDK|NETSDK1045", fixed("La version de .NET demandée par le projet n'est pas installée dans le job : l'ajouter à dotnet-version dans actions/setup-dotnet.", "dotnet --list-sdks")),
        (r"gyp ERR!", fixed("Un paquet npm compile du code C++ avec node-gyp et n'y arrive pas : vérifier que Python 3 et un compilateur sont installés, ou choisir une version de Node.js "
                            "pour laquelle le paquet publie un binaire.", "npm rebuild")),
        (r"go: updates to go\.(?:mod|sum) needed|missing go\.sum entry|no required module provides package|updates to go\.sum", fixed(
            "go.mod ou go.sum n'est pas à jour : lancer la commande, puis committer ces deux fichiers.", "go mod tidy")),
        (r"errors parsing go\.mod|invalid go version|requires go >= ?|module requires Go|not in (?:GOROOT|std)", fixed(
            "La version de Go du job est plus ancienne que celle demandée par go.mod : donner à actions/setup-go l'option go-version-file: go.mod.", "go version")),
        (r"requires rustc|requires rustc [\d.]+|rustc [\d.]+ is not supported", fixed(
            "Une dépendance demande un compilateur Rust plus récent que celui du job : mettre à jour la version de Rust du workflow, ou fixer une version plus ancienne de cette dépendance dans Cargo.lock.", "cargo update")),
        (r"the lock file .+ needs to be updated", fixed(LOCKFILE.format("Cargo.lock"), "cargo update --workspace")),
        (r"poetry\.lock|pyproject\.toml changed significantly", fixed(LOCKFILE.format("poetry.lock"), "poetry lock")),
        (r"[Pp]ipfile\.lock", fixed(LOCKFILE.format("Pipfile.lock"), "pipenv lock")),
        (r"invalid (?:source|target) release: ([\d.]+)|release version ([\d.]+) not supported", lambda m: (
            f"Le projet demande Java {m[1] or m[2]}, plus récent que le Java du job : donner java-version: '{m[1] or m[2]}' à actions/setup-java.", "java -version")),
        (r"Unsupported class file major version (\d+)", lambda m: (
            f"L'outil de construction ne sait pas lire le code de Java {int(m[1]) - 44} : utiliser un Java plus ancien dans actions/setup-java, ou mettre Gradle ou le plugin à jour.", "java -version")),
        (r"compiled by a more recent version of the Java|UnsupportedClassVersionError|class file has wrong version", fixed(
            "Une dépendance est compilée pour un Java plus récent que celui du job : augmenter java-version dans actions/setup-java, ou choisir une version plus ancienne de cette dépendance.", "java -version")),
        (r"'dependencies\.dependency\.version' for ([\w.:-]+) is missing", lambda m: (f"La dépendance {m[1]} n'a pas de version dans pom.xml : ajouter sa balise <version>.", "mvn validate")),
        (r"(?:Could not find|Could not resolve|not found:|Failure to find) (?:artifact )?([\w.-]+[:#][\w.-]+[:;][\w.:-]+)", lambda m: (
            f"L'artefact {m[1].rstrip('.:')} est introuvable dans les dépôts déclarés : corriger sa version, ou ajouter le dépôt qui le publie.", None)),
        (r"(?:[Vv]ersion|The version) '?([\d.]+)'? with (?:arch\w*|architecture) '?\S+'? (?:was )?not found", python_version),
        (r"requires a different Python: ([\d.]+) not in '([^']{1,40})'", lambda m: (
            f"Le paquet demande Python {m[2]}, le job utilise {m[1]} : changer python-version dans actions/setup-python, ou choisir une version plus ancienne du paquet.", "python --version")),
        (r"No module named '?(setuptools|pkg_resources|distutils)", fixed(
            "Python 3.12 n'installe plus setuptools par défaut : l'ajouter aux dépendances installées par le job, ou demander python-version: '3.11'.", "python -m pip install setuptools")),
        (r"No module named '?(?:UserDict|ConfigParser|Queue|StringIO|cStringIO|urllib2|httplib|cPickle|Tkinter|commands)\b", fixed(
            "Ce module n'existe qu'en Python 2 : corriger l'import pour Python 3, ou mettre à jour le paquet qui l'utilise.")),
        (r"No module named '?(\w+)\.([\w.]+)", lambda m: (
            f"{m[1]} est installé, mais sa version ne contient pas {m[1]}.{m[2]} : corriger l'import, ou choisir une version de {m[1]} qui fournit ce module.", f"python -m pip show {m[1]}")),
        (r"No module named '?([\w]+)", lambda m: (f"Le module {m[1]} n'est pas installé dans le job : ajouter le paquet qui le fournit aux dépendances du projet.", f"python -m pip install {m[1]}")),
        (r"E: Unable to locate package ([\w.+-]+)", lambda m: (
            f"Le paquet {m[1]} est introuvable : lancer apt-get update avant l'installation, puis vérifier que ce paquet existe pour la version d'Ubuntu ou de Debian utilisée.", f"apt-cache policy {m[1]}")),
        (r"does not have a Release file|The repository .+ is not signed", fixed(
            "Cette version de la distribution n'est plus servie par ses dépôts : passer à une version encore maintenue (runs-on ou ligne FROM).")),
        (r"Failed to fetch|have unmet dependencies|held broken packages", fixed("L'installation des paquets du système a échoué : lancer apt-get update juste avant apt-get install, et retirer les versions figées.", "sudo apt-get update")),
        (r"fatal error: '?([\w./+-]+\.h(?:pp)?)", library),
        (r"Could NOT find (\w+)", library),
        (r"(?:^|[ :·])([\w.+-]{1,40}): (?:command )?not found|exec: \"([\w.+-]{1,40})\": executable file not found|spawn ([\w.+-]{1,40}) ENOENT|Unable to locate executable file: ([\w.+-]{1,40})",
         lambda m: library([None, next(g for g in m.groups() if g)])),
        (r"cannot load such file -- ([\w/-]+)", lambda m: (f"La bibliothèque Ruby {m[1].split('/')[0]} manque : l'ajouter au Gemfile, puis committer Gemfile.lock.", f"bundle add {m[1].split('/')[0]}")),
        (r"lock file is not up to date|does not contain a compatible set|Your requirements could not be resolved", fixed(
            "composer.lock ne convient pas à cette version de PHP ou à composer.json : le régénérer avec la version de PHP du job, puis le committer.", "composer update --lock")),
        (r"Version solving failed|version solving failed|Because .+ depends on", fixed("Les versions demandées sont incompatibles entre elles : élargir ou aligner les contraintes citées, puis régénérer le fichier de verrouillage.")),
        (r"(?i)rate limit|too ?many ?requests|timed? ?out|ESOCKETTIMEDOUT|ECONNRESET|ETIMEDOUT|resolve host|name resolution|no such host|503 Service|502 Bad|504 Gateway|unexpected end of file|connection refused|TLS handshake", NETWORK),
    ],
    "code": [
        (rf"({FILE}):(\d+): (\S+) ==> ([\w', -]+)", misspelt),
        (r"would (?:be )?reformat|BLK\d{3}", formatter("black (ou de ruff format)", "black .", " Utiliser la même version de black que le job.")),
        (r"[Ff]orgot to run Prettier|Code style issues|\[warn\] ", formatter("Prettier", "npx prettier --write .")),
        (r"Imports are incorrectly sorted", formatter("isort", "isort .")),
        (r"Diff in \S+", formatter("rustfmt", "cargo fmt --all")),
        (r"ktlint", formatter("ktlint", "./gradlew ktlintFormat")),
        (r"spotless|following files had format violations", formatter("Spotless", "./gradlew spotlessApply", " Avec Maven : mvn spotless:apply.")),
        (r"clang-?format", formatter("clang-format", "git ls-files '*.c' '*.cc' '*.cpp' '*.h' '*.hpp' | xargs clang-format -i", " Utiliser la même version de clang-format que le job.")),
        (r"mix format", formatter("mix format", "mix format")),
        (r"error WHITESPACE|error IMPORTS|error ENDOFLINE", formatter("dotnet format", "dotnet format")),
        (r"gofmt|gofumpt|goimports|\(gci\)", formatter("gofmt", "gofmt -w .")),
        (r"FOUND \d+ ERRORS? AFFECTING|phpcs", formatter("PHP_CodeSniffer", "vendor/bin/phpcbf")),
        (r"php-cs-fixer|files? that can be fixed", formatter("PHP CS Fixer", "vendor/bin/php-cs-fixer fix")),
        (r"style issues\b|\bpint\b", formatter("Pint", "vendor/bin/pint")),
        (r"files were modified by this hook|hook id: ([\w-]+)|\.{3,}Failed", fixed(
            "Un contrôle pre-commit a modifié ou refusé des fichiers : lancer la commande jusqu'à ce que tout passe, puis committer les fichiers modifiés.", "pre-commit run --all-files")),
        (r"\[Correctable\]|offenses?\b|: [CWEF]: ", fixed("RuboCop refuse le style du code : la commande corrige seule les règles qui le permettent et liste les autres.", "bundle exec rubocop -a")),
        (r"Done linting! Found", fixed("SwiftLint refuse le style du code : la commande corrige seule une partie des règles et liste les autres.", "swiftlint --fix && swiftlint --strict")),
        (rf"({FILE})[(:](\d+)[,:]\d+\)?(?::| -)? *error TS(\d+): (.*)", typescript),
        (rf"({FILE}):(\d+):\d+: ([A-Z]{{1,4}}\d{{2,4}}):? (.*)", flake8),
        (rf"({FILE}):(\d+): ([A-Z]{{1,4}}\d{{2,4}}):? (.*)", flake8),
        (rf"-+> ({FILE}):(\d+)", rustc),
        (rf"· (\d+):\d+ +(?:error|Error:?) [^·]*?([@\w/-]+)(?: · ({FILE}))?$", eslint),
        (r"Missing script: \"?([\w:.-]+)", lambda m: (
            f"Le workflow lance le script npm {m[1]}, absent de package.json : l'ajouter dans scripts, ou corriger son nom dans le workflow.", "npm run")),
        (rf"({STEM}\.go):(\d+):\d+:? (.*)", go_error),
        (rf"({STEM}\.pyi?):(\d+)(?::\d+)?: error: ?(.*)", compiled("mypy", "mypy .")),
        (rf"({STEM}\.(?:java|kt|kts|scala|groovy)):\[?(\d+)[,:\]]?(.*)", compiled("le compilateur ou l'analyseur Java", None)),
        (rf"({STEM}\.(?:cs|fs|vb))\((\d+),\d+\): (.*)", compiled("le compilateur .NET", "dotnet build")),
        (rf"({STEM}\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx|m|mm|cu))[:(](\d+)(?:[:,]\d+)?\)?: ?(.*)", compiled("le compilateur C ou C++", None)),
        (rf"({STEM}\.swift):(\d+)(?::\d+)?: (.*)", compiled("le compilateur Swift", "swift build")),
        (r"undefined reference to [`'\"]([\w:]+)|Undefined symbols? for|unresolved external symbol ([\w:]+)", lambda m: (
            f"L'édition de liens ne trouve pas {m[1] or m[2] or 'un symbole'} : ajouter la bibliothèque ou le fichier source qui le définit, ou définir cette fonction.", None)),
        (r"No rule to make target ['`]?([\w./-]+)", lambda m: (f"make ne connaît pas la cible {m[1]} : corriger son nom dans le workflow, ou l'ajouter au Makefile.", f"make -n {m[1]}")),
        (r"cannot find -l([\w.+-]+)", lambda m: (f"L'éditeur de liens ne trouve pas la bibliothèque {m[1]} : installer son paquet de développement avant la compilation.", None)),
        (r"MSB1003", fixed("dotnet est lancé dans un dossier sans projet ni solution : donner le chemin du fichier .sln ou .csproj dans la commande.", "git ls-files '*.sln' '*.csproj'")),
        (r"\((?:errcheck|govet|staticcheck|unused|gosimple|revive|gocritic|gosec|lll|misspell|ineffassign|stylecheck|typecheck|whitespace|unparam|unconvert|goimports|gofmt|nilnil|nolintlint)\)", fixed(
            "golangci-lint refuse le code : la commande corrige seule une partie des règles et liste les autres avec leur fichier.", "golangci-lint run --fix")),
        (r"not up[- ]to[- ]date", fixed("Un fichier généré n'est pas à jour : relancer le script de génération cité par le job, puis committer le résultat.", "git status --short")),
        (r"golangci", fixed("golangci-lint refuse le code : la commande corrige seule une partie des règles et liste les autres avec leur fichier.", "golangci-lint run --fix")),
        (r"MD\d{3}", fixed("Un fichier Markdown ne respecte pas les règles de style : la commande corrige seule une partie des règles.", "npx markdownlint-cli2 --fix '**/*.md'")),
        (r"cspell|Unknown word \(", fixed("Un mot est inconnu du correcteur : corriger la faute, ou ajouter le mot à la liste de cspell.json.", "npx cspell .")),
    ],
    "configuration": [
        (r"(?:Input|input) required and not supplied: ([\w.-]+)|· ([\w-]+) input required", lambda m: input_missing([None, m[1] or m[2]])),
        (r"Username and password required|Password required", fixed(
            f"L'action de connexion a reçu un identifiant ou un mot de passe vide : créer les secrets correspondants dans Settings › Secrets and variables › Actions et les passer dans with:.{SECRETS_NOTE}")),
        (r"not permitted to create or approve pull requests", fixed("Autoriser les workflows à créer des pull requests : Settings › Actions › General › Allow GitHub Actions to create and approve pull requests.")),
        (r"without `?workflows?`? permission|create or update workflow", fixed("Le jeton ne peut pas modifier un fichier de .github/workflows : utiliser un jeton personnel ou une application GitHub ayant le droit workflows.")),
        (r"Resource not accessible|Write access to repository not granted|Permission to \S+ denied|requested URL returned error: 403|ACTIONS_ID_TOKEN_REQUEST_URL", PERMISSIONS),
        (r"Author identity unknown|empty ident name|tell me who you are", fixed(
            "git ne sait pas qui signe le commit : avant git commit, ajouter à l'étape git config user.name \"github-actions[bot]\" et git config user.email "
            "\"41898282+github-actions[bot]@users.noreply.github.com\".")),
        (r"No subscriptions found|Az CLI Login failed", fixed(f"La connexion à Azure n'a trouvé aucun abonnement : vérifier le secret passé à azure/login et le rôle donné à cette identité.{SECRETS_NOTE}")),
        (r"Bad credentials", fixed("GitHub refuse le jeton : il est expiré, révoqué ou mal recopié. En créer un nouveau et remplacer le secret dans Settings › Secrets and variables › Actions.")),
        (r"ENEEDAUTH", fixed("npm publie sans être connecté : donner registry-url à actions/setup-node et passer NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }} dans env: de l'étape.", "npm whoami")),
        (r"sonar\.\w+= is invalid|SONAR_TOKEN", fixed(f"Le jeton SonarCloud est vide : créer le secret SONAR_TOKEN et le passer à l'étape.{SECRETS_NOTE}")),
        (r"Unable to process file command", fixed("Une valeur de plusieurs lignes est écrite telle quelle dans $GITHUB_ENV ou $GITHUB_OUTPUT : utiliser la forme NOM<<FIN, puis la valeur, puis FIN sur sa propre ligne.")),
        (r"template is not valid|Unrecognized named-value|bad substitution", fixed("Une expression du workflow est mal écrite : vérifier la ligne citée, notamment les ${{ }} et le nom des contextes.", "actionlint")),
        (r"Permission denied \(publickey|Host key verification failed", fixed("Le serveur refuse la clé SSH du job : ajouter la clé privée en secret, la charger avant la connexion et enregistrer l'empreinte du serveur dans known_hosts.")),
        (r"(?i)terminal prompts disabled|could not read Username", fixed("git demande un mot de passe : donner un jeton ayant accès à ce dépôt dans l'entrée token: de l'action, ou rendre l'adresse du dépôt correcte.")),
        (r"(?i)environment variable '?\"?([A-Z][A-Z0-9_]{2,60})'?\"? (?:is |was )?(?:not|un)|([A-Z][A-Z0-9_]{2,60}) (?:environment variable|env var) (?:is |was )?(?:not|un|required|missing)", lambda m: (
            f"La variable {(m[1] or m[2]).upper()} n'est pas définie dans le job : l'ajouter au bloc env: de l'étape, à partir d'un secret si elle est confidentielle.", f"git grep -n {(m[1] or m[2]).upper()}")),
        (r"(?i)\b(?:401|403)\b|unauthorized|forbidden|denied|token|authenti|credential", fixed(
            f"Le service refuse l'identité du job : vérifier que le secret utilisé existe, n'est pas expiré et donne le droit demandé.{SECRETS_NOTE}")),
    ],
    "deployment": [
        (r"previously published versions?: ([\w.+-]+)", published),
        (r"cannot publish over|previously published version|EPUBLISHCONFLICT|File already exists|version already exists|is already uploaded|already been (?:published|pushed|uploaded)|Repushing|409 Conflict", lambda m: published([None, None])),
        (r"already_exists|tag '?([\w./-]*)'? already exists", fixed("Cette version ou ce tag existe déjà : augmenter le numéro de version, ou ne lancer l'étape que sur un nouveau tag.", "git tag --list")),
        (r"[Pp]ull request already exists", fixed("Une pull request existe déjà pour cette branche : la mettre à jour ou la fermer, ou ne pas échouer dans ce cas (continue-on-error).", None)),
        (r"requires a tag|no release was found|not available as tags|Release skipped", fixed(
            "Cette étape de publication tourne sans tag : la limiter aux tags avec if: startsWith(github.ref, 'refs/tags/'), ou donner tag_name.", "git describe --tags")),
        (r"\[(?:remote )?rejected\].*fetch first|\[rejected\]|Updates were rejected|failed to push some refs", fixed(
            "La branche distante a avancé pendant le job : faire git pull --rebase juste avant git push, et empêcher deux exécutions en même temps avec concurrency:.", "git pull --rebase")),
        (r"not currently on a branch|GIT_UNKNOWN_BRANCH|src refspec", fixed(
            "Le job travaille sur un commit détaché, pas sur une branche : donner ref: ${{ github.head_ref || github.ref_name }} à actions/checkout, ou pousser avec git push origin HEAD:<branche>.", "git status")),
        (r"dirty state|GIT_UNCLEAN|Git working directory not clean", fixed("Des fichiers ont changé ou ont été créés avant la publication : les ajouter à .gitignore ou les committer.", "git status --porcelain")),
        (r"was not made against commit|EGITNOPERMISSION|ENOTINHISTORY", fixed("Le tag ne pointe pas sur le commit construit : recréer le tag sur ce commit, et utiliser fetch-depth: 0 dans actions/checkout.", "git log -1 --decorate")),
        (r"yaml: unmarshal errors", fixed("Le fichier .goreleaser.yml contient un champ que cette version de GoReleaser ne connaît pas : le corriger, ou fixer la version de GoReleaser dans l'action.", "goreleaser check")),
        (r"must specify exactly one of", fixed(f"L'authentification Google n'a reçu ni workload_identity_provider ni credentials_json : le secret correspondant est vide ou absent.{SECRETS_NOTE}")),
        (r"Pages deployment failed|Get Pages site failed|No uploaded artifact|Timeout reached, aborting", fixed(
            "Le déploiement Pages a échoué : vérifier Settings › Pages › Source : GitHub Actions, le bloc permissions: pages: write et id-token: write, puis relancer le job.")),
        (r"InvalidDistribution|Metadata is missing", fixed("Le paquet construit n'est pas lisible par twine : mettre à jour build, twine et pkginfo, puis reconstruire.", "python -m twine check dist/*")),
        (r"error running the uploader|Error uploading to", fixed("L'envoi du rapport de couverture a échoué : créer le secret CODECOV_TOKEN et le passer à l'action, ou mettre fail_ci_if_error: false.")),
        (r"(?i)code E403|\b(?:401|403)\b|denied|unauthorized", fixed(f"Le registre refuse la publication : vérifier que le jeton existe, n'est pas expiré et a le droit d'écrire sur ce paquet.{SECRETS_NOTE}")),
        (r"(?i)connect to host|connection (?:timed out|refused)|dial tcp|i/o timeout|ssh: ", fixed("Le job ne peut pas joindre le serveur de déploiement : vérifier l'adresse, le port et le pare-feu, puis relancer.")),
        (r"(?i)timed? ?out|rate limit|unexpected EOF|EOF$|50[234]", NETWORK),
    ],
    "test": [
        (r"--- FAIL: (Test[\w/]+)", lambda m: (f"Rejouer le test Go {m[1]}, puis corriger le code testé ou la valeur attendue.", f"go test -run '^{m[1].split('/')[0]}$' ./...")),
        (rf"\bFAIL (?:\S+ )?({STEM}\.(?:[cm]?[jt]sx?|vue))\b", lambda m: (f"Rejouer {short(m[1])}, puis corriger le code testé ou la valeur attendue.", f"npx jest {short(m[1])}")),
        (rf"❯ ({STEM}\.(?:[cm]?[jt]sx?|vue))\b", lambda m: (f"Rejouer {short(m[1])}, puis corriger le code testé ou la valeur attendue.", f"npx vitest run {short(m[1])}")),
        (r"test ([\w:]+) \.\.\. FAILED", lambda m: (f"Rejouer le test Rust {m[1]}, puis corriger le code testé ou la valeur attendue.", f"cargo test {m[1]}")),
        (r"([A-Za-z_][\w.$]*)[.:]([A-Za-z_]\w*)(?::\d+)? .*<<< (?:FAILURE|ERROR)!|\[ERROR\] ([A-Za-z_][\w.$]*)[.:]([A-Za-z_]\w*)(?::\d+)", lambda m: java_test([None, m[1] or m[3], m[2] or m[4]])),
        (r"([\w.$]+) > ([\w]+)(?:\(\))? FAILED", lambda m: (f"Rejouer {m[1]}.{m[2]}, puis corriger le code testé ou la valeur attendue.", f"./gradlew test --tests '*{m[1].split('.')[-1]}.{m[2]}'")),
        (r"· (?:\[xUnit\S* [\d:.]+\] +|Failed )([\w.]+)", lambda m: (f"Rejouer {m[1]}, puis corriger le code testé ou la valeur attendue.", f"dotnet test --filter \"FullyQualifiedName~{m[1]}\"")),
        (r"rspec \./([\w/.-]+):(\d+)", lambda m: (f"Rejouer {m[1]}, ligne {m[2]}, puis corriger le code testé ou la valeur attendue.", f"bundle exec rspec {m[1]}:{m[2]}")),
        (r"(?:FAIL|ERROR): (test\w+) \(([\w.]+)\)", lambda m: (f"Rejouer {m[1]} ({m[2]}), puis corriger le code testé ou la valeur attendue.", f"python -m unittest -k {m[1]}")),
        (r"· (?:\d+\) )?\[\w+\] › ([\w./-]+):(\d+)", lambda m: (f"Rejouer le test Playwright de {m[1]}, ligne {m[2]}, puis corriger la page ou le test ; la trace du rapport montre l'étape en échec.", f"npx playwright test {m[1]}:{m[2]}")),
        (r"✖ \d+ of \d+ failed", fixed("Des tests Cypress échouent : ouvrir les captures d'écran du job, puis rejouer les fichiers marqués ✖ dans le tableau final.", "npx cypress run")),
        (r"· ([\w.$]+) > [^·]{1,150} FAILED", lambda m: (f"Rejouer {m[1]}, puis corriger le code testé ou la valeur attendue.", f"./gradlew test --tests '*{m[1].split('.')[-1]}'")),
        (r"FAILED \((?:errors|failures)", fixed("Des tests unittest échouent : la commande les rejoue et montre leur trace, puis corriger le code testé ou la valeur attendue.", "python -m unittest")),
        (r"snapshots? (?:failed|obsolete)", fixed("Un résultat enregistré (snapshot) ne correspond plus : si le nouveau résultat est voulu, le mettre à jour et le committer.", "npx jest -u")),
        (r"(?i)coverage|threshold", fixed("La couverture des tests est sous le seuil exigé : ajouter un test pour le code non couvert signalé par le rapport.")),
        (r"\d+ - ([\w./:-]+) \((?:Failed|SEGFAULT|Timeout)", lambda m: (f"Rejouer {m[1]}, puis corriger le code testé ou la valeur attendue.", f"ctest --output-on-failure -R '^{m[1]}$'")),
    ],
    "build": [
        (r"repository name must be lowercase|must be lowercase", fixed("Le nom de l'image contient des majuscules, refusées par Docker : l'écrire en minuscules dans tags:.", None)),
        (r"invalid tag|invalid reference format|tag is needed|tags? (?:are )?required", fixed("Le nom de l'image est vide ou mal formé : corriger tags: (sans / ni : dans la partie tag), par exemple avec docker/metadata-action.", None)),
        (r"open ([\w./-]*Dockerfile[\w.-]*): no such file", lambda m: (f"{m[1]} n'existe pas dans le dépôt : corriger file: ou l'option -f, ou ajouter ce fichier.", None)),
        (r"cannot be exported|unable to prepare context", fixed("Docker ne trouve pas le dossier à construire : corriger context: dans l'étape, ou le chemin donné à docker build.", None)),
    ],
}
RULES = {category: [(re.compile(pattern), advice) for pattern, advice in rows] for category, rows in RULES.items()}


def advise(category, evidence):
    """(text, command) of the first row whose message is in the evidence, or None."""
    for pattern, advice in RULES.get(category, ()):
        match = pattern.search(evidence)
        found = advice(match) if match else None
        if found:
            return found
    if category == "build":
        # The cause is often a package or a compiler message printed inside the image.
        for inner in ("dependency", "code"):
            found = advise(inner, evidence)
            if found:
                return f"Pendant la construction de l'image : {found[0][0].lower()}{found[0][1:]}", "docker build ."
    return None
