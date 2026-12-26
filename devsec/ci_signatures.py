"""Error messages of the usual build tools, learnt from real GitHub Actions failures (GHALogs, see evaluation/reel/RESULTATS.md).

One entry = (kind, category, rank, pattern). `cause` names what went wrong, `summary` only says that the step failed on this
kind of work (« Tests: 1 failed »). The reader keeps the category of the last message before the failure, then shows the first
line of that category that names the cause. When nothing explicit is found, the diagnosis stays « indéterminée ».
"""
import re
from collections import namedtuple

from .ci_text import clean

Signature = namedtuple("Signature", "kind category rank pattern")
CAUSE, SUMMARY = 2, 1
KEPT_LINES = 8000  # End of the step: the failure is there, and a step can print hundreds of thousands of lines.
SRC = r"[\w@.+/\\:~()\[\]-]+"


def group(category, rank, **patterns):
    return [Signature(kind.replace("_", "-"), category, rank, re.compile(pattern)) for kind, pattern in patterns.items()]


LOCAL_PATH = r"(?:\.{1,2}[/\\]|/|[A-Z]:\\|~/|@/|src/)"
SIGNATURES = [
    # --- Compiler and linter messages that name a file and a line come first: their text can contain any word.
    *group("dependency", CAUSE,
           module=r"\.go:\d+:\d+: .*(?:Get <ref>|Get \"?https?:|dial tcp|no required module|cannot find package|cannot find module)",
           typings=r"error TS(?:2307|7016|2688): .*(?:module|definition file for) '(?!\.|/|@/|~|src/)[\w@][^']*'(?!.*'\.)|error (?:NU|NETSDK)\d{4}|\bNU\d{4}: "),
    *group("code", CAUSE,
           located=r"(?:^|[\s/\\>])[\w.@+-]+\.(?:[cm]?[jt]sx?|vue|svelte|py|pyi|c|cc|cpp|cxx|h|hh|hpp|m|mm|cu|java|kt|kts|scala|groovy|go|rs|swift|cs|fs|vb|razor|php|rb|hs|dart|ex|exs|sol|odin|zig|d|v|sv|jl|ml|proto)(?::|\(|:\[|:line )\d+(?:[:,.]\d+)*(?:\)|\])?(?::| -)? *(?!warning)(?:\w+ )?(?:fatal |syntax |internal compiler )?(?:[Ee]rror\b|[EFWCRDNSB]\d{3,4}\b)|^e: |error TS\d+: "),
    *group("deployment", CAUSE, registry=r"(?i)cannot publish over|previously published version"),
    # --- Rights, secrets and settings: explicit messages, before the tools that wrap them.
    *group("configuration", CAUSE,
           env=r"(?i)(?:missing|required|undefined|unset) (?:required )?env(?:ironment)?[ _]var(?:iable)?s?\b|\benv(?:ironment)?[ _]var(?:iable)?s? [`'\"]?[\w.-]+[`'\"]? (?:is |was |must be |are )?(?:not |un)?(?:set|defined|found|required|missing|provided)",
           identity=r"Author identity unknown|empty ident name|Please tell me who you are",
           unbound=r"[A-Za-z_]\w*: (?:unbound variable|parameter (?:null or )?not set)",
           input=r"(?i)Input required and not supplied: [\w.-]+|^[\w-]+ input (?:is )?required|^(?:Error: )?(?:Parameter|Input|Argument) [`'\"]?[\w.-]+[`'\"]? (?:is required|required|must be (?:set|provided)|cannot be empty)|^one of [\w`', -]+ (?:is|must be) (?:required|provided|set)",
           credentials=r"(?i)\bBad credentials\b|Username and password required|Password required|Credentials could not be loaded|could not (?:load|find|read) (?:the )?(?:default )?(?:credentials|Username)|Unable to locate credentials|No (?:valid )?credential|No subscriptions found|Az CLI Login failed|authentication (?:is )?required|requires authentication|Not authenticated|not logged in|ENEEDAUTH|must be logged in|No authentication properties provided|terminal prompts disabled",
           secret=r"(?i)\b(?:[\w-]*(?:token|secret|password|passphrase|api[ _-]?key|access[ _-]?key|private[ _-]?key|credentials?|keystore|service account|webhook(?:[ _]url)?))\b[`'\"]?(?: \S+){0,3}? (?:is |was |are |were )?(?:not (?:set|found|provided|supplied|defined|specified|configured|valid)|missing|required|empty|undefined|invalid|expired|must be (?:set|provided|supplied|specified)|needs to be)\b|\b(?:missing|no|invalid|empty|undefined|supply a|provide a|specify a|need a|expired)(?: \S+){0,2} (?:token|secret|password|passphrase|api[ _-]?key|access[ _-]?key|private[ _-]?key|credentials?|keystore)\b",
           rights=r"(?i)Resource not accessible by (?:integration|personal access token)|refusing to allow (?:a|an) .+ to create or update workflow|GitHub Actions is not permitted to|Permission to \S+ denied to|Write access to repository not granted|Permission denied \((?:publickey|password)|unable to read askpass|Host key verification failed|(?:does not|doesn't) have (?:the )?(?:necessary |required |sufficient )?(?:permission|access)|insufficient[ _](?:permission|scope|authentication)|not authorized to perform|AccessDenied|Access Denied|AuthorizationFailed|You do not have permission|permission[s]? (?:is|are) (?:required|missing)|Unable to get ACTIONS_ID_TOKEN_REQUEST_URL|requested access to the resource is denied",
           refused=r"(?i)\bdenied: \w+|\b(?:HTTP(?:/[\d.]+)?|status(?: code)?|code|response|error)[: (]*(?:401|403)\b|\b(?:401|403)\b[^\w]{0,3}(?:Unauthorized|Forbidden|Not Authorized|Client Error)|^(?:error: )?(?:unauthorized|denied|forbidden)\b: ",
           sonar=r"analysis property sonar\.\w+= is invalid",
           workflow=r"Unable to process file command|Invalid (?:workflow file|format '|value\. Matching delimiter)|: bad substitution|Unrecognized named-value|The template is not valid"),
    # --- Delivery.
    *group("deployment", CAUSE,
           registry=r"(?i)There was an error running the uploader|Error uploading to|npm (?:ERR!|error) code (?:E403|E401|ENEEDAUTH|EPUBLISHCONFLICT|EOTP|EPRIVATE)\b|cannot publish over (?:the )?(?:previously published|existing)|HTTPError: \d{3} .*(?:upload|pypi|<ref>)|(?-i:File already exists)|is already uploaded|already been (?:published|pushed|uploaded)|version already exists|previously published version|Repushing of gem versions|409 Conflict|(?:Failed|Could not|Unable) to (?:publish|upload|deploy)\b|Failed to deploy artifacts|Error during upload|InvalidDistribution|Metadata is missing required fields|ERR_PNPM_GIT_|Publishing failed|Package validation found the following|publish(?:ing)? failed|invalid value for Version",
           release=r"(?i)\bEN(?:OGHTOKEN|ONPMTOKEN|OGITTOKEN|OREPOURL|OTINHISTORY)\b|EINVALID(?:NPM|GH)TOKEN|EGITNOPERMISSION|already_exists|tag '?\S+'? already exists|a pull request (?:for branch .+ )?already exists|no release was found|Release skipped|(?:release|build) failed after \d|Tag \S+ (?:does not|doesn't) exist|is not on a branch",
           push=r"! \[(?:remote )?rejected\]|error: failed to push|fatal: You are not currently on a branch|fatal: The current branch .+ has no upstream|remote: error: |Updates were rejected|src refspec .+ does not match|failed to push ",
           remote=r"(?i)ssh: (?:connect|handshake|unable)|connect to host \S+ port \d+|dial tcp .+(?:timeout|refused|no such host)|rsync error|rsync: .*(?:failed|error)|scp: |Connection closed by remote host|lost connection|FTPError|Unable to connect to the server|connection to the server .+ was refused|kex_exchange_identification",
           cloud=r"An error occurred \(\w+\) when calling the \w+ operation|(?:UPGRADE|INSTALLATION) FAILED|error: (?:deployment|unable to recognize|error validating)|exceeded its progress deadline|│? ?Error: (?:creating|updating|deleting|reading|configuring|error|deploying|Failed to (?:get|install|load|query) (?:existing )?(?:workspaces|provider|plugin|state|backend))|Deployment (?:failed|request failed|has failed)|deploy(?:ment)? failed|Creating Pages deployment failed|HttpError: Not Found|Error: HTTP Error: \d+|Failed to create deployment|(?:ERROR|Error): \(gcloud\.|Artifact could not be deployed|No uploaded artifact|Get Pages site failed|A request to the Cloudflare API|Request failed with status code 4\d\d|Error: Status code 4\d\d",
           health=r"(?i)health ?check (?:failed|error|timed out)|is unhealthy|container .+ is unhealthy|port is already allocated|is already in use by container",
           signing=r"(?i)gpg: (?:signing failed|no default secret key|skipped)|No signing (?:certificate|identity)|Code ?sign(?:ing)? error|errSec\w+|No profiles for|Provisioning profile|requires a provisioning profile|keystore .*not found")
]
SIGNATURES += [
    # --- Maven and Gradle name the plugin or the task that failed.
    *group("test", SUMMARY, plugin=r"Failed to execute goal \S+:maven-(?:surefire|failsafe)-plugin|Execution failed for task '\S*:\w*[tT]est\w*'"),
    *group("deployment", SUMMARY, plugin=r"Failed to execute goal \S+:(?:maven-(?:deploy|gpg|release)|nexus-staging-maven|central-publishing-maven|jib-maven)-plugin|Execution failed for task '\S*:(?:publish|upload|sign|closeAnd|deploy)\w*'"),
    *group("dependency", SUMMARY, plugin=r"Failed to execute goal \S+:maven-(?:enforcer|dependency|toolchains)-plugin"),
    *group("code", SUMMARY, plugin=r"Failed to execute goal \S+:(?:\S*(?:source|resources|assembly|shade|war|compiler|checkstyle|javadoc|pmd|spotbugs|formatter|spotless|license|rat|scala|kotlin|ktlint|detekt|bundle|jar|apt|antrun|plugin-plugin|impsort|japicmp|revapi|animal-sniffer)\S*):"),
]
SIGNATURES += [
    # --- Dependencies and tools.
    *group("dependency", CAUSE,
           python=r"ModuleNotFoundError: No module named '?[\w.]+'?|ERROR: (?:No matching distribution found|Could not find a version|Cannot install|ResolutionImpossible|Package '.+' requires a different Python|Could not install packages|Could not build wheels|Failed building wheel|Failed to build installable|Ignored the following versions|Could not open requirements file|No \.egg-info|Invalid requirement|Could not detect requirement)|error: (?:metadata-generation-failed|subprocess-exited-with-error|externally-managed-environment)|Getting requirements to build wheel did not run|python setup\.py (?:egg_info|bdist_wheel) did not run|No module named [\w.]+$|(?:DistributionNotFound|VersionConflict|ContextualVersionConflict): |PackageNotFoundError|BackendUnavailable|RequirementParseError|InvalidRequirement|ImportError: (?:cannot import name .+site-packages|[\w./-]+\.so[\w.]*: cannot open|lib\S+: cannot open|Missing optional dependency|.+ requires )",
           poetry=r"version solving failed|Unable to find installation candidates|poetry\.lock (?:is not up to date|file does not)|pyproject\.toml changed significantly|Because .+ depends on .+|Locking [Ff]ailed|ResolutionFailure|ResolutionImpossible|[Pp]ipfile\.lock .*out of date|No solution found when resolving|PdmException|No interpreter|InterpreterNotFound|could not find python interpreter",
           conda=r"(?:PackagesNotFound|ResolvePackageNotFound|LibMambaUnsatisfiable|Unsatisfiable|InvalidArchive|CondaHTTP|CondaVerification|CondaValue|EnvironmentFileNotFound|CondaEnv)\w*Error|ResolvePackageNotFound|nothing provides (?:requested )?\S+|Could not solve for environment specs|critical libmamba",
           npm=r"npm (?:ERR!|error) code (?:ERESOLVE|E404|ETARGET|EUSAGE|EBADENGINE|EINTEGRITY|ENOTFOUND|ENOVERSIONS|EBADPLATFORM|ETIMEDOUT|ECONNRESET|EAI_AGAIN|ENOLOCK|EINVALIDTAGNAME|EUNSUPPORTEDPROTOCOL|ENOTSUP|EPEERINVALID|E5\d\d|ERR_SOCKET_TIMEOUT|EJSONPARSE|EDUPLICATEWORKSPACE)|npm (?:ERR!|error) (?:notarget|404) |unable to resolve dependency tree|npm ci` can only install|EBADENGINE|No matching version found for|Unsupported engine",
           yarn=r"The engine \"\w+\" is incompatible|YN00(?:01|02|09|13|16|18|27|28|35|41|46|58|78|82).*(?:│|┌|└|:).*(?:forbidden|lockfile|couldn't|can't|No candidates|not found|checksum|Error|failed|exists)|The lockfile would have been (?:modified|created)|Your lockfile needs to be updated|Couldn't find (?:any versions|package|match|the binary)|Found incompatible module|error An unexpected error occurred: \"|Integrity check failed|This project's package\.json defines \"packageManager\"|Cannot find matching keyid",
           pnpm=r"ERR_PNPM_(?!RECURSIVE_RUN|RECURSIVE_EXEC|NO_SCRIPT|PREPARE|PUBLISH|GIT_)\w+|No pnpm version is specified|Multiple versions of pnpm specified|Cannot install with \"frozen-lockfile\"",
           node=rf"(?:Error: |ERR!? )?Cannot find (?:module|package) '(?!{LOCAL_PATH}|\.)[^']+'(?! or its corresponding)|ERR_REQUIRE_ESM|ERR_PACKAGE_PATH_NOT_EXPORTED|ERR_OSSL_EVP_UNSUPPORTED|0308010C|does not provide an export named|requires a minimum Node\.js version|(?:Node\.js|Node) version \S+ (?:is )?(?:required|not supported)|You are using Node\.js \S+\. For|gyp ERR! (?:build|configure|find|stack \w*Error)|node-pre-gyp ERR!|Module not found: (?:Error: )?Can't resolve '(?!\.|/|@/|~|src/)[^']+'|Could not resolve \"(?!\.|/|@/|~)[^\"]+\"|Rollup failed to resolve import \"(?!\.|/|@/|~)|Failed to load (?:plugin|config|parser) '?\"?[\w@/-]+|ESLint couldn't find (?:the|a) (?:plugin|config)|Cannot find (?:module|type definition file for) '(?!\.)[\w@][\w@/.-]*'(?: or its corresponding type declarations| imported from|\.)|(?:NODE_MODULE_VERSION|was compiled against a different Node)|Preset \S+ not found",
           go=r"no required module provides package|missing go\.sum entry|cannot find module providing|unknown revision|verifying \S+: |updates to go\.(?:mod|sum) needed|requires go >= ?[\d.]+|(?:package|module) \S+ is not in (?:GOROOT|std)|go: \S+@\S+: |go\.mod file (?:not found|indicates)|invalid go version|go: download \S+ .*(?:not available|toolchain)|inconsistent vendoring|note: module requires Go|go: updates to|errors parsing go\.mod",
           cargo=r"failed to select a version for|failed to get `.+` as a dependency|no matching package (?:named|found)|the lock file .+ needs to be updated|cannot be built because it requires rustc|requires rustc [\d.]+|could not find native static library|failed to run custom build command for (?!`[^`]*\((?:/|[A-Z]:))|The system library `.+` required by crate|failed to load source for dependency|toolchain '.+' (?:is not installed|does not)|error: component .+ (?:is unavailable|for target)|failed to parse lock file|is not installed for the toolchain|feature `\S+` is required|binary `\S+` already exists|unable to find library -l|cannot find -l\S+|\.pc file|pkg-config .+ (?:did not exit successfully|could not be found)|Could not find `protoc`|can't find crate for `(?:std|core)`",
           jvm=r"'dependencies\.dependency\.\w+' for .+ is missing|Could not (?:resolve|find) (?:dependencies|artifact|all (?:files|dependencies|artifacts|task dependencies)|\S+:\S+:)|Could not (?:resolve|find|download|get) (?:resource )?(?:\S+:\S+|')|Failed to collect dependencies|Non-resolvable (?:parent|import) POM|or one of its dependencies could not be resolved|No plugin found for prefix|Plugin \[id: .+\] was not found|Unsupported class file major version|has been compiled by a more recent version of the Java|invalid (?:source|target) release|(?:release|source|target) version \S+ not supported|No matching toolchains found|No compatible toolchains|requires at least (?:JVM|Java) runtime|Dependency requires at least JVM|requires Java \d+|Could not (?:create|determine) .+ (?:toolchain|java version)|requires (?:Android )?Gradle [\w. ]*\d|Android Gradle plugin requires|Minimum supported Gradle version|SDK location not found|Failed to install the following (?:Android )?SDK|unresolved dependency|not found: \S+#\S+;\S+|Error downloading \S+:|Unable to tunnel through proxy|class file has wrong version|UnsupportedClassVersionError|No variants of|incompatible with this (?:version of )?Gradle|Unrecognized VM option",
           dotnet=r"error NU\d{4}|error NETSDK\d{4}|A compatible \.NET (?:Core )?SDK|You must install or update \.NET|The framework 'Microsoft\.\w+.*' was not found|error MSB(?:3971|3644|4236|4019)|Unable to find package|The current \.NET SDK does not support|workload .+ (?:must be|not) (?:installed|found|recognized)",
           php=r"Your requirements could not be resolved|Root composer\.json requires|Composer detected issues in your platform|lock file (?:is not up to date|does not contain a compatible)|requires php[\w-]* .+ (?:->|your)|The \"\S+\" (?:plugin|file) could not be|requires ext-\w+|Could not find (?:a (?:version|matching version) of )?package|could not be found in any version|Unable to find a locally available extension|Class \"PHPUnit\\\\\S+\" not found",
           ruby=r"Could not find (?:gem|compatible versions|\S+ in (?:any of the|locally installed|rubygems|source|gemspec))|Bundler could not find compatible|requires (?:r|R)uby(?:gems)? version|Your Ruby version is|An error occurred while installing|Gem::(?:MissingSpec|GemNotFound|Ext::BuildError|LoadError)|ERROR: Failed to build gem native extension|cannot load such file -- (?!\.|/)|Could not locate Gemfile|the gemspecs? for .+ changed|bundler: failed to load command|You must use Bundler|the lockfile (?:does not|can't|needs)|Your bundle only supports platforms|deployment mode|frozen mode",
           other=r"is using Swift tools version|Failed to locate XML data for|Download failed on Cask|\[InstallationError\]|does not support \w+ at the moment|Unable to validate .*version|packages failed\.$|All install methods for|Could not resolve package dependencies|Dependencies could not be resolved|error: no such module '|CocoaPods could not find compatible|Unable to find a specification for|None of your spec sources contain|CDN: trunk|Hex dependency resolution failed|Unchecked dependencies|Can't continue due to errors on dependencies|Could not compile dependency|the dependency is not available|Could not resolve dependencies|Unsatisfiable requirements|there is no package called|dependenc(?:y|ies) .+ (?:is|are) not available|installation of package .+ had non-zero|Package '.+' not found|cabal: .*(?:not found|resolve)|Error: Could not find .+ in (?:the )?registry|The current (?:Dart|Flutter) SDK version is|requires (?:the )?(?:Dart |Flutter )?SDK version|Can't locate \S+\.pm in @INC|Unsatisfiable requirements detected|terraform .+ (?:Unsupported Terraform Core version)|Unsupported Terraform Core version|LoadError: ArgumentError: Package \S+ not found",
           system=r"^E: (?!Sub-process)\S.+|E: (?:Unable to|Failed to fetch|Package|Version|Couldn't|The repository|Some index)|unable to select packages|No (?:available formula|package .+ available|match for argument|such keg)|Error: \S+: (?:no bottle|Failed to download)|dpkg: (?:dependency|error)|have unmet dependencies|error: target not found|Unable to find a match|Unable to install \S+|The package was not found with the source|chocolatey .+ failed|is not installed\b(?!\s*,? skipping)|failed to retrieve some files|Hash Sum mismatch|Error: Cask|has been (?:disabled|deprecated!? It)",
           tool=r"missing DEVELOPER_DIR path|xcode-select: error|: command not found$|\S+: (?:command )?not found$|executable file not found in|is not recognized as (?:an internal|the name|a name)|Unable to locate executable file|[Cc]ommand not found|make(?:\[\d+\])?: \S+: (?:No such file or directory|Command not found)|spawn \S+ ENOENT|Couldn't find a tool|could not find (?:the )?(?:executable|program)|requires? (?:\S+ )?(?:version )?(?:>=? ?)?\d[\d.]* or (?:later|newer|higher|greater)|No such command|No tool(?:chain)? named",
           cmake=r"Could NOT find \w+|Could not find a package configuration file|Could not find (?:a )?\w+ using the following names|No package '.+' found|was not found in the pkg-config search path|None of the required '.+' found|The following required packages were not found|Package '.+', required by|Failed to find required|configure: error: .*(?:not found|[Mm]issing|required|install|library|header|cannot find|find|need|C\+\+)|CMake [\d.]+ or higher is required|is not able to compile a simple|No CMAKE_\w+_COMPILER|Dependency \"?\S+\"? (?:found: NO|not found)|ERROR: (?:Program|Dependency|C\+* (?:shared or static )?library) .+ not found|fatal error: '?(?:openssl|zlib|curl|boost|Python|png|jpeglib|gtk|glib|X11|GL|SDL2?|ffi|libxml|uv|sqlite3|ncurses|readline|bzlib|lzma|yaml|mysql|libpq|postgres|cuda|mpi|omp|Eigen|gtest|fmt|spdlog|asm|sys|alsa|pulse|systemd|udev|libusb|hdf5|netcdf|opencv\d?|google|absl|grpc|tbb|numpy|pybind11|linux)[\w.+-]*(?:/|\.h|\.hpp)",
           setup=r"(?i)version '?\S+'? with (?:arch\w*|architecture) '?\S+'? (?:was )?not found|Unable to (?:find|resolve|locate|download) (?:\w+ )?(?:version|action|tool)|Could not find (?:satisfied version|a version|matching|version|release)|(?:version|release) \S+ (?:could not be|was not|not) (?:found|available|resolved)|An action could not be found|does not exist in the (?:registry|repository)|manifest (?:for \S+ not found|unknown)|No (?:release|asset|version|matching version)s? (?:found|matching|available)|\bunsupported (?:python|node|java|ruby|go|platform|architecture|os)\b.*|is no longer supported|impossible to resolve dependencies|rosdep keys? .*resolved|has been removed|this request has been automatically failed because it uses a deprecated version|isn't available for|The process '.*(?:setup|install)\S*' failed",
           cache=r"(?i)Some specified paths were not resolved|Dependencies lock file is not found|no file in .+ matched to \[|checksum (?:mismatch|did not match|verification failed)|sha256 mismatch|hash mismatch|no such host|(?:ESOCKETTIMEDOUT|ECONNRESET|ETIMEDOUT|EAI_AGAIN|ENETUNREACH|ENOTFOUND) |Could not resolve host|Temporary failure in name resolution|Connection timed out|curl: \((?:6|7|18|22|28|35|52|56)\)|Read timed out|network timeout|unable to access '.+(?:5\d\d|429|SSL|Failed to connect)|requested URL returned error: (?:5\d\d|429|404)|RPC failed|\b(?:502 Bad Gateway|503 Service Unavailable|504 Gateway)|rate limit exceeded|TooManyRequests|toomanyrequests|Too Many Requests|unexpected disconnect"),
]
SIGNATURES += [
    # --- Tests. The first group names a test, the second counts them.
    *group("test", CAUSE,
           pytest=r"^(?:FAILED|ERROR) (?:\S+/)?[\w.-]+\.py(?:::\S+)?|^E +[\w.]+(?:Error|Exception|Failure)\b",
           unittest=r"^(?:FAIL|ERROR): \w+ \([\w.]+\)",
           js=r"^(?:FAIL|❯|×|✕|✖) .*\.(?:[cm]?[jt]sx?|vue|svelte|coffee|feature)\b|^● .+ › |^✕ (?![\d.]+s$).+|^\d+\) \[\w+\] › |^(?:\[\w+\] › ).+\.ts:\d+|^\d+\) .+\.(?:spec|test|cy)\.\w+:\d+|CypressError: |^(?:TimeoutError|AssertionError|AssertionError \[ERR_ASSERTION\])\b|^not ok \d+ (?!.*# (?:TODO|SKIP))|^FAILED TESTS:?$|(?:Chrome|Firefox|Safari|Electron)[\w ]* [\d.]+ \(.+\) .+ FAILED$",
           go=r"^--- FAIL: \S+|^FAIL\t?\s*\S+/\S+ (?:\[.+\]|[\d.]+s)|^FAIL \S+ (?:\[.+\]|[\d.]+s)|^panic: (?:test timed out|runtime error)|^\[FAIL\] |^• \[FAILED\]",
           rust=r"^test .+ \.\.\. FAILED|^error: test failed|^thread '(?!main')[^']+' panicked at|^\s*(?:FAIL|SIGABRT|TIMEOUT) \[ *[\d.]+s\]",
           jvm=r"^(?!.*Tests run:).*<<< (?:FAILURE|ERROR)!|^\[ERROR\] (?:Failures|Errors): *$|^\[ERROR\] +\S+(?:\.|:)\w+(?::\d+| )|^\[error\] (?:Test|x |\*\*\* FAILED)|^\[error\] Failed: Total|^\S+ > .+ FAILED$|^- .+ \*\*\* FAILED \*\*\*",
           dotnet=r"^(?:X|Failed) [\w.]+.*\[(?:< )?[\d.,]+ ?m?s\]|^\[xUnit\.net [\d:.]+\] +\S.*\[FAIL\]",
           native=r"\[ +FAILED +\] \S+|^\s*\d+ - .+ \((?:Failed|SEGFAULT|Timeout|Not Run|Subprocess aborted|ILLEGAL|NUMERICAL)\)|\*\*\*(?:Failed|Exception|Timeout|Not Run)|^\S+:\d+: (?:FAILED|Failure)|^not ok \d+ - |^FAIL: \S+|^\s*FAILED: \d+ |Assertion [`'].+' failed|^Assertion failed: ",
           php=r"^There (?:was|were) \d+ (?:failure|error)s?:|^FAILURES!|^ERRORS!|^(?:⨯|FAILED)\s+(?!(?:build|release|command) failed).+|^Tests\\\S+",
           ruby=r"^rspec \./\S+|^Failure:$|^(?:Failure|Error): ?\w+#|^\d+\) (?:Failure|Error):",
           apple=r"Test Case .+ failed|^error: -\[|: error: -\[|^Failing tests:|^✖ .+ (?:failed|recorded)",
           other=r"^\d+\) test .+ \(\S+\)|^\d+\) \w.+ \(\w[\w.]+Test\)|^Test Failed at|^── (?:Failure|Error) \(|^\S+ \[E\]$|^Failed test |^#\s+Failed test|^Test suite \S+: FAIL|^\s*Failure in: |^\+\+ FAILED|^✘ |^❌ (?=\S*test)|ERROR SUMMARY: [1-9]"),
    *group("test", SUMMARY,
           pytest_total=r"^=+ .*\b\d+ (?:failed|errors?)\b.* in [\d.]+s|^\d+ failed, .*in [\d.]+s|^!+ (?:Interrupted|stopping)|^INTERNALERROR>",
           unittest_total=r"^FAILED \((?:failures|errors|unexpected)|^FAILED \(.*(?:failures|errors)=\d",
           js_total=r"Lifecycle script `[\w:-]*test[\w:-]*` failed|^(?:Tests|Test Suites|Test Files|Snapshots|Suites)\b:? +(?:\d+ \w+[,|] *)*[1-9]\d* (?:failed|obsolete)|^\s*[1-9]\d* (?:failing|failed)\b|^✖ [1-9]\d* of \d+ failed|^# fail +[1-9]|TOTAL: [1-9]\d* FAILED|Executed \d+ of \d+ .*\([1-9]\d* FAILED\)|^✖ [1-9]\d* tests? failed|^[1-9]\d* tests? failed|test(?:ing)? failed\. See above|^\d+ passing.*[1-9]\d* failing|Test run failed|[1-9]\d* snapshots? (?:failed|obsolete)",
           counts=r"\d+ scenarios? \(.*[1-9]\d* failed|^//\S+ +(?:FAILED|TIMEOUT) in|^test result: FAILED|There (?:are|were) (?:test failures|failing tests)|^\d+ tests completed, [1-9]\d* failed|Tests run: \d+, (?:Failures: [1-9]\d*|Failures: 0, Errors: [1-9])|^Failed! +- Failed: +[1-9]|^\s*Failed: +[1-9]\d*$|The following tests FAILED|tests passed, [1-9]\d* tests? failed out of|[1-9]\d* FAILED TESTS?|^test cases: .+ [1-9]\d* failed|^Tests: \d+, Assertions: \d+.*(?:Errors|Failures): [1-9]|^Tests: +[1-9]\d* failed|^\d+ examples?, [1-9]\d* failures?|\d+ runs, \d+ assertions, (?:[1-9]\d* failures|0 failures, [1-9]\d* errors)|^\*\* TEST FAILED \*\*|Executed \d+ tests?, with [1-9]\d* failures?|Some tests failed|^(?:\d+ (?:doctests?|properties|property), )*\d+ tests?, [1-9]\d* failures?|^Error: Test failures|^Status: .*\d+ ERROR|^Result: FAIL|Some tests did not pass|^\d+ of \d+ tests failed|Test suite failed|^Failed executing tests:|^(?:Fail|Timeout): +[1-9]\d*$|^# Ran \d+ tests, .*[1-9]\d* failed|^Failed to run tests|^❌ Tests failed|^Tests: \d+, Failing: (?:[1-9]|0, Errors: [1-9])|tests? (?:suite )?FAILED|TESTS? FAILED|^FAIL$|^Total tests: \d+.*Failed: [1-9]|^\[ *FAILED *\] [1-9]|^FAILED: [1-9]\d*|[1-9]\d* tests? (?:have |has )?failed|[1-9]\d* test failures?",
           coverage=r"(?i)coverage .{0,80}(?:below|not met|less than|does not meet|is incomplete|lower than|under)|coverage failure|does not meet (?:global |the )?threshold|fail[-_]under|Coverage for \w+ \(.+\) does not meet",
           timeout=r"(?i)timed out (?:waiting|after)|^Error: Timeout|exceeded (?:the )?timeout|Timed out in"),
]
SIGNATURES += [
    # --- Compilation, types, style.
    *group("code", CAUSE,
           typescript=r"error TS\d+: |\bTS\d{4,5}: |^Type error: |^\[tsl\] ERROR",
           eslint=r"^\d+:\d+ +(?:error|Error:?) +\S.+|^Parsing error: |^(?:\./)?\S+\.[jt]sx?:\d+:\d+: (?:error|lint)|^\d+:\d+ ✖ |^\d+:\d+ +× ",
           format=r"^\[warn\] (?!.*Code style)\S+\.\w+$|Code style issues|[Ff]orgot to run Prettier|would reformat |[1-9]\d* files? would be reformatted|Imports are incorrectly sorted|Diff in \S+ (?:at )?line|Diff in \S+:\d+|is not (?:properly )?(?:formatted|gofmt)|not formatted (?:correctly|properly)|had format violations|should be clang-formatted|code should be clang|\[-Wclang-format-violations\]|mix format failed|needs? (?:to be )?(?:re)?format(?:ting|ted)|^(?:[Pp]lease )?[Rr]un [`'\"].{0,40}(?:gofumpt|gofmt|cargo fmt|prettier|black|spotlessApply|format)|^Not formatted: |does not match .{0,20}format|files were modified by this hook|Failed on file: |formatting (?:issues|errors|violations)|incorrectly formatted|File '.+' has not been previously formatted|files? (?:needs?|requires?) formatting|dirty (?:tree|files|working)|Trailing whitespace|Used space to indent",
           python=r"\.pyi?:\d+(?::\d+)?: (?:error|note: error)|\.pyi?:\d+:\d+: [A-Z]+\d+ |\.pyi?:\d+:\d+ - error|\.pyi?:\d+: \[?[A-Z]+\d+|\.py:\d+:\d+: \S+ ",
           rust=r"^error\[E\d+\]|^thread 'main' panicked at|failed to run custom build command for|^-+> \S+\.rs:\d+:\d+",
           c=r"\.(?:c|cc|cpp|cxx|c\+\+|h|hh|hpp|hxx|inc|inl|ipp|m|mm|cu|cuh|ino|S|asm|s|f|f90|F90|pyx|glsl|metal|d|v|sv|zig)[:(]\d+(?:[:,]\d+)?\)?: ?(?:fatal |internal compiler |Fatal |syntax )?[Ee]rror\b|undefined reference to|undefined symbol|symbol\(s\) not found|error LNK\d+|error C\d{4}|multiple definition of|Undefined symbols for architecture|cc1plus: .*error|Error: L\d+|duplicate symbol|region `\S+' overflowed|will not fit in region",
           jvm=r"COMPILATION ERROR|Compilation (?:failed|error)|cannot find symbol|^\[error\] \S+\.(?:scala|java):\d+|unresolved reference|Checkstyle (?:violations|rule violations)|You have \d+ (?:Checkstyle|PMD|SpotBugs)|error: warnings found and -Werror|^\[(?:ERROR|WARN|error)\] .+\.(?:java|scala|kt)(?::\[?\d+|.*\[\w+\]$)|Lint found (?:[1-9]\d* )?(?:errors|fatal)|ktlint .*|detekt|javadoc: error|error: reference not found|Javadoc generation failed|Too many files with unapproved license|License header|Some files do not have the expected license|There (?:are|were) .+ violations",
           dotnet=r"error (?:CS|FS|BC|SA|IDE|CA|RS|RZ|AXN|AVLN|CP|MC|XA|XLS|NETANALYZER)\d+|error MSB\d{4}|error WHITESPACE|error (?:ENDOFLINE|IMPORTS|CHARSET)",
           go=r"^(?:vet: )?(?:\./|<ref> )?\S*\.go:\d+:\d+:? |^vet: |declared and not used|imported and not used|^gofmt|undefined: \w+",
           swift=r"\.swift:\d+(?::\d+)?: error|Done linting! Found [1-9]|error: emit-module command failed|\(\d+ failures?\)$",
           php=r"PHP (?:Parse|Fatal|Syntax) error|^Parse error:|Fatal error: |\[ERROR\] Found \d+ error|^ERROR: \w+ - \S+:\d+|Found \d+ of \d+ files? that can be fixed|FOUND [1-9]\d* ERRORS?|^\d+ \| ERROR \||files? inspected.*FAIL|^FAIL .*\d+ files, \d+ style issues|^\d+\) \S+\.php|^\[ERROR\] \S+\.php:\d+|psalm.*errors found|Rector",
           ruby=r"files? inspected, [1-9]\d* offenses?|^\S+\.rb:\d+:\d+: [CWEF]:|\.rb:\d+:.*(?:syntax error|SyntaxError)",
           other=r"\.(?:hs|lhs|ml|mli|elm|nim|jl|cr|sol|proto|purs|lean|agda|v|idr|res|gleam)(?::|\()\d+(?::\d+)?.*(?:error|Error)|\*\* \((?:CompileError|SyntaxError|TokenMissingError|Mix)|Error: Compilation|DeclarationError|TypeError: .+ -->|ParserError|error • |info • .+ • |warning • .+ • |\.md:\d+(?::\d+)? (?:error )?MD\d+|^In \S+\.(?:sh|bash) line \d+:|SC\d{4} \(|^\S+:\d+: \S+ ==> \S+|: error: `.+` should be|::error file=|\.ya?ml:\d+:\d+: |^\d+:\d+ +error +|\.(?:lua|sh|bash|yml|yaml|json|css|scss|less|html|rst|tex|tf|vim|el|sql|robot|bzl)[:(]\d+(?::\d+)?\)?:? .*(?:error|Error|ERROR|warning W|SC\d+|unexpected)|LaTeX Error|! Undefined control|Emergency stop|Vale|typos? found|Unknown word \(|CSpell: .*Issues found: [1-9]|(?<!Unknown )[Ss]yntax [Ee]rror: |No rule to make target|Missing script: |Warning, treated as error|WARNING: .+ \(?.*\)?$(?<=not included in any toctree)|^Extension error \(|There is a programmable error in your configuration file|not up[- ]to[- ]date\b.{0,60}(?:run|regenerate|commit)|(?:broken|dead) links? found|\d+ (?:dead|broken) links|\[✖\] |ERROR: .+ dead links",
           analysis=r"SpotBugs ended with|PMD .*violations|^ERROR: \S*BUILD(?:\.bazel)?:\d+:\d+|^ERROR: Analysis of target|: uninitialized constant |\b(?:NameError|NoMethodError)\b",
           bundler=r"[Cc]ompiled with (?:some )?errors|Module parse failed|Failed to compile\.?$|Build failed because of webpack errors|webpack [\d.]+ compiled with [1-9]\d* errors?|SyntaxError: |RollupError|\[vite\]: |Module build failed|Module not found: |error during build|svelte-check found [1-9]\d* errors?|Transform failed with|Build failed with [1-9]\d* errors?|\[commonjs\]|Could not resolve ['\"]\.|Error occurred prerendering page|Export encountered errors|✘ \[ERROR\]|Prerendering .+ failed|^ReferenceError: |Cannot find (?:module|file) '(?:\.|/|@/|~|src/)",
           golangci=r"^\S.* \((?:asciicheck|bodyclose|cyclop|depguard|dogsled|dupl|dupword|errcheck|errorlint|exhaustive|exportloopref|forbidigo|funlen|gci|gochecknoglobals|gocognit|goconst|gocritic|gocyclo|godot|goerr113|gofmt|gofumpt|goimports|gomnd|gosec|gosimple|govet|ineffassign|lll|misspell|nakedret|nestif|nilerr|nilnil|nlreturn|noctx|nolintlint|prealloc|predeclared|revive|staticcheck|stylecheck|tagliatelle|testpackage|thelper|tparallel|typecheck|unconvert|unparam|unused|usestdlibvars|varnamelen|whitespace|wrapcheck|wsl)\)$",
           yamllint=r"^\d+:\d+ \[[\w-]+\] ",
           hook=r"^- hook id: \S+|^.+\.{3,}Failed$"),
    *group("code", SUMMARY,
           lint_total=r"Lifecycle script `[\w:-]*(?:lint|format|check)[\w:-]*` failed|Found [1-9]\d* problems?|✖ \d+ problems? \([1-9]\d* errors?|Found [1-9]\d* errors?(?: in|\.|$)|ESLint found too many warnings|Your code has been rated|[1-9]\d* (?:lint )?(?:issues?|violations?|offenses?|errors?|problems?) found|Oh no! 💥|[1-9]\d* errors?, \d+ warnings?|lint(?:ing)? (?:failed|errors)|exited with \d+ due to|^\s*[1-9]\d* Error\(s\)|max-warnings|found [1-9]\d* (?:errors?|problems?|issues?|warnings?)",
           compile_total=r"^error: could not compile|^error: aborting due to|error: linking with|collect2: error|ld returned \d|clang(?:\+\+)?: error|linker command failed|ninja: build stopped|\d+ errors? generated|\*\* (?:BUILD|ARCHIVE) FAILED \*\*|The following build commands failed|(?:Build|Compile) FAILED\.?$|^Build FAILED|Execution failed for task '\S*(?:compile|[Ll]int|check|Check|spotless|detekt|dokka|javadoc|Javadoc|pmd|checkstyle|jar|minify|merge|process|assemble|remap|bundle|generate)\S*'|configuring incomplete|Error compiling|compilation failed|\(Compile / \w+\) |Doc-tests?|failed to compile|Unable to compile|exited with 1 due|build finished with problems|Couldn't compile"),
]
IMAGE = re.compile(r"(?i)failed to solve|failed to build: |The command '.+' returned a non-zero code|failed to (?:compute cache key|calculate checksum|read dockerfile)|Service '.+' failed to build|COPY failed|ADD failed|unable to prepare context|dockerfile parse error|buildx failed with|buildx bake failed|error building image|error: failed to receive status|unknown instruction|image build failed|error: build error")
IMAGE_PULL = re.compile(r"pull access denied for")
IMAGE_PUSH = re.compile(r"(?i)failed to push|failed to authorize|push access denied|denied: |unauthorized|insufficient_scope|authentication required|error pushing|cannot be exported|unexpected status(?: from| code)?.*4\d\d")
IMAGE_COMMAND = re.compile(r"docker/(?:build-push-action|bake-action)|\bdocker(?:x)? (?:buildx? )*(?:image )?build\b|\bdocker buildx (?:build|bake)|\bdocker[- ]compose .*\bbuild\b|\b(?:podman|buildah|img|nerdctl)\b.* (?:build|bud)\b|kaniko|redhat-actions/buildah|build[-_:]?(?:docker|image|container)|docker[-_:]?(?:build|image)|jib(?:Docker)?Build|spring-boot:build-image|bootBuildImage")
DELIVERY_COMMAND = re.compile(
    r"(?i)\b(?:npm|yarn|pnpm|lerna|poetry|cargo|flit|hatch|vsce|ovsx|dart pub|flutter pub|uv|bun|rush)\b[\w: =./@-]* publish\b|changeset publish|semantic-release|twine upload"
    r"|goreleaser release|gh release|\bdocker push|kubectl (?:apply|rollout|set|create)|helm (?:upgrade|install|push)|terraform (?:apply|init|plan)|serverless deploy|\bsls deploy"
    r"|firebase deploy|\bvercel\b|netlify deploy|wrangler|aws s3 (?:sync|cp)|aws \w+ (?:update|deploy|create)|gcloud .*deploy|\baz \w+.*deploy|flyctl|\brsync\b|\bscp\b|^ssh |\bgit push\b|gh-pages|mkdocs gh-deploy"
    r"|cdk deploy|sam deploy|\bfastlane\b|\bheroku\b|\bsurge\b|gem push|nuget push|mvn\b.*\bdeploy\b|gradlew?\b.*\b(?:publish|upload)\w*|sbt\b.*(?:publish|ci-release)|:?deploy(?:ment)?\b|(?<!-c )(?<!config )(?<!configuration )(?<![-:=/\w])release\b(?![/\\])|\bpublish(?:\.\w+)?$"
    r"|pypa/gh-action-pypi-publish|peaceiris/actions-gh-pages|actions/deploy-pages|configure-pages|gh-pages-deploy|github-pages-deploy|pages-deploy|action-gh-release|release-action|create-release|upload-release|release-drafter|deploy-action|ssh-action|scp-action|ftp-deploy|chrome-addon|publish-\w+|\w+-publish|docker/login-action|configure-aws-credentials|google-github-actions/auth|azure/login")
NOISE = re.compile(r"(?i)^(?!.*(?:fail|error)).*\bskip(?:ped|ping)\b|removed successfully| PASSED$|\|-(?:INFO|WARN) |^WARN\b|RuntimeWarning: |defaulting to |Interpreted \w+ query|-- Performing Test |python2: not found|read token|was not found in the local cache|\['(?:info|verbose)'\]|^--[a-z]|PropertyValue: |^debconf: |^Cache not found for|\bwarn(?:ing)?\b[:!]|^\[warning\]|^npm warn|^\S*(?:: |\): )warning |^\+{1,3} |^##\[(?:debug|command|group|endgroup|section|warning|notice)\]|^\[command\]|^\[(?:info|debug)\]|^\[warn\] (?!Code style|\S+\.\w+$)|^\$ |^> (?:[\w@./-]+@[\d.]+\S* |(?:\S*/bin/\S+|npm|yarn|pnpm|npx|node|php|composer|bash|sh|tsc|nyc|jest|eslint|prettier) )|^(?:info|debug)\b[: ]|DeprecationWarning|^\s*(?:ok|PASS|✓|✔|√|✅) ?|already satisfied|^Hint: |0 errors?\b(?!.*[1-9]\d* (?:fail|error))")
# Tools and containers add a prefix to the lines they relay: build stage, package name, time.
PREFIX = re.compile(r"^(?:#\d+ (?:\d+\.\d+ )?|\[?\d\d:\d\d:\d\d(?:[.,]\d+)?\]? |[@\w./-]+[:#][\w:.-]+: (?=\S)|\d+\.\d+ (?=\S)|[│|>] ?|➤ |[\w.-]+ +\| )")
LAYER = re.compile(r"^(?:#\d+ )?\d+\.\d+ ")
ERROR_WORD = re.compile(r"(?i)error|fail|fatal|exception|cannot|can't|could ?n[o']t|unable|not found|denied|invalid|missing|panic|refused|✖|✕|×|❌")
WRAPPER = re.compile(r"(?i)npm ERR! (?:A complete log|code (?:1|ELIFECYCLE)\b|Lifecycle|Error: command failed|errno|path|command)|^(?:make|gmake)(?:\[\d+\])?: \*\*\*|Command failed|ELIFECYCLE|evaluation failed|Error: The process '|^/usr/bin/tar: |^issues found$")
# Cheap filter: hardly any line of a log goes through the whole table.
WORTH_READING = re.compile(
    r"(?i)err|fail|fatal|except|can(?:no|')t|could ?n[o']t|unable|\bn[o']t\b|denied|valid|missing|panic|refused|required?s?\b|✖|✕|×|❌|❯|⨯|●|✗|✘|▸|expired|forbidden|unauthori|credential|token|secret"
    r"|reject|already|undefined|unbound|unknown|unresolved|unsupported|incompatible|version|lockfile|lock file|out of|timed? ?out|limit|mismatch|conflict|offenses|issues?|problems?|violations?"
    r"|would|format|diff in|hook|warn|unsatisf|depend|resolv|\.[a-z+]{1,6}[:(]\d|-+> |==>|\bE\d{3}|\bTS\d|must|need|expect|assert|abort|broken|dead|unused|deprecat|removed|disabled|unhealthy|allocated|in use|lost|closed|unterminated|bad |outdated|coverage|threshold|to run|skipped|no such|no |0 packages|\d+ (?:failing|failed)")
RUST_PLACE = re.compile(r"^-+> \S+\.rs:\d+:\d+")
RUST_ERROR = Signature("rust-place", "code", CAUSE, RUST_PLACE)
NOT_LOADED = re.compile(r"^(?:_+ )?ERROR (?:collecting )?\S+\.py(?: _+)?$|^ERROR \S+\.py - |Test suite failed to run|\[(?:build|setup) failed\]|errors? during collection|Failed Suites")
ONE_TEST = re.compile(r"^FAILED \S+::|^● .+ › |^--- FAIL: |^\d+\) \w")
PASSING_NOISE = {"refused", "rights", "secret", "credentials", "remote", "cloud", "cache", "system", "tool"}
SETTING = re.compile(r"(?:#|set [-+]|cd |export |echo |mkdir |\w+=\S*$|pwd|ls\b|source |\. )")
COMMANDS = [
    ("code", re.compile(r"(?i)golangci|phpstan|psalm|phpcs|php-cs-fixer|\bpint\b|eslint|prettier|stylelint|clang-(?:format|tidy)|flake8|\bruff\b|\bblack\b|\bisort\b|\bmypy\b|pyright|pylint|pre-commit|clippy|(?:cargo|dart|deno|mix|terraform|go) (?:fmt|format)|rubocop|shellcheck|hadolint|yamllint|markdownlint|codespell|cspell|ktlint|detekt|checkstyle|spotless|swiftlint|swiftformat|\btsc\b|(?:(?<!commit)lint|typecheck|type-check|check-types|check-format|format[:-]check|fmt)\b|super-linter|stylua")),
    ("deployment", DELIVERY_COMMAND),
    ("test", re.compile(r"(?i)\bpytest\b|\btox\b|\bnox\b|\bctest\b|\bphpunit\b|\bpest\b|\brspec\b|\bjest\b|\bvitest\b|\bmocha\b|\bplaywright test|cypress|(?:npm|yarn|pnpm|bun|cargo|go|mvn|mvnw|gradle|gradlew|dotnet|swift|flutter|dart|mix|make|composer|rake|bazel|stack|cabal|deno|sbt|lerna|nx|turbo|poe|just|task|hatch|pdm|uv|invoke|inv|rush|ant)\b.*[ :.-]e?2?e?tests?\b|unittest|(?<!install)[-_]tests?(?:\s|$)")),
    ("dependency", re.compile(r"(?i)\b(?:(?:npm|pnpm|yarn|bun) (?:i|install|add|upgrade)|npm ci|(?:npm|yarn|pnpm|cargo) audit)\b|^yarn(?: --\S+)*$|pip3? install|poetry install|pipenv install|apt(?:-get)? .*install|brew (?:install|update|bundle)|choco install|composer (?:install|update)|bundle install|gem install|conda (?:install|env)|vcpkg install|cargo install|go (?:install|get|mod)|rustup|actions/(?:setup-\w+)|/setup-\w+|install-\w+@|-toolchain@")),
]
END = re.compile(r"(?i)process completed with exit code|failed with exit code|the operation was cancel")


# What the first line leaves out: the packages in conflict, the file of a style error… (trigger, lines to look at, exact text).
SPEC = r"@?[A-Za-z0-9][\w./-]*@[\w.^~<>=|*+-]{1,40}"
DETAILS = [(re.compile(trigger), before, after, re.compile(text)) for trigger, before, after, text in (
    (r"code ERESOLVE|unable to resolve dependency tree", 0, 16, r"peer @?[\w./-]+@\"[\w.^~<>=|*+ -]{1,60}\" from @?[\w./-]+@[\w.-]+"),
    (r"code ETARGET", 0, 5, rf"No matching version found for {SPEC}"),
    (r"code E404", 0, 8, rf"'{SPEC}' is not in (?:this|the npm) registry"),
    (r"code E403", 0, 6, r"previously published versions: [\w.+-]+"),
    (r"code EUSAGE", 0, 12, rf"Missing: {SPEC} from lock file|Invalid: lock file's {SPEC} does not satisfy {SPEC}"),
    (r"code EBADENGINE", 0, 8, r"Required: \{\"node\":\"[\w.^~<>=|*+ -]{1,60}\""),
    (r"^(?:error|warning)(?:\[E\d+\])?: ", 0, 4, r"-+> [\w./\\-]+\.rs:\d+:\d+"),
    (r"^\d+:\d+ +(?:error|Error)", 80, 0, r"^(?:[A-Za-z]:)?[\w./\\@\[\]()+-]+\.(?:[cm]?[jt]sx?|vue|svelte)$"),
    (r"subprocess-exited-with-error|metadata-generation-failed|Failed building wheel", 60, 200, r"ModuleNotFoundError: No module named '[\w.]+'|fatal error: [\w./+-]+\.h\w*"),
    (r"Could not (?:resolve|download) all|Failed to collect dependencies|or one of its dependencies", 0, 12, r"Could not (?:find|resolve) (?:artifact )?[\w.-]+:[\w.-]+:[\w.:-]+"),
    (r"COMPILATION ERROR|Compilation failed; see", 200, 8, r"[\w./-]+\.(?:java|kt|scala)(?::\[?\d+)(?:[,:]\d+)?"),
)]


def pieces(line):
    """The line as printed, then without the prefixes added by the tools that relay it."""
    yield line
    for _ in range(3):
        shorter = PREFIX.sub("", line, count=1).strip()
        if shorter == line or not shorter:
            return
        line = shorter
        yield line


def recognise(line):
    """First signature of the table found in the line, or None."""
    if len(line) > 2000:
        line = line[:2000]
    found = None
    for text in pieces(line):
        for item in SIGNATURES:
            if item.pattern.search(text):
                if found is None or item.rank > found.rank:
                    found = item
                break
        if found and found.rank == CAUSE:
            break
    return found


def fragment(line):
    """What is stored and shown: masked secrets, addresses and links, 200 characters at most."""
    text = clean(line.removeprefix("##[error]")[:2000])
    return text if len(text) <= 200 else text[:199] + "…"


def detail(lines, number):
    """Exact text that completes the line `number`, taken from its neighbours, or an empty string."""
    place = next((i for i, (n, _) in enumerate(lines) if n == number), None)
    if place is None:
        return ""
    line = strip(lines[place][1])
    for trigger, before, after, wanted in DETAILS:
        if any(trigger.search(text) for text in pieces(line[:2000])):
            near = lines[place + 1:place + 1 + after] + lines[max(0, place - before):place][::-1]
            found = next((match for _, text in near if (match := wanted.search(strip(text)[:2000]))), None)
            return found[0] if found and found[0] not in line else ""
    return ""


def strip(line):
    return line.removeprefix("##[error]").strip()


def printed_errors(lines):
    """Lines that GitHub marks as errors, or that hold an error word, without the general exit messages."""
    useful = [(n, line) for n, line in lines if strip(line) and not END.search(line) and not WRAPPER.search(strip(line))]
    marked = [(n, strip(line)) for n, line in useful if line.startswith("##[error]")]
    return marked[:1] or [(n, line) for n, line in useful if ERROR_WORD.search(line) and not NOISE.search(line)][-1:]


CRASH = re.compile(r"^(?:\w+\.)*(?:Attribute|Type|Name|Key|Index|Value|Indentation|UnboundLocal|ZeroDivision|Recursion|NotImplemented|FileNotFound|Assertion)Error: |^ImportError: cannot import name .+\((?:/home/runner/work|/Users/runner/work|[A-Z]:\\a)[/\\](?!.*site-packages)")


def crash(lines):
    """A Python script of the repository that stops on an unhandled programming error."""
    trace = next((n for n, line in lines if line.startswith("Traceback (most recent call last)")), None)
    found = [(n, line) for n, line in lines if trace and n > trace and CRASH.match(line)]
    return ("code", *found[-1], False) if found else None


def orders_of(command):
    """Commands of the step, without the lines that only prepare it (cd, export, echo…)."""
    return [order.strip() for order in re.split(r"\n|&&|;", command) if order.strip() and not SETTING.match(order.strip())]


def from_command(lines, command):
    """Category given by a step that runs a single, well-known kind of command. Weaker than a recognised message."""
    orders = orders_of(command)
    if not 0 < len(orders) <= 2 or not any(line.startswith("##[error]") for _, line in lines):
        return None
    category = next((category for category, pattern in COMMANDS if pattern.search(orders[-1])), None)
    if category is None:
        return None
    return (category, *(printed_errors(lines) or [(0, "")])[0], True)


def events_of(lines):
    """Recognised messages, in order: (line number, text, signature)."""
    events, error, before = [], None, ""
    for number, line in lines:
        text = strip(line)
        above, before = before, text or before
        if text.startswith("- hook id: ") and above.endswith(("Passed", "Skipped")):
            continue  # pre-commit --verbose also names the checks that did not fail.
        if RUST_PLACE.match(text) and error and number - error[0] <= 3:
            events.append((*error, RUST_ERROR))
            continue
        if text.startswith("error"):
            error = (number, text)
        if not text or END.search(text) or (not line.startswith("##[error]") and (not WORTH_READING.search(text) or NOISE.search(LAYER.sub("", text)))):
            continue
        found = recognise(text)
        if found:
            events.append((number, text, found))
    return events


def read(lines, command):
    """(category, line number, line, inferred) for the output [(number, line)] of a failed step, or None.

    `inferred`: no message was recognised, the category comes from the command. The line number is 0 when no line helps.
    """
    if "commitlint" in command:
        return None  # The wording of a commit message belongs to none of the four families.
    lines = lines[-KEPT_LINES:]
    events = events_of(lines)
    building = bool(IMAGE_COMMAND.search(command))
    image = [(number, strip(line)) for number, line in lines if IMAGE.search(line) or (building and IMAGE_PULL.search(line))]
    if image and (building or not events or image[-1][0] >= events[-1][0] - 5):
        last = image[-1][1]
        if IMAGE_PUSH.search(last) and not re.search(r"pull access denied|did not complete successfully", last):
            return "deployment", image[-1][0], last, False
        inside = [(n, t) for n, t, s in events if s.rank == CAUSE and s.category in ("dependency", "code", "test") and n < image[-1][0]]
        return "build", *(inside[-1] if inside and not IMAGE.search(inside[-1][1]) else image[0]), False
    if not events:
        return from_command(lines, command) or crash(lines)
    last = events[-1][2]
    if last.kind == "cache" and DELIVERY_COMMAND.search(command):
        return "deployment", events[-1][0], events[-1][1], False
    if last.kind in PASSING_NOISE:
        # An application under test prints refusals and network errors of its own: the count of failed tests wins.
        last = next((event[2] for event in reversed(events) if event[2].category == "test" and event[2].rank == SUMMARY), last)
    if last.category == "test":
        # Tests that could not even be loaded: the missing package they name is the cause.
        missing = [event for event in events if event[2].category == "dependency" and event[2].kind in ("python", "node", "typings", "go")]
        if missing and any(NOT_LOADED.search(line) for _, line in lines) and not any(ONE_TEST.search(event[1]) for event in events):
            return "dependency", missing[0][0], missing[0][1], False
    same = [event for event in events if event[2].category == last.category]
    causes = [event for event in same if event[2].rank == CAUSE] or same
    first = next((event for event in causes if event[2].kind == last.kind), causes[0])
    return last.category, first[0], first[1], False
