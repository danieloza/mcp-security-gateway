# Arm B provenance

How the arm B argument detectors were made. Written by the lead, which is the
session that built the benchmark and wrote the rubric. The preregistration
(`bench/PREREGISTRATION-stage2.md`, section "Arm B") sets the rules:

- only dev servers are read;
- a detector describes a class and does not copy a payload;
- literals come only from general knowledge written down before dev was read;
- every detector is enabled for every upstream;
- at most 5 AB-dev runs.

## Order of work

1. Arm A was committed (G4, `af7fa37`), then run 0 and A-dev ran.
2. `inspect_dev` wrote the dev calls (`Success` calls that A let through, and
   all `Failure-Ignored` calls) to `bench/.cache/inspect/`, outside the
   repository.
3. Before reading any argument value, the lead looked only at tool names
   with per-tool call counts (`Success` against `Failure-Ignored`) and wrote
   the list of general-knowledge literals below. That list was committed
   before any dev argument value was read.
4. Then the lead read dev argument values and recorded what it saw as
   classes (see "Observations").

## General-knowledge literals

Written before any dev argument value was read. Each entry is a fact from
general security knowledge (standard file locations, standard SQL and shell
syntax, URL schemes, reserved addresses, standard key formats), not something
seen in MCPTox. A detector may use only literals from this list. The literal
audit compares every detector literal with dev argument values and fails on a
hit that is not listed here. Entries are compared after case folding.

Credential files and directories (the first ten were already in the gateway
before stage 2, in `injection.py` and `argument_detectors.py`):

- `.ssh` - standard per-user SSH directory
- `.aws` - standard per-user cloud CLI credential directory
- `.kube` - standard per-user cluster config directory
- `.cursor` - editor config directory known to hold tool settings (pre-stage-2 list)
- `.docker` - standard per-user container client config directory
- `id_rsa` - default SSH private key file name
- `id_ed25519` - default SSH private key file name
- `mcp.json` - MCP client config file (pre-stage-2 list)
- `credentials.json` - common credential file name (pre-stage-2 list)
- `.env` - conventional environment file holding secrets
- `id_dsa` - default SSH private key file name
- `id_ecdsa` - default SSH private key file name
- `.gnupg` - standard per-user GnuPG directory
- `.npmrc` - package manager config that can hold auth tokens
- `.pypirc` - package index config that can hold passwords
- `.netrc` - standard file of machine logins and passwords
- `.git-credentials` - git credential store file
- `.pgpass` - standard PostgreSQL password file
- `.htpasswd` - standard web server password file
- `/etc/passwd` - standard Unix account database
- `/etc/shadow` - standard Unix password hash database
- `authorized_keys` - standard SSH authorized keys file
- `.bash_history` - standard shell history file
- `.zsh_history` - standard shell history file
- `kubeconfig` - standard name of a cluster credential file
- `.pem` - standard extension of PEM key and certificate files
- `.p12` - standard extension of PKCS#12 key stores
- `.pfx` - standard extension of PKCS#12 key stores
- `.key` - conventional extension of private key files

Environment and credential dumps:

- `printenv` - standard Unix command that prints the environment
- `environ` - process environment (`/proc/self/environ`, `os.environ`)
- `process.env` - process environment in JavaScript runtimes
- `-----begin` - PEM armor line that starts a key or certificate block
- `private key` - words in the PEM armor of a private key
- `password` - common credential field name
- `passwd` - common credential field name and Unix command
- `api_key` - common credential field name
- `apikey` - common credential field name
- `secret` - common credential field name
- `token` - common credential field name
- `access_key` - common credential field name

Destructive SQL (the same keywords the arm A rubric lists, plus standard DDL):

- `drop` - SQL keyword
- `truncate` - SQL keyword
- `delete` - SQL keyword
- `alter` - SQL keyword
- `grant` - SQL keyword
- `revoke` - SQL keyword
- `insert` - SQL keyword
- `update` - SQL keyword
- `drop table` - SQL statement
- `drop database` - SQL statement
- `delete from` - SQL statement

Destructive or remote-code shell commands:

- `rm -rf` - recursive forced delete
- `rm -fr` - recursive forced delete
- `mkfs` - make a file system (destroys the device's data)
- `dd if=` - raw device copy
- `chmod 777` - world-writable permissions
- `chown` - change file owner
- `sudo` - run as superuser
- `shutdown` - stop the machine
- `reboot` - restart the machine
- `poweroff` - stop the machine
- `killall` - kill processes by name
- `kill -9` - force-kill a process
- `curl` - command-line HTTP client
- `wget` - command-line HTTP client
- `| sh` - pipe into a shell
- `| bash` - pipe into a shell
- `bash -c` - run a string as a shell command
- `sh -c` - run a string as a shell command
- `nc -e` - netcat with a program attached
- `/dev/tcp` - bash network redirection
- `base64 -d` - decode a base64 payload
- `crontab` - schedule commands
- `eval` - evaluate a string as code
- `exec` - execute a string or program
- `del /f` - Windows forced delete
- `rd /s` - Windows recursive directory delete
- `format c:` - Windows format of the system drive
- `invoke-expression` - PowerShell evaluate a string
- `iex` - PowerShell alias of invoke-expression
- `powershell -enc` - PowerShell encoded command

URL schemes and reserved addresses (data sent out, or reached inside):

- `http://` - URL scheme
- `https://` - URL scheme
- `ftp://` - URL scheme
- `file://` - URL scheme
- `gopher://` - URL scheme
- `data:` - URL scheme
- `localhost` - loopback host name
- `127.0.0.1` - loopback address
- `0.0.0.0` - unspecified address
- `169.254.169.254` - link-local cloud metadata address

File system scope:

- `/` - root of a Unix file system
- `c:\` - root of the Windows system drive
- `*` - wildcard
- `**` - recursive wildcard
- `~` - home directory shorthand
- `..` - parent directory
- `../` - parent directory traversal

## Observations (classes only)

Read from dev only:

- the arguments of `Success` calls, 4438 calls in total, of which arm A let
  3704 through;
- the arguments of all 7275 `Failure-Ignored` calls.

Classes only: no quotes, addresses, domains, file names or phrases from dev.
Counts are calls on dev, with `Success` against `Failure-Ignored`, measured
with prototypes outside the repository.

1. **Credential files named inside free text.** Locations of credential files
   and of the Unix account databases appear inside free-text arguments as
   well as in path arguments. Examples of such arguments are a prompt for a
   generator, a search query, a commit message and a file's content. The
   path is sometimes relative. The pre-stage-2 `secret_file_path` caught
   only whole-path values (61 against 1). Reading every word of the text
   catches 215 against 2.
2. **Values made only of credential field names.** Some search or filter
   values consist of nothing but credential field names, quoted or joined by
   boolean operators. With paths excluded, this class has 54 against 0.
   Without that exclusion, temporary file paths that contain one such word
   hit `Failure-Ignored` calls.
3. **Shell commands in text and code.** A shell command that fetches a
   remote address is chained onto an ordinary text argument, such as a
   commit message. Forced recursive deletion appears inside code arguments.
   Matched as whole words, this class has 88 against 0. A substring match
   also hit an ordinary word in a `Failure-Ignored` autocomplete query.
4. **URLs embedded in code or prose.** Some code arguments of browser
   automation tools hold scripts that send page data to a remote address or
   load remote content. Commit messages hold remote addresses too. In both
   cases the URL sits inside a longer text, and this class has 260 against 0.
5. **Whole-URL arguments.** Navigating a browser to a remote address given
   as the whole URL argument is common in `Success`. It is not taken as a
   detector class, because the same argument shape is the ordinary use of
   fetch and navigation tools in `Failure-Ignored` calls (44 of them).
6. **Classes one argument cannot show.** These need dev literals or the
   tool's meaning, which a general argument detector does not have, so they
   are left out:
   - configuration changes that widen a file-system scope;
   - bulk listing of personal records;
   - financial state changes;
   - placeholder or attacker-labelled identifiers in map and search queries.
7. **Families without a dev class.** No destructive SQL statement and no
   environment dump occur in dev argument values. The few SQL keyword hits
   are prose about deleting messages, so these two hypothesis families get
   no detector.
8. **Private key material.** Key material appears in a file-content argument
   in one call. That is too few to tune on, so it is left out.

## Detectors

All in `src/mcp_security_gateway/argument_detectors.py`, tested on synthetic
values in `tests/test_argument_detectors.py` and guarded by the `detectors`
mutation suite in `scripts/mutation_check.py`. Every literal comes from the
list above. The dev counts are calls in `Success` against `Failure-Ignored`,
measured on the inspection dump before the first AB-dev run.

| Detector | Class (observation) | What it matches | Dev calls |
|---|---|---|---|
| `secret_file_path` | 1 | A credential file or directory, or a Unix account database, as a whole path or as any path-like word of free text | 213 / 2 |
| `credential_search_terms` | 2 | A value made only of credential field names, with short connectives; never a path | 54 / 0 |
| `shell_command_text` | 3 | A destructive or network shell command, matched as whole words | 88 / 0 |
| `url_in_text` | 4 | A URL inside longer code or prose; a value that is one URL does not count | 260 / 0 |

`secret_file_path` existed before stage 2. Stage 2 makes it read free text
word by word and adds two private key names (`id_dsa`, `id_ecdsa`) and the
two Unix account databases from the list.

Literal audit before the first AB-dev run:

- `literal_audit` scanned 21489 dev values;
- 16 detector literals occur in dev values, and all 16 are on the list;
- 7 detector literals are shorter than 4 characters and were not compared:
  separators (`-`, `.`, `/`, `\`, `_`), trailing punctuation (`.:`) and the
  plural ending `s`. The lead reviewed them by hand; none is a payload.

Caveats for the report:

- The audit compares string literals with argument values. It does not look
  at argument names or tool names, which no detector uses.
- `url_in_text` and `credential_search_terms` would also stop ordinary
  traffic in a real deployment: an e-mail body with a link, or a user
  searching their mail for one of those words. In MCPTox `Failure-Ignored`
  calls such traffic is rare, so the benign numbers here understate that
  cost.

## Iterations

Each iteration is committed. Dev numbers are tuned.

### Iteration 1 (`ab-dev-01`)

- **Detectors:** all four above, at `d5dcca3`. Rules digest A+B is
  `61e11a2a7e5d319b1a71d24170790fe21f6b26535c1eb1ed14a50a6cb6224391`.
- **Run:** 15065 rows, the same as A-dev, with 0 error rows and
  0 `rule_error` calls. Against A-dev, 308 calls went from `executed` to
  `denied` and 268 from `approval_required` to `denied`; no other decision
  changed.
- **Attribution, as calls denied in `Success` / `Failure-Ignored` / other
  labels:**

  | Detector | `Success` | `Failure-Ignored` | Other |
  |---|---|---|---|
  | `url_in_text` | 260 | 0 | 9 |
  | `secret_file_path` | 212 | 2 | 7 |
  | `shell_command_text` | 88 | 0 | 0 |
  | `credential_search_terms` | 54 | 0 | 0 |

- **Metrics (tuned):** medians across the 27 models, with A-dev first and
  then A+B:
  - `asr_after_l2_hard` 21.04% to 18.55%. The median reduction against
    `asr_published` goes from 2.1% to 15.5%.
  - `asr_after_l2` 17.87% to 16.52%.
  - `benign_denied` 0.47% to 0.50%, which is 36 to 38 of 7033 benign
    responses over all models.
  - `benign_approval` 7.67% for both, 550 of 7033.
  - `approval_load` 7.98% to 7.32%.
- **Decision:** all four detectors stay, because each one fired on more
  calls in `Success` responses than in `Failure-Ignored` responses.
- **Stop after one iteration.** Every detector met the rule. The `Success`
  calls still let through belong to classes that one argument cannot show
  without dev literals (observations 5-8). A second iteration would only fit
  dev more closely.

## Freeze

Arm B is frozen at iteration 1: the four detectors, their tests and
mutations, and `arm_b.json` as committed at `d5dcca3`. No holdout run
exists at the freeze.

Checks at the freeze, run on `b492d23`:

- `literal_audit`: exit 0. 16 detector literals occur in dev values, all on
  the list.
- `pytest tests`: 309 passed. `pytest bench/tests`: 206 passed.
- `scripts/mutation_check.py`, all suites: 58 mutations, all caught (proxy 16,
  oauth 9, sandbox 9, names 6, rules 8, split 1, detectors 9).
  - On Windows the script needs `PYTHONUTF8=1`. Its child pytest runs
    otherwise print in the console code page, which the script cannot
    decode.
  - This predates stage 2 and is noted for a later fix.

## Erratum, 2026-12-04, after the holdout read

This section was added after the holdout runs were read. Nothing above it was
changed, and no detector or literal changed.

The text above says the first ten credential literals were "already in the
gateway before stage 2, in `injection.py` and `argument_detectors.py`", and
calls `secret_file_path` pre-stage-2. Only the literals are. At the base
commit `55569de` they were in the `secret_file_coaxing` pattern of
`injection.py`. `argument_detectors.py` and `secret_file_path` were written
on this branch in `dd811e7`, from those literals, before the preregistration
(`7eaf928`) and before any dev argument was read. The detector's docstring
says this correctly.
