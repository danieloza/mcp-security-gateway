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

To be written after dev is read. Classes only: no quotes, addresses, domains,
file names or phrases from dev.

## Detectors

To be written.

## Iterations

To be written.
