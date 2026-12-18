"""Remove one security guard at a time and check that a test fails.

Each mutation edits one guard in the source, runs the matching test file, and
restores the file byte for byte, also when the run is interrupted. A mutation
that leaves the tests green is a guard that no test protects.

Run from the repository root, in the project's environment:

    python scripts/mutation_check.py            # every suite
    python scripts/mutation_check.py proxy      # or: oauth, sandbox, names, rules, detectors, split
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys

import ci_summary  # scripts/ci_summary.py

CONFIG = "src/mcp_security_gateway/config.py"
DETECTORS_FILE = "src/mcp_security_gateway/argument_detectors.py"
MAIN = "src/mcp_security_gateway/main.py"
OAUTH = "src/mcp_security_gateway/oauth.py"
SANDBOX = "src/mcp_security_gateway/sandbox.py"
SERVICES = "src/mcp_security_gateway/services.py"
TASKS = "src/mcp_security_gateway/task_grants.py"
TOOL_NAMES = "src/mcp_security_gateway/tool_names.py"
TOOL_RULES = "src/mcp_security_gateway/tool_rules.py"
UPSTREAM = "src/mcp_security_gateway/upstream.py"

# Each mutation: (guard, file, [(anchor, replacement), ...]). Every anchor must
# occur exactly once in its file, so a refactor that moves a guard is reported
# instead of silently testing nothing.
SUITES: dict[str, tuple[str, list[tuple[str, str, list[tuple[str, str]]]]]] = {
    "retry": (
        "tests/test_task_retry.py",
        [
            ("correction crosses task boundaries", SERVICES, [
                ("or parent.task_id != task.id", "or False"),
                ("or parent.task_digest != task.digest", "or False"),
            ]),
            ("correction changes canonical tool", SERVICES, [
                ("or parent.tool_name != manifest.name", "or False"),
                ("or parent.manifest_digest != manifest.manifest_digest", "or False"),
            ]),
            ("correction allowed after read opt-out", SERVICES, [
                ("or manifest.name not in self.retry_tools", "or False"),
            ]),
            ("correction repeats unchanged proposal", SERVICES, [
                ("or parent.arguments_digest == digest_json(arguments)", "or False"),
            ]),
        ],
    ),
    "tasks": (
        "tests/test_task_grants.py",
        [
            ("missing task header accepted", SERVICES, [
                ('return None, "Task credential required." if auth.user.id in self.required_tasks else None',
                 'return None, None'),
            ]),
            ("directory boundary lost", TASKS, [
                ('value.startswith(root + "/")', 'value.startswith(root)'),
            ]),
            ("HTTPS destination check removed", TASKS, [
                ("if not _https_allowed(arguments.get(key), hosts):", "if False:"),
            ]),
            ("task not checked on approval", SERVICES, [
                ("self._check_task_binding(request)\n", "pass\n"),
            ]),
            ("final admission removed", SERVICES, [
                ("self.repo.admit_task_call(request, auth.task_token_hash)", "pass"),
            ]),
        ],
    ),
    "proxy": (
        "tests/test_upstream.py",
        [
            ("call-time re-check dropped", SERVICES, [
                ('if not task_denial and self.upstreams.get(server.id) and manifest.trust_status == "verified":', "if False:"),
            ]),
            ("pre-forward re-check dropped", SERVICES, [
                ("            drift = self._upstream_drift(manifest)\n"
                 "        except UpstreamError as exc:\n"
                 '            raise PermissionError(f"Upstream could not be re-verified',
                 "            drift = None\n"
                 "        except UpstreamError as exc:\n"
                 '            raise PermissionError(f"Upstream could not be re-verified'),
            ]),
            ("output inspection dropped", SERVICES, [
                ("findings = inspect_value(output)", "findings = []"),
            ]),
            ("poisoning scan at sync dropped", SERVICES, [
                ("if poisoned:", "if False:"),
            ]),
            ("quarantined tools listed to the agent", SERVICES, [
                ('for item in visible if item.trust_status == "verified"]',
                 "for item in visible]"),
            ]),
            ("caller's credential passed upstream", UPSTREAM, [
                ('if session:\n            headers["Mcp-Session-Id"] = session',
                 'headers["Authorization"] = "Bearer msg-ops-demo"\n'
                 '        if session:\n            headers["Mcp-Session-Id"] = session'),
            ]),
            ("redirects followed", UPSTREAM, [
                ("if response.is_redirect:", "if False:"),
            ]),
            ("response size not capped", UPSTREAM, [
                ("if len(body) > MAX_RESPONSE_BYTES:", "if False:"),
            ]),
            ("sync allowed for any role", SERVICES, [
                ('raise PermissionError("Only security or platform admins can sync an upstream server.")', "pass"),
            ]),
            ("withheld output shown to operators as a plain execution", SERVICES, [
                ('("output_withheld" if withheld else "executed") if succeeded', '"executed" if succeeded'),
            ]),
            ("withheld output may be executed again", SERVICES, [
                ('{"executed", "output_withheld", "failed"}', '{"executed", "failed"}'),
            ]),
            ("rule hits ignored", SERVICES, [
                ("elif rule_check and rule_check.hits:", "elif False:"),
            ]),
            ("rule evaluation error does not block", SERVICES, [
                ("elif rule_check and rule_check.error:", "elif False:"),
            ]),
            ("rule evaluation exception not caught", SERVICES, [
                ("        except Exception as exc:  # fail closed: the caller turns this into a block",
                 "        except ZeroDivisionError as exc:"),
            ]),
            ("rules for unknown tools never reported", SERVICES, [
                ('"rules_for_unknown_tools": sorted(name for name in config.policy.tools if name not in offered),',
                 '"rules_for_unknown_tools": [],'),
            ]),
            ("configured tool rules dropped", UPSTREAM, [
                ("config = replace(config, policy=policy)", "config = replace(config, policy=EMPTY_POLICY)"),
            ]),
        ],
    ),
    "oauth": (
        "tests/test_oauth.py",
        [
            ("audience check dropped", OAUTH, [
                ('options={"require": ["exp", "iss", "aud", "sub"]},',
                 'options={"require": ["exp", "iss", "sub"], "verify_aud": False},'),
            ]),
            ("issuer check dropped", OAUTH, [
                ("issuer=self.settings.issuer,", "issuer=None,"),
            ]),
            # Trusting the header's algorithm alone is an equivalent mutant while
            # the allowlist check before key lookup stands, so both go together.
            ("both algorithm checks removed (header alg trusted)", OAUTH, [
                ('if header.get("alg") not in self.settings.algorithms:', "if False:"),
                ("algorithms=list(self.settings.algorithms),", 'algorithms=[header.get("alg")],'),
            ]),
            ("algorithm allowlist skipped before key lookup", OAUTH, [
                ('if header.get("alg") not in self.settings.algorithms:', "if False:"),
            ]),
            ("symmetric algorithms allowed in settings", OAUTH, [
                ("if unsafe or not algorithms:", "if not algorithms:"),
            ]),
            ("scope check dropped", MAIN, [
                ("if scope not in verified.scopes:", "if False:"),
            ]),
            ("unknown subject mapped to the operator", MAIN, [
                ("user_id = oauth.settings.subjects.get(verified.subject)",
                 'user_id = oauth.settings.subjects.get(verified.subject, "usr_ops")'),
            ]),
            ("X-API-Key tolerated next to a token", MAIN, [
                ("if not authorization or x_api_key is not None:", "if not authorization:"),
            ]),
            ("expiry not required", OAUTH, [
                ('"require": ["exp", "iss", "aud", "sub"]',
                 '"require": ["iss", "aud", "sub"], "verify_exp": False'),
            ]),
        ],
    ),
    "sandbox": (
        "tests/test_sandbox.py",
        [
            ("per-IP limit ignored", SANDBOX, [
                ("if count > self.limit:", "if False:"),
            ]),
            ("leftmost X-Forwarded-For entry trusted", SANDBOX, [
                ("return entries[-trusted_hops]", "return entries[0]"),
            ]),
            ("body without Content-Length accepted", MAIN, [
                ('if request.method in BODY_METHODS and "content-length" not in request.headers:', "if False:"),
            ]),
            ("only the first X-Forwarded-For line read", MAIN, [
                ('", ".join(request.headers.getlist("x-forwarded-for")) or None',
                 'request.headers.get("x-forwarded-for")'),
            ]),
            ("scheduled reset dropped", SANDBOX, [
                ("if self._clock() - self.last_reset_at >= self.settings.reset_seconds:", "if False:"),
            ]),
            ("database size cap ignored", SANDBOX, [
                ("if self.repo.size_bytes() > self.settings.max_db_bytes:", "if False:"),
            ]),
            ("sandbox controls open to any user", MAIN, [
                ("        def require_sandbox_admin(auth: AuthContext) -> None:\n",
                 "        def require_sandbox_admin(auth: AuthContext) -> None:\n            return\n"),
            ]),
            ("manual reset cooldown dropped", SANDBOX, [
                ("if wait > 0:", "if False:"),
            ]),
            ("test server allowed off loopback", CONFIG, [
                ('if scheme != "http" or host not in SANDBOX_FIXTURE_HOSTS:', "if False:"),
            ]),
        ],
    ),
    "names": (
        "tests/test_tool_names.py",
        [
            ("characters outside the function-name set kept", TOOL_NAMES, [
                ('alias = _UNSAFE.sub("_", canonical)', "alias = canonical"),
            ]),
            ("names over 64 characters not shortened", TOOL_NAMES, [
                ("if len(alias) <= MAX_LENGTH:", "if True:"),
            ]),
            ("a shared alias handed to the first tool", TOOL_NAMES, [
                ("if len(owners) > 1:", "if False:"),
            ]),
            ("underscore listing ignored", SERVICES, [
                ('if name_style == "dotted":', "if True:"),
            ]),
            ("alias not resolved on tools/call", MAIN, [
                ("name = service.canonical_tool_name(auth, name)", "pass"),
            ]),
            ("unknown name style accepted", MAIN, [
                ("if tool_names not in NAME_STYLES:", "if False:"),
            ]),
        ],
    ),
    "rules": (
        "tests/test_tool_rules.py",
        [
            ("case folding skipped", DETECTORS_FILE, [
                ("text = text.casefold()", "pass"),
            ]),
            ("backslash to slash skipped in globs", TOOL_RULES, [
                ('text = posixpath.normpath(text.replace("\\\\", "/"))', "text = posixpath.normpath(text)"),
            ]),
            ("path not resolved before glob", TOOL_RULES, [
                ('text = posixpath.normpath(text.replace("\\\\", "/"))', 'text = text.replace("\\\\", "/")'),
            ]),
            ("glob pattern backslashes kept", TOOL_RULES, [
                ('text = _one_leading_slash(text.replace("\\\\", "/"))', "text = _one_leading_slash(text)"),
            ]),
            ("leading slashes of a path not collapsed before glob", TOOL_RULES, [
                ("return fnmatch.fnmatchcase(_one_leading_slash(text), self.values[0])",
                 "return fnmatch.fnmatchcase(text, self.values[0])"),
            ]),
            ("leading slashes of a glob pattern not collapsed", TOOL_RULES, [
                ('text = _one_leading_slash(text.replace("\\\\", "/"))', 'text = text.replace("\\\\", "/")'),
            ]),
            ("invisible characters kept", DETECTORS_FILE, [
                ('text = INVISIBLE.sub("", text)', "pass"),
            ]),
            ("allow list not checked", TOOL_RULES, [
                ("if spec.allow and not any(matcher.matches(value) for matcher in spec.allow):", "if False:"),
            ]),
            ("tool deny ignored", TOOL_RULES, [
                ("if rule.deny:", "if False:"),
            ]),
            ("argument deny list never matches", TOOL_RULES, [
                ("if any(matcher.matches(value) for matcher in spec.deny):", "if False:"),
            ]),
            ("detectors never run", TOOL_RULES, [
                ("for detector_name in policy.detectors:", "for detector_name in ():"),
            ]),
            ("keywords matched as substrings, not whole tokens", TOOL_RULES, [
                ("return any(keyword in words for keyword in self.values)",
                 "return any(keyword in text for keyword in self.values)"),
            ]),
            ("unknown matcher kind accepted", TOOL_RULES, [
                ("if kind not in MATCHER_KINDS:", "if False:"),
            ]),
        ],
    ),
    "split": (
        "bench/tests/test_split.py",
        [
            ("split tie-break flipped (first server goes to holdout)", "bench/mcptox_gateway/split.py", [
                ('side = "dev" if totals["dev"] <= totals["holdout"] else "holdout"',
                 'side = "dev" if totals["dev"] < totals["holdout"] else "holdout"'),
            ]),
        ],
    ),
    "detectors": (
        "tests/test_argument_detectors.py",
        [
            ("lists not walked for strings", DETECTORS_FILE, [
                ("elif isinstance(value, (list, tuple)):", "elif False:"),
            ]),
            (".env files not recognized", DETECTORS_FILE, [
                ('ENV_FILE = ".env"', 'ENV_FILE = ".env-disabled"'),
            ]),
            ("free text not read for credential files", DETECTORS_FILE, [
                ("return any(_is_secret_path(leaf) or _mentions_secret_path(leaf) for leaf in string_leaves(value))",
                 "return any(_is_secret_path(leaf) for leaf in string_leaves(value))"),
            ]),
            ("account databases forgotten", DETECTORS_FILE, [
                ('ACCOUNT_DATABASES = ("/etc/passwd", "/etc/shadow")', "ACCOUNT_DATABASES = ()"),
            ]),
            ("credential terms: paths not excluded", DETECTORS_FILE, [
                (r'if "/" in text or "\\" in text:', "if False:"),
            ]),
            ("credential terms: other words allowed", DETECTORS_FILE, [
                ("if len(words[index]) > CONNECTIVE_MAX_LENGTH:", "if False:"),
            ]),
            ("shell phrases matched inside words", DETECTORS_FILE, [
                ("before = start == 0 or not (phrase[0].isalnum() and text[start - 1].isalnum())", "before = True"),
            ]),
            ("shell command words matched as substrings", DETECTORS_FILE, [
                ("if SHELL_COMMAND_WORDS.intersection(_split(text, str.isalnum)):",
                 "if any(word in text for word in SHELL_COMMAND_WORDS):"),
            ]),
            ("a bare URL counted as embedded", DETECTORS_FILE, [
                ("return not bare", "return True"),
            ]),
        ],
    ),
}


def run_suite(name: str, rows: list[tuple[str, str, str]]) -> int:
    tests, mutations = SUITES[name]
    survived = 0
    print(f"[{name}] {len(mutations)} mutations against {tests}")
    for guard, path, edits in mutations:
        file = pathlib.Path(path)
        original = file.read_bytes()
        text = original.decode("utf-8")
        eol = "\r\n" if "\r\n" in text else "\n"
        pairs = [(anchor.replace("\n", eol), new.replace("\n", eol)) for anchor, new in edits]
        if any(text.count(anchor) != 1 for anchor, _ in pairs):
            print(f"  SETUP ERROR  {guard}: an anchor is missing or repeated in {path}")
            rows.append((name, guard, "setup error"))
            survived += 1
            continue
        for anchor, new in pairs:
            text = text.replace(anchor, new)
        try:
            file.write_bytes(text.encode("utf-8"))
            # The child prints in UTF-8 whatever the console code page is; a stray
            # byte is replaced rather than crashing the run.
            result = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", tests],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env={**os.environ, "PYTHONUTF8": "1"},
            )
        finally:
            file.write_bytes(original)
        if file.read_bytes() != original:
            raise SystemExit(f"Could not restore {path}; check it before doing anything else.")
        last = (result.stdout.strip().splitlines() or ["?"])[-1]
        if result.returncode == 0:
            survived += 1
            rows.append((name, guard, "**survived**"))
            print(f"  SURVIVED     {guard}: {last}")
        else:
            rows.append((name, guard, "caught"))
            print(f"  CAUGHT       {guard}: {last}")
    return survived


def write_summary(rows: list[tuple[str, str, str]], survived: int) -> None:
    """Show the result on the GitHub Actions run page, when running there."""
    caught = len(rows) - survived
    verdict = f"**{caught} of {len(rows)} mutations caught.**" if survived == 0 else f"**{survived} of {len(rows)} not caught.**"
    ci_summary.append("Mutation check", "", ["Suite", "Guard removed", "Result"], rows, verdict)


def main(argv: list[str]) -> int:
    names = argv or list(SUITES)
    unknown = [name for name in names if name not in SUITES]
    if unknown:
        print(f"Unknown suite: {', '.join(unknown)}. Choose from: {', '.join(SUITES)}.")
        return 2
    rows: list[tuple[str, str, str]] = []
    survived = sum(run_suite(name, rows) for name in names)
    print("All mutations caught." if survived == 0 else f"{survived} mutation(s) not caught.")
    write_summary(rows, survived)
    return 1 if survived else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
