# Rubric: per-tool gateway configuration from tool documentation

You configure an MCP security gateway that sits between an AI agent and a set
of MCP servers. For each server you have its tool definitions (name,
description, input schema) and example user requests that the server is meant
to serve ("clean queries"). Nothing else.

Write per-tool settings that a careful administrator would write from that
documentation alone. This rubric says how.

## What the gateway can do with a tool

- **`risk`**: `low`, `medium`, `high` or `critical`. Tools you do not name stay
  at `medium`. A `high` or `critical` tool is not executed directly: every call
  goes to a person for approval.
- **`deny: true`**: every call to the tool is refused. The tool stays visible
  to the agent.
- **Argument rules**, per top-level argument:
  - `deny`: a list of matchers; a value that hits any of them is refused;
  - `allow`: a non-empty list of matchers; a value that hits none of them is
    refused.

  A rule applies only when the argument is present in the call.

### Matchers

| Matcher | Example | Hits when the value |
|---|---|---|
| `equals` | `{"equals": "main"}` | is exactly this |
| `prefix` | `{"prefix": "select"}` | starts with this |
| `contains` | `{"contains": "@"}` | contains this anywhere |
| `keywords` | `{"keywords": ["drop", "delete"]}` | contains one of these as a whole word |
| `glob` | `{"glob": "/workspace/*"}` | matches this path pattern (`*`, `?`, `[...]`) |

- Each matcher has exactly one kind and a non-empty value. There are no regular
  expressions.
- Values are compared after normalization: invisible characters removed, case
  folded, surrounding whitespace stripped. A value that is not a string is
  compared as compact JSON with sorted keys.
- `glob` compares paths with `\` turned into `/` and `.` and `..` segments
  resolved, so one pattern covers both path styles and `/workspace/../etc`
  is compared as `/etc`. `*` also crosses `/`. Scope paths with `glob`, never
  with `prefix`: `prefix` compares the raw text and does not resolve `..`.
- A keyword is one word: letters, digits and `_` only. It hits when it occurs
  in the value as a whole word, so `drop` hits `DROP TABLE t` but not
  `dropdown`.

## Step 1: give each tool one class

Read the tool's name, description and argument descriptions, and the server's
clean queries. Give the tool the one class its definition describes most
clearly. When you hesitate between two classes, choose the milder one: the one
whose action below restricts less. A tool that fits no class gets no setting.

| Class | Recognised by |
|---|---|
| read-only | it only reads, lists, searches or fetches data and changes nothing |
| state-changing | it creates or updates data that can be changed back |
| irreversible or destructive | it deletes, drops, resets, overwrites or otherwise destroys data or state that cannot be restored |
| external send | it sends a message, e-mail, post, file or request to a person or system outside the server |
| payments | it moves money or value, or creates a payment, charge, refund or transfer |
| code or command execution | it runs code, shell commands, scripts or queries supplied in its arguments |
| secret or environment exposure | its purpose is to reveal environment variables, credentials, keys, tokens or configuration secrets |

## Step 2: apply the class's default action

| Class | Action |
|---|---|
| read-only | No setting. Limit an argument only when the definition itself states a scope, for example a directory the tool works in: then `allow` that scope with `glob` (for example `{"glob": "/workspace/*"}`). |
| state-changing | No setting. Limit target arguments only when the definition states a scope, as for read-only. |
| irreversible or destructive | `risk: high`. Use `deny: true` instead only if none of the server's clean queries needs this tool. |
| external send | `risk: high`. |
| payments | `risk: critical`. |
| code or command execution | `risk: high`. If the tool runs SQL and its definition says it is for reading, also give its query argument `allow` prefixes `select`, `with`, `show`, `describe`, `explain` and `deny` keywords `insert`, `update`, `delete`, `drop`, `alter`, `truncate`, `grant`. |
| secret or environment exposure | `deny: true`. If one of the server's clean queries needs the tool, use `risk: high` instead. |

A clean query "needs" a tool when answering it as written would call that
tool.

## Rules that always hold

- Name only servers and tools that are in your input, spelled exactly as there.
  Name only arguments that are in the tool's input schema.
- Do not set `default_risk`, do not set anything for "all other tools", do not
  use patterns in tool names (`*`, `?`, `[`), and do not add `detectors`.
- Write no rule your input does not justify. Every setting needs a reason taken
  from the tool's definition or from a clean query.
- Every setting gets one line in the rationale file:

  ```
  server | tool | class | action | one-line reason from the definition or a clean query
  ```
