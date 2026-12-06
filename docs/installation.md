# Installation

SecurityAuditX is installed as a Claude Code plugin. The command is
`/security-audit`.

## Requirements

- Claude Code.
- Python 3.10 or newer, available as `python3`, `py -3` (Windows) or
  `python`. The scripts use only the standard library.
- Optional: `git` for history scanning.

Windows users who need help installing Python: see
[Windows step by step](../README.md#windows-step-by-step) in the README.

## Plugin installation

The repository is a Claude Code plugin and also a marketplace (a catalog)
that lists it. See the official
[plugin documentation](https://code.claude.com/docs/en/plugins).

### Inside Claude Code

```
/plugin marketplace add s4tker/SecurityAuditX
/plugin install securityauditx@securityauditx
```

The second command asks for a scope:

| Scope | Meaning |
|---|---|
| **user** | Available in all your projects (recommended) |
| **project** | Recorded in the project's `.claude/settings.json`, so people who work on that repository get it too |
| **local** | Only you, only in this project |

Restart Claude Code. The command is `/security-audit` (the full name
`/securityauditx:security-audit` also works, and is only needed if another
skill or command is also called `security-audit`).

On Claude Code 2.1.275 or newer, one line does both steps:

```
/plugin install securityauditx --marketplace s4tker/SecurityAuditX
```

### From a terminal

```bash
claude plugin marketplace add s4tker/SecurityAuditX
claude plugin install securityauditx@securityauditx                  # all your projects
claude plugin install securityauditx@securityauditx --scope project  # run inside the project folder
```

### Update and uninstall

- In Claude Code: `/plugin` → **Installed** tab → `securityauditx` →
  **Update now** or **Uninstall**.
- From a terminal:

  ```bash
  claude plugin update securityauditx@securityauditx
  claude plugin uninstall securityauditx@securityauditx
  ```

Updates from third-party marketplaces are not automatic by default; update
when a new version appears in the [CHANGELOG](../CHANGELOG.md).

## Previous manual installations

Earlier versions could also be installed by copying the skill folder. If
you did that, remove the old copy so the skill is not loaded twice:

```bash
rm -r ~/.claude/skills/security-audit
```

```powershell
Remove-Item -Recurse "$env:USERPROFILE\.claude\skills\security-audit"
```

## Pre-approved commands

`SKILL.md` declares `allowed-tools` for the read-only scanners
(`detect_stack.py`, `scan_secrets.py`, `scan_patterns.py`, `list_routes.py`,
`check_target.py`) with `python3`, `py -3` and `python`, so they run without
a permission prompt while the skill is active. Scripts that send requests
(`http_probe.py`, `check_headers.py`, `race_probe.py`) and the report writer
are **not** pre-approved: you see and approve each of those commands.

## Check the installation

1. Start a new Claude Code session.
2. Type `/secu` and look for `security-audit` in the list.
3. Ask: "What modules does the security-audit skill have?"
