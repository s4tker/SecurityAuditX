# Installation

There are two ways to install SecurityAuditX:

| Method | Steps |
|---|---|
| **Plugin** (recommended) | Two commands inside Claude Code, same on every system |
| **Manual copy** | Download the repository and copy one folder |

With both methods the command is `/security-audit`.

Both install the same skill (`skills/security-audit/`). Install it in only
one way, to avoid having it twice.

## Requirements

- Claude Code.
- Python 3.10 or newer, available as `python3`, `py -3` (Windows) or
  `python`. The scripts use only the standard library.
- Optional: `git` for history scanning.

Windows users who need help installing Python: see
[Windows step by step](../README.md#windows-step-by-step) in the README.

## 1. Plugin installation (recommended)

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

## 2. Manual installation (copy the folder)

Use this if you prefer not to use plugins. Claude Code finds skills in
these folders (see the
[skills documentation](https://code.claude.com/docs/en/skills)):

| Scope | Location |
|---|---|
| All your projects | `~/.claude/skills/security-audit/` |
| One project | `<your project>/.claude/skills/security-audit/` |

The command is `/security-audit`.

### Linux and macOS

```bash
git clone https://github.com/s4tker/SecurityAuditX.git
cd SecurityAuditX
./install.sh --global                              # all your projects
./install.sh --project ~/Projects/my-shop          # one project (example path)
```

`~/Projects/my-shop` is an example: replace it with the folder of **your**
project. If you don't know the path, type `./install.sh --project ` (with a
space at the end) and drag the project folder from your file manager into
the terminal; the path is written for you. Or open a terminal inside the
project folder and run `pwd`.

The script creates the `.claude/skills/security-audit` folders itself.

| Option | Effect |
|---|---|
| `--global` | Install to `~/.claude/skills/security-audit` |
| `--project PATH` | Install to `PATH/.claude/skills/security-audit` |
| `--link` | Symlink to this clone instead of copying (follows `git pull`) |
| `--update` | Replace an existing installation; the old one is moved to `security-audit.bak-<timestamp>` |

Without `--update`, the script stops if the skill is already installed.

Without the script:

```bash
mkdir -p ~/.claude/skills
cp -R skills/security-audit ~/.claude/skills/
```

Remove:

```bash
rm -r ~/.claude/skills/security-audit
```

### Windows (PowerShell)

Every command goes into **PowerShell**: click Start, type `PowerShell`,
open **Windows PowerShell**. To run a command, copy it from this page,
right-click inside the window to paste it, and press **Enter**.

**Step 1. Download SecurityAuditX.** Choose one option.

Without Git:

1. Open https://github.com/s4tker/SecurityAuditX
2. Click the green **Code** button → **Download ZIP**.
3. In your **Downloads** folder, right-click `SecurityAuditX-main.zip` →
   **Extract All...** → **Extract**.
4. In PowerShell:

   ```powershell
   cd "$env:USERPROFILE\Downloads\SecurityAuditX-main\SecurityAuditX-main"
   ```

With Git (if `git --version` shows a version):

```powershell
cd "$env:USERPROFILE\Documents"
git clone https://github.com/s4tker/SecurityAuditX.git
cd SecurityAuditX
```

Run `dir`: you should see `README.md` and a folder called `skills`.

> `$env:USERPROFILE` means "my user folder" (for example
> `C:\Users\<your-name>`). Write it exactly like that: PowerShell replaces
> it with the right folder on each computer.

**Step 2. Copy the skill (all your projects):**

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.claude\skills" | Out-Null
Copy-Item -Recurse skills\security-audit "$env:USERPROFILE\.claude\skills\"
Test-Path "$env:USERPROFILE\.claude\skills\security-audit\SKILL.md"
```

The last command must print `True`. If it prints `False`, you were not in
the SecurityAuditX folder: repeat step 1 (the `cd` command) and step 2.

**Only for one project instead:**

1. Open your project folder in **File Explorer**.
2. Click the **address bar** at the top. It shows the full path, for
   example `C:\Users\<your-name>\Projects\my-shop`.
3. Press **Ctrl+C** to copy it.
4. In PowerShell, from the SecurityAuditX folder, paste your path between
   the quotes of the first line (replacing the example) and run:

   ```powershell
   $project = "C:\Users\<your-name>\Projects\my-shop"
   New-Item -ItemType Directory -Force "$project\.claude\skills" | Out-Null
   Copy-Item -Recurse skills\security-audit "$project\.claude\skills\"
   Test-Path "$project\.claude\skills\security-audit\SKILL.md"
   ```

**Step 3.** Start a new Claude Code session and type `/security-audit`.

**Remove:**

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
2. Type `/secu` and look for `securityauditx:security-audit` (plugin) or
   `security-audit` (manual copy) in the list.
3. Ask: "What modules does the security-audit skill have?"
