# SecurityAuditX

A Claude Code skill that audits web applications for security
vulnerabilities before they reach production, and writes a report with
evidence.

```
/security-audit
```

## What is SecurityAuditX?

SecurityAuditX is a [skill](https://code.claude.com/docs/en/skills) for
Claude Code. A skill is a folder with instructions (`SKILL.md`), reference
documents and helper scripts that Claude loads when it is relevant.

With this skill, Claude works like a security auditor on your project:

1. it detects your stack (Angular, NestJS, Express, Laravel, Flask, React, ...),
2. maps routes, authentication and sensitive operations,
3. runs static checks and reads the code around every lead,
4. if you authorize it, runs safe tests against a **local or test** copy of
   your app,
5. classifies each finding by status and severity,
6. writes `SECURITY-AUDIT.md` in your project.

It **finds and reports** problems. It does not fix your code, and it does not
change files in your project other than the report.

## What problem does it solve?

Many serious vulnerabilities are not exotic. They are an endpoint that
returns another user's order, a JWT that is decoded but never verified, a
payment that can be charged twice, a secret committed to Git. They are easy
to miss in code review and are usually found by users or attackers after
release.

SecurityAuditX gives you a repeatable audit procedure for these issues, with
clear rules about what is safe to test, and a report that separates what was
**proven** from what is only **suspected**.

## Main features

- **Six audit modules** (below), each with a written procedure.
- **Stack detection** from `package.json`, `composer.json`,
  `requirements.txt`, `pyproject.toml` and marker files.
- **Route mapping** for Express, NestJS, Flask, Laravel, Angular and React
  Router, with hints about missing auth guards.
- **Secret scanner** with redaction: values are never printed, only a
  fingerprint. Scans source, config, build output, source maps and Git
  history. Separates real-looking secrets from placeholders and test keys.
- **Pattern scanner** with 28 rule types (44 patterns across JavaScript/TypeScript, Python, PHP and templates; `scan_patterns.py --list-rules`) plus project-level checks.
  Every match is a lead (`potential`), never an automatic verdict.
- **Safe dynamic testing**, only after authorization:
  - a scope file checked by `check_target.py`, which refuses production,
    hosts that look like production, public hosts not explicitly allowed,
    and scopes without a named person who authorized the test,
  - an access-control matrix (`http_probe.py`): each resource requested as
    its owner, as another user and anonymously,
  - security header and CORS checks (`check_headers.py`),
  - concurrency and idempotency tests for payments (`race_probe.py`),
    capped at 25 simultaneous requests and only on sandbox/test setups.
- **Report generator** (`render_report.py`) that validates findings (a
  "confirmed" finding must have evidence, verification and reproduction
  steps), redacts secret-like strings and writes `SECURITY-AUDIT.md`.
- **Standard library only**: the scripts need Python 3, nothing to install.

## Modules

| Module | Looks for |
|---|---|
| `access-control` | IDOR/BOLA, horizontal and vertical privilege escalation, missing ownership checks, private routes without authorization, RBAC errors, mass assignment of roles, client-side-only guards |
| `secrets-exposure` | API keys, tokens, passwords, JWT secrets, DB credentials, `.env` files, config files, source maps, compiled JavaScript, Git history, sensitive data in responses |
| `payment-integrity` | double click / simultaneous requests, replays, missing idempotency, race conditions, duplicate processing, repeated webhooks, unverified webhooks, amount taken from the client, transaction state checks |
| `authentication` | login protection, sessions, token validation, expiry, password recovery, brute-force protection, cookie flags, MFA, session invalidation |
| `injection-testing` | SQL and NoSQL injection, XSS, command injection, path traversal, template injection, insecure deserialization, input validation |
| `configuration` | CORS, security headers, rate limiting, debug mode, production settings, file permissions, TLS verification, vulnerable dependencies, verbose errors |

## Supported technologies

Tested with the lab projects in this repository: **Node.js, Express, NestJS,
Angular, React, PHP, Laravel, Python, Flask**. Django, FastAPI, Next.js, Vue
and others are detected but have fewer framework-specific hints. See
[docs/supported-technologies.md](docs/supported-technologies.md).

If a check does not apply to your project, the report says so. If there is
not enough evidence to decide, the finding is marked **not verified**.

## Requirements

- [Claude Code](https://code.claude.com/docs) with skills support.
- Python 3.10 or newer on `PATH` as `python3` (developed with Python 3.14;
  CI tests 3.10, 3.12 and 3.14).
- Git (optional, for history scanning).
- Linux, macOS or Windows. On Windows, follow the
  [step-by-step guide](#windows-step-by-step) below (`install.sh` is for
  Linux and macOS only).

## Installation

These steps are for **Linux and macOS**. On Windows, go to
[Windows step by step](#windows-step-by-step).

Clone the repository:

```bash
git clone https://github.com/s4tker/SecurityAuditX.git
cd SecurityAuditX
```

**A. Global install** (available in all your projects):

```bash
./install.sh --global
# installs to ~/.claude/skills/security-audit
```

**B. Project install** (only for one project; shared with your team through
that project's repository):

```bash
./install.sh --project /path/to/your/project
```

`/path/to/your/project` is not a real path: replace it with the folder of
**your** project. For example, if your project is the folder `my-shop`
inside `Projects` in your home folder:

```bash
./install.sh --project ~/Projects/my-shop
```

<details>
<summary><b>I don't know the path of my project. How do I find it?</b></summary>

- **Easiest:** type `./install.sh --project ` (with a space at the end),
  then drag your project folder from the file manager (Finder on macOS)
  and drop it into the terminal window. The path is written for you.
  Press Enter.
- **Or** open a terminal inside your project folder and run `pwd`. It
  prints the path; copy it.

</details>

The script creates the folders `.claude/skills/security-audit` inside your
project by itself. You do not need to create them. To check:

```bash
ls ~/Projects/my-shop/.claude/skills/security-audit
```

You should see `SKILL.md` in the list. (Folders starting with a dot are
hidden in file managers: that is normal.)

Add `--link` to create a symlink instead of a copy (updates with
`git pull`). An existing installation is never overwritten: use `--update`,
which keeps the old one as a backup.

Manual install is just copying one folder:

```bash
cp -R skills/security-audit ~/.claude/skills/
```

Start a new Claude Code session and type `/security-audit`. More details:
[docs/installation.md](docs/installation.md).

### Windows step by step

No previous experience is needed. Follow the steps in order. Every command
goes into **PowerShell**, a window where you type commands:

> **How to open PowerShell:** click the Start button, type `PowerShell`,
> and click **Windows PowerShell**. A blue or black window opens. To run a
> command, copy it from this page, right-click inside the window to paste
> it, and press **Enter**.

You also need [Claude Code](https://code.claude.com/docs) already
installed and working on your computer.

#### Step 1. Install Python

The skill's scripts are written in Python, so Windows needs Python 3.10 or
newer, available under the name `python3`.

1. Open the **Microsoft Store** (Start button → type `Microsoft Store`).
2. Search for **Python 3.13** (or the newest Python 3 version listed).
3. Click **Get** or **Install** and wait until it finishes.

The Microsoft Store version is the easiest because it creates the
`python3` command automatically.

#### Step 2. Check that Python works

Close PowerShell and open it again (a new window sees newly installed
programs). Then run:

```powershell
python3 --version
```

You should see something like `Python 3.13.5`. The first number must be 3
and the second at least 10.

<details>
<summary><b>It did not work? Open this.</b></summary>

- **The Microsoft Store opens instead of showing a version:** Python is not
  installed yet. Go back to step 1.
- **"python3 is not recognized..."** and you installed Python from
  python.org instead of the Microsoft Store: the python.org installer does
  not create the `python3` command. Run these two lines to create it (they
  ask Python where it is installed, so they work on any computer):

  ```powershell
  $py = py -c "import sys; print(sys.executable)"
  Copy-Item $py (Join-Path (Split-Path $py) "python3.exe")
  ```

  If you see **"Access denied"**, open PowerShell as administrator (Start
  button → type `PowerShell` → right-click it → **Run as administrator**)
  and run the two lines again. Then close PowerShell, open it again and
  repeat the check.
- **"py is not recognized..."** too: Python is not installed. Use the
  Microsoft Store (step 1).
- **The version is lower than 3.10:** install a newer Python from the
  Microsoft Store.

</details>

#### Step 3. Download SecurityAuditX

Choose **one** option.

**Option A, without Git (simplest):**

1. Open https://github.com/s4tker/SecurityAuditX
2. Click the green **Code** button → **Download ZIP**.
3. Open your **Downloads** folder, right-click `SecurityAuditX-main.zip` →
   **Extract All...** → **Extract**.
4. In PowerShell, go into the extracted folder:

   ```powershell
   cd "$env:USERPROFILE\Downloads\SecurityAuditX-main\SecurityAuditX-main"
   ```

**Option B, with Git** (if `git --version` shows a version):

```powershell
cd "$env:USERPROFILE\Documents"
git clone https://github.com/s4tker/SecurityAuditX.git
cd SecurityAuditX
```

To check that you are in the right folder, run `dir`. You should see
`README.md` and a folder called `skills` in the list.

> `$env:USERPROFILE` means "my user folder" (for example
> `C:\Users\<your-name>`). Write it exactly like that: PowerShell replaces
> it with the right folder on each computer.

#### Step 4. Install the skill

This makes `/security-audit` available in all your projects. From the
SecurityAuditX folder (step 3), run:

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.claude\skills" | Out-Null
Copy-Item -Recurse skills\security-audit "$env:USERPROFILE\.claude\skills\"
```

Check that it is there:

```powershell
Test-Path "$env:USERPROFILE\.claude\skills\security-audit\SKILL.md"
```

It must print `True`. If it prints `False`, you were not in the
SecurityAuditX folder: repeat step 3 (the `cd` command) and step 4.

<details>
<summary><b>Only for one project instead of all of them? Open this.</b></summary>

First get your project's path:

1. Open your project folder in **File Explorer**.
2. Click the **address bar** at the top of the window (where the folder
   name is). It changes to the full path, for example
   `C:\Users\<your-name>\Projects\my-shop`.
3. Press **Ctrl+C** to copy it.

Then run these commands in PowerShell from the SecurityAuditX folder. In the
first line, paste your path between the quotes, replacing the example:

```powershell
$project = "C:\Users\<your-name>\Projects\my-shop"
New-Item -ItemType Directory -Force "$project\.claude\skills" | Out-Null
Copy-Item -Recurse skills\security-audit "$project\.claude\skills\"
Test-Path "$project\.claude\skills\security-audit\SKILL.md"
```

The last command must print `True`. The folders `.claude\skills` are
created for you inside your project.

</details>

#### Step 5. Use it

1. Close Claude Code if it is open.
2. Open Claude Code in the folder of the project you want to audit.
3. Type `/security-audit` and press Enter.

If `/security-audit` does not appear in the list, check that step 4 printed
`True` and that you started a **new** Claude Code session.

#### Update or remove

- **Update:** download the new version (step 3), delete the old copy with
  the command below, and repeat step 4.
- **Remove:**

  ```powershell
  Remove-Item -Recurse "$env:USERPROFILE\.claude\skills\security-audit"
  ```

## Usage

In Claude Code, from the root of the project you want to audit:

```
/security-audit                          full static audit, all applicable modules
/security-audit access-control           one module
/security-audit secrets-exposure
/security-audit payment-integrity
/security-audit authentication
/security-audit injection-testing configuration    several modules
/security-audit dynamic http://localhost:3000      also plan dynamic tests (asks first)
```

The words after `/security-audit` are passed to the skill as arguments;
the skill reads them and selects modules and mode. You can also ask in
plain language, and Claude will load the skill when it matches:

- "Audit this project for security issues before we release."
- "Check whether users can see other users' orders."
- "Look for leaked API keys, including in the Git history."
- "Can our checkout charge a customer twice if they double click?"

### Audit modes

| Mode | What it does | When |
|---|---|---|
| **Static** (default) | Reads code and configuration. Sends no requests. | Always allowed |
| **Dynamic** | Read-only requests to a running app | Only after you authorize it and name a local/dev/test/staging target |
| **Controlled** | Tests that change test data (concurrency, idempotency) | Only with specific confirmation, on an isolated local/dev/test environment |

More examples and the full dynamic-testing flow: [docs/usage.md](docs/usage.md).

## Example report

[examples/SECURITY-AUDIT.example.md](examples/SECURITY-AUDIT.example.md) is
a real output of `render_report.py` for the deliberately vulnerable
`express-shop` lab. It shows confirmed findings (proven by code review),
potential findings waiting for a dynamic test, and pending/blocked tests.
Excerpt:

```markdown
### SA-004: JWT decoded without signature verification

- **Module:** authentication
- **Status:** confirmed
- **Severity:** Critical
- **Why this severity:** Any client can forge a token with any user id and role, including admin.
- **Affected:** `src/app.js:19`
```

## Limitations

- **It does not replace a professional penetration test.** It helps you
  find common, high-impact problems early.
- Pattern scanners are heuristic. They miss vulnerabilities in code they do
  not recognize and produce leads that turn out to be false positives;
  Claude is instructed to read the code before classifying, but mistakes
  are possible. Review the report.
- Business-logic flaws (multi-step workflows, pricing rules) depend on
  Claude's reading of your code and are not covered by the scanners.
- Route detection is regex-based: dynamically registered routes and global
  middleware may be missed (the report treats "no guard seen" as a lead).
- Dependency audits (`npm audit`, `composer audit`, `pip-audit`) contact
  package registries, so they only run if you agree.
- No performance or load testing: this project is focused on security only.
- The automated tests run on Linux only. The Windows guide uses standard
  PowerShell commands but is not covered by CI.

## Security and responsible use

- Only audit applications you own or are explicitly allowed to test.
- Static Audit is the default. Dynamic and controlled tests need your
  explicit authorization, a non-production target and test data.
- The skill never: modifies your code, installs dependencies, deletes data,
  makes real payments, attacks external domains, scans networks, runs load
  or brute-force tests, uses credentials it finds, or sends your code or
  secrets to third parties.
- Reports can describe exploitable weaknesses. Do not commit
  `SECURITY-AUDIT.md` to a public repository (the provided `.gitignore`
  ignores it).
- The lab projects in `tests/fixtures/labs` are deliberately vulnerable.
  Never deploy them.

Full details: [docs/security-model.md](docs/security-model.md).

## Running the tests

```bash
python3 -m unittest discover -s tests/validation -t tests/validation -v
```

The tests cover file structure, `SKILL.md` validity, reference loading,
stack detection, pattern rules, secret detection and redaction, report
validation and rendering, error handling, safety refusals and dynamic tests
against a local lab server (bound to 127.0.0.1).

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). New
detection rules should come with a lab case that triggers them and a check
that the clean control project does not.

## License

[MIT](LICENSE)
