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

- [Claude Code](https://code.claude.com/docs) (plugins and skills).
- Python 3.10 or newer. Any of these commands may provide it: `python3`,
  `py -3` (Windows) or `python`; the skill uses the first one that works.
  CI tests Python 3.10, 3.12 and 3.14.
- Git (optional, for history scanning).
- Linux, macOS or Windows.

## Installation

There are two ways to install SecurityAuditX. Choose **one**:

| Option | How | Best for |
|---|---|---|
| [**1. Plugin**](#option-1-install-as-a-plugin-recommended) (recommended) | Two commands inside Claude Code | Most people. Same steps on Windows, macOS and Linux |
| [**2. Clone the repository**](#option-2-clone-the-repository) | Download the code with Git and copy one folder | If you want the source code on your computer, or prefer not to use plugins |

With both options the command is `/security-audit`.

> **Windows users:** install Python first. See
> [Windows step by step](#windows-step-by-step).

### Option 1: Install as a plugin (recommended)

**1.** Open a terminal (on Windows: **PowerShell**), start Claude Code by
typing `claude` and pressing **Enter**.

**2.** Inside Claude Code, type:

```
/plugin marketplace add s4tker/SecurityAuditX
```

**3.** Then type:

```
/plugin install securityauditx@securityauditx
```

Claude Code asks where to install it. Choose **user** to have it in all
your projects (recommended for most people).

**4.** Close Claude Code (type `/exit`) and open it again **inside the
folder of the project you want to audit**:

```bash
cd path/to/your/project
claude
```

**5.** Type the command:

```
/security-audit
```

The full name `/securityauditx:security-audit` also works. You only need
it if another skill or command on your computer is also called
`security-audit`. You can also just ask in plain language, for example
"audit this project for security issues", and Claude loads the skill by
itself.

> On Claude Code 2.1.275 or newer, steps 2 and 3 can be done in one line:
> `/plugin install securityauditx --marketplace s4tker/SecurityAuditX`

**Update:** type `/plugin`, open the **Installed** tab, select
`securityauditx` and choose **Update now**.
**Uninstall:** in the same place, choose **Uninstall**.

### Option 2: Clone the repository

You need [Git](https://git-scm.com/downloads). Check it with
`git --version`: it must print a version number.

#### Linux and macOS

**1. Download the code.** Open a terminal and run:

```bash
git clone https://github.com/s4tker/SecurityAuditX.git
cd SecurityAuditX
```

This creates a folder called `SecurityAuditX` in the current folder and
moves into it.

**2. Install the skill** for all your projects:

```bash
./install.sh --global
```

It copies `skills/security-audit` to `~/.claude/skills/security-audit`.
`~` means your home folder.

<details>
<summary><b>Only for one project instead of all of them? Open this.</b></summary>

```bash
./install.sh --project ~/Projects/my-shop
```

`~/Projects/my-shop` is an example: replace it with the folder of **your**
project. If you don't know the path:

- type `./install.sh --project ` (with a space at the end), then drag your
  project folder from the file manager (Finder on macOS) into the terminal
  window. The path is written for you. Press **Enter**.
- or open a terminal inside your project folder and run `pwd`. It prints
  the path; copy it.

The script creates the folders `.claude/skills/security-audit` inside your
project by itself.

</details>

**3. Check it:**

```bash
ls ~/.claude/skills/security-audit
```

You should see `SKILL.md` in the list.

**4. Use it.** Go to the project you want to audit, start Claude Code and
type the command:

```bash
cd path/to/your/project
claude
```

```
/security-audit
```

**Update:** go back to the `SecurityAuditX` folder and run:

```bash
git pull
./install.sh --global --update
```

(`--update` keeps the previous version as a backup.)

**Uninstall:** `rm -r ~/.claude/skills/security-audit`

#### Windows

Every command goes into **PowerShell**: click Start, type `PowerShell`,
open **Windows PowerShell**. To run a command, copy it from this page,
right-click inside the window to paste it, and press **Enter**.

**1. Download the code:**

```powershell
cd "$env:USERPROFILE\Documents"
git clone https://github.com/s4tker/SecurityAuditX.git
cd SecurityAuditX
```

This creates the folder `Documents\SecurityAuditX` and moves into it.
`$env:USERPROFILE` means "my user folder" (for example
`C:\Users\<your-name>`): write it exactly like that, PowerShell replaces it
with the right folder on each computer.

<details>
<summary><b>No Git? Download a ZIP instead.</b></summary>

1. Open https://github.com/s4tker/SecurityAuditX
2. Click the green **Code** button → **Download ZIP**.
3. In your **Downloads** folder, right-click `SecurityAuditX-main.zip` →
   **Extract All...** → **Extract**.
4. In PowerShell, move into the extracted folder:

   ```powershell
   cd "$env:USERPROFILE\Downloads\SecurityAuditX-main\SecurityAuditX-main"
   ```

</details>

Run `dir`: you should see `README.md` and a folder called `skills`.

**2. Install the skill** for all your projects:

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.claude\skills" | Out-Null
Copy-Item -Recurse skills\security-audit "$env:USERPROFILE\.claude\skills\"
```

<details>
<summary><b>Only for one project instead of all of them? Open this.</b></summary>

First get your project's path:

1. Open your project folder in **File Explorer**.
2. Click the **address bar** at the top of the window. It changes to the
   full path, for example `C:\Users\<your-name>\Projects\my-shop`.
3. Press **Ctrl+C** to copy it.

Then, in PowerShell from the SecurityAuditX folder, paste your path between
the quotes of the first line (replacing the example) and run:

```powershell
$project = "C:\Users\<your-name>\Projects\my-shop"
New-Item -ItemType Directory -Force "$project\.claude\skills" | Out-Null
Copy-Item -Recurse skills\security-audit "$project\.claude\skills\"
Test-Path "$project\.claude\skills\security-audit\SKILL.md"
```

The last command must print `True`.

</details>

**3. Check it:**

```powershell
Test-Path "$env:USERPROFILE\.claude\skills\security-audit\SKILL.md"
```

It must print `True`. If it prints `False`, you were not in the
SecurityAuditX folder: repeat the `cd` command of step 1 and step 2.

**4. Use it.** Go to the project you want to audit, start Claude Code and
type the command:

```powershell
cd "C:\path\to\your\project"
claude
```

```
/security-audit
```

**Update:** go back to the `SecurityAuditX` folder, run `git pull`, delete
the old copy (command below) and repeat step 2.

**Uninstall:**

```powershell
Remove-Item -Recurse "$env:USERPROFILE\.claude\skills\security-audit"
```

More details and options: [docs/installation.md](docs/installation.md).

### Windows step by step

No previous experience is needed. The only extra step on Windows is to
install Python, because the skill's scripts are written in Python.

**Step 1. Install Python**

1. Click the Start button, type `Microsoft Store` and open it.
2. Search for **Python 3.13** (or the newest Python 3 version listed).
3. Click **Get** or **Install** and wait until it finishes.

**Step 2. Check that Python works**

1. Click the Start button, type `PowerShell` and open **Windows
   PowerShell**. A window where you can type commands opens.
2. Type this and press **Enter**:

   ```powershell
   python3 --version
   ```

3. You should see something like `Python 3.13.5`. The first number must be
   3 and the second at least 10.

<details>
<summary><b>It did not work? Open this.</b></summary>

- **The Microsoft Store opens instead of showing a version:** Python is
  not installed yet. Go back to step 1.
- **"python3 is not recognized..."**: try `py -3 --version`. If that shows
  a version 3.10 or newer, everything is fine: the skill also works with
  `py`. This happens when Python was installed from python.org.
- **"py is not recognized..."** too: Python is not installed. Use the
  Microsoft Store (step 1). After installing, close PowerShell, open it
  again and repeat the check.
- **The version is lower than 3.10:** install a newer Python from the
  Microsoft Store.

</details>

**Step 3. Install SecurityAuditX**

Follow [Option 1: Install as a plugin](#option-1-install-as-a-plugin-recommended)
(recommended, two commands inside Claude Code) or
[Option 2: Clone the repository](#windows) (Windows instructions).

## Usage

In Claude Code, from the root of the project you want to audit:

```
/security-audit                                  full static audit, all applicable modules
/security-audit access-control                   one module
/security-audit secrets-exposure
/security-audit payment-integrity
/security-audit authentication
/security-audit injection-testing configuration  several modules
/security-audit dynamic http://localhost:3000    also plan dynamic tests (asks first)
```

Tip: type `/secu` and choose the command from the list that appears.

The words after the command are passed to the skill as arguments; the
skill reads them and selects modules and mode. You can also ask in plain
language, and Claude will load the skill when it matches:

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
- The automated tests run on Linux only; Windows is not covered by CI.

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
