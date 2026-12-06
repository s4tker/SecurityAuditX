# Module E: Injection Testing

Goal: find places where input changes the meaning of a query, command,
path, template or object.

Covers: SQL injection, NoSQL operator injection, XSS (reflected, stored,
DOM), command injection, path traversal, template injection (SSTI),
insecure deserialization, input validation and sanitization.

## Rule for payloads

**Only harmless detection payloads.** Never `DROP`, `DELETE`, `UPDATE`,
`rm`, `shutdown`, file writes, out-of-band callbacks to external hosts, or
anything that reads real secrets. Examples of acceptable markers:

| Type | Harmless probe | What indicates a problem |
|---|---|---|
| SQL | `'` , `"`, `1' AND '1'='1` vs `1' AND '1'='2` on a **test** record | SQL error, or different results for true/false conditions |
| NoSQL | `{"$ne": null}` in a JSON field (test account) | Login/filter bypass on test data |
| XSS | `<b>SA_MARKER</b>`, `"><svg onload=console.log('SA')>` | Marker rendered as HTML / script runs in the test browser |
| Command | `;echo SA_MARKER` , `$(echo SA_MARKER)` | `SA_MARKER` in the response |
| Path traversal | `../` + a file known to exist and harmless in the test environment (e.g. the app's own `package.json`) | Content outside the intended directory. Requires `allow_dotdot_paths` in scope |
| SSTI | `{{7*7}}`, `${7*7}` | `49` in output |

Dynamic injection probes are Mode 2 when they only read, Mode 3 if the
endpoint writes (stored XSS on a test record).

## Static analysis: trace source → sink

Sources: `req.params/query/body/headers/cookies`, `request.args/form/json`,
`$request->input()`, `$_GET/$_POST`, URL fragments, `postMessage`, uploaded
file names and contents, data from other users (stored).

Sinks and safe alternatives:

| Sink | Unsafe | Safe |
|---|---|---|
| SQL | string concat / f-string / template literal; `$queryRawUnsafe`; `DB::raw`, `whereRaw` with variables | placeholders; ORM builders; `$queryRaw` tagged template |
| Identifiers (`ORDER BY`, column names) | user value inserted directly | allow-list mapping |
| Shell | `exec`, `os.system`, `shell=True`, `shell_exec`, backticks | `execFile`/`spawn` with arrays, `subprocess.run([...])`, `escapeshellarg` |
| File paths | `path.join(base, input)` without check, `include $_GET[...]` | resolve and check prefix; IDs mapped to files |
| HTML | `innerHTML`, `dangerouslySetInnerHTML`, `bypassSecurityTrust*`, `v-html`, `|safe`, `{!! !!}`, `Markup()` | framework escaping; DOMPurify for rich text |
| Templates | `render_template_string(input)`, user-controlled template names | static templates with variables |
| Deserialization | `pickle.loads`, `yaml.load` (unsafe loader), `unserialize`, `node-serialize` | JSON; `yaml.safe_load`; `allowed_classes => false` |
| Code | `eval`, `new Function`, `vm.runInContext` with input | remove |

For each scanner lead (`INJ-*` rules), answer: can user-controlled data
reach this sink, through which path, after which validation? Only then is it
"potential" (reachable) or "false positive" (constant input, validated by an
allow-list, cast to integer, etc.). A sink proven reachable by reading the
code with no validation can be **confirmed by code review**, recorded as
such in `verification`; for high/critical impact prefer a harmless dynamic
proof.

Framework notes:
- Angular escapes by default; risk is `bypassSecurityTrust*`, `[innerHTML]`
  with sanitizer bypass, and server-side rendering of templates.
- React escapes by default; risk is `dangerouslySetInnerHTML`, `href` with
  `javascript:` URLs from user data, and SSR injection of JSON state.
- Laravel `{{ }}` escapes; `{!! !!}` does not. Eloquent is parameterized;
  `*Raw` methods are not.
- Flask/Jinja2 autoescapes `.html` templates; `|safe`, `Markup`,
  `render_template_string` are the risks.
- NestJS: check `ValidationPipe` with `whitelist: true` on DTOs.

## Validation and sanitization

Check that inputs are validated server-side (types, length, format,
allow-lists): Joi/zod/class-validator, Laravel `validate()`, marshmallow/
pydantic/WTForms. Missing validation alone is Low/Informational unless it
enables one of the sinks above.

## Severity guide

| Situation | Typical severity |
|---|---|
| Command injection or unsafe deserialization reachable from input | Critical |
| SQL injection reachable (any data read) | Critical/High |
| Path traversal reading arbitrary files | High |
| Stored XSS; SSTI | High |
| Reflected/DOM XSS | Medium |
| Sink present but input is constant/validated | False positive |
