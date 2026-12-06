#!/usr/bin/env python3
"""Static pattern scan for risky code in access control, authentication,
injection, configuration and payment logic.

Read-only. Every result has status "potential": a pattern match is a lead
for manual review or a dynamic test, never a confirmed vulnerability.

Usage:
    python3 scan_patterns.py <project-path> [--module ID ...] [--include-build]
                             [--output FILE]
    python3 scan_patterns.py --list-rules
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (  # noqa: E402
    MAX_LINE_CHARS, VERSION, emit, iter_files, read_text, redact_snippet, rel, resolve_project,
)
import detect_stack  # noqa: E402

JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}
PY = {".py"}
PHP = {".php"}
TPL = {".html", ".htm", ".jinja", ".jinja2", ".j2", ".ejs", ".hbs", ".twig"}
CONF = {".json", ".yml", ".yaml", ".env", ".ini", ".conf", ".cfg", ".toml", ".xml"}
ALL_CODE = JS | PY | PHP
MODULES = ["access-control", "authentication", "injection-testing", "configuration", "payment-integrity"]

COMMENT_RE = re.compile(r"^\s*(//|#(?!\[)|\*|/\*|<!--)")


def R(rule_id, module, title, exts, pattern, severity, confidence, cwe, advice, file_absent=None, flags=0,
      context_before=None, context_lines=6, file_present=None):
    """context_before: regex that must match one of the previous context_lines lines.
    file_absent / file_present: regex that must be absent / present in the whole file."""
    return {
        "id": rule_id, "module": module, "title": title, "exts": exts,
        "regex": re.compile(pattern, flags), "severity_hint": severity,
        "confidence": confidence, "cwe": cwe, "advice": advice,
        "file_absent": re.compile(file_absent, re.I) if file_absent else None,
        "file_present": re.compile(file_present, re.I) if file_present else None,
        "context_before": re.compile(context_before) if context_before else None,
        "context_lines": context_lines,
    }


RULES = [
    # ---------------- access control ----------------
    R("AC-OBJECT-BY-REQUEST-ID", "access-control", "Object loaded by an ID taken from the request",
      JS, r"\b(?:findById|findByPk|findOne|findUnique|findFirst|getById|get)\s*\(\s*\{?[^)]{0,60}req(?:uest)?\.(?:params|query|body)\.\w*id\b",
      "medium", "low", "CWE-639",
      "Check that the handler also verifies the object belongs to the current user (IDOR/BOLA). Confirm with a two-user test."),
    R("AC-OBJECT-BY-REQUEST-ID", "access-control", "Object loaded by an ID taken from the request",
      JS, r"\b(?:findById|findOne|findOneBy|findUnique|findByPk|getById)\s*\(\s*\{?\s*(?:id\s*:?\s*)?(?:\+?\s*)?(?:id|params\.id|userId|orderId|\w+Id)\s*[,)}]",
      "medium", "low", "CWE-639",
      "Check ownership: the query should be scoped to the authenticated user (e.g. where: { id, ownerId: user.id })."),
    R("AC-OBJECT-BY-REQUEST-ID", "access-control", "Object loaded by an ID taken from the request",
      JS, r"\{\s*where\s*:\s*\{\s*id\s*:\s*[+\w.()]+\s*\}\s*\}",
      "medium", "low", "CWE-639",
      "The query filters only by id. Check that ownership is enforced elsewhere (guard, policy, service)."),
    R("AC-OBJECT-BY-REQUEST-ID", "access-control", "Object loaded by an ID taken from the request",
      PY, r"\.(?:query\.get|query\.get_or_404|get_or_404|get_object_or_404|objects\.get)\s*\(\s*(?:\w+\s*,\s*)?(?:id|\w+_id|pk=\w+|id=\w+)",
      "medium", "low", "CWE-639",
      "Check that the object is filtered by the current user, not only by its ID."),
    R("AC-OBJECT-BY-REQUEST-ID", "access-control", "Object loaded by an ID taken from the request",
      PHP, r"::(?:find|findOrFail|where\(\s*['\"]id['\"]\s*,)\s*\(?\s*\$(?:id|request|\w+Id)\b",
      "medium", "low", "CWE-639",
      "Check for a policy/Gate (authorize()) or a query scoped to auth()->id()."),
    R("AC-ROLE-FROM-CLIENT", "access-control", "Role or privilege flag read from client input",
      ALL_CODE, r"(?:req\.(?:body|query)|request\.(?:json|form|args|get_json\(\))|\$request->(?:input|get)\(|\$_(?:POST|GET|REQUEST))\s*[\[.(]?\s*['\"]?(?:role|roles|is_?admin|isAdmin|permissions?|is_?staff|user_?type)\b",
      "high", "medium", "CWE-269",
      "Privilege fields must never be accepted from the client. Test vertical escalation by sending role=admin."),
    R("AC-MASS-ASSIGNMENT", "access-control", "Whole request body written to a model (mass assignment)",
      JS, r"(?:Object\.assign\(\s*\w+\s*,\s*req\.body\)|\.(?:update|create|save|insert|updateOne|findByIdAndUpdate)\s*\([^)]*\breq\.body\s*[,)]|\.\.\.req\.body|\.(?:save|update|create|insert)\s*\(\s*\{[^}]*\.\.\.(?:body|dto|data|input|payload)\b)",
      "medium", "medium", "CWE-915",
      "Whitelist writable fields (DTO with validation). Test by adding role/ownerId/price fields to the request."),
    R("AC-MASS-ASSIGNMENT", "access-control", "Whole request body written to a model (mass assignment)",
      PHP, r"(?:->(?:update|create|fill|forceFill)\(\s*\$request->all\(\)|::create\(\s*\$request->all\(\)|\$guarded\s*=\s*\[\s*\])",
      "medium", "medium", "CWE-915",
      "Use $request->validated() or $fillable. Test by adding privileged fields to the request."),
    R("AC-MASS-ASSIGNMENT", "access-control", "Whole request body written to a model (mass assignment)",
      PY, r"(?:\*\*request\.(?:json|form|get_json\(\))|setattr\(\s*\w+\s*,\s*\w+\s*,\s*request\.)",
      "medium", "medium", "CWE-915",
      "Whitelist writable fields with a schema (marshmallow/pydantic)."),
    R("AC-CLIENT-SIDE-ONLY-GUARD", "access-control", "UI hides an element based on a role check",
      JS | TPL, r"(?:\*ngIf=\"[^\"]*(?:isAdmin|role|hasRole|canEdit)|\{\s*(?:user\.)?(?:isAdmin|role\s*===?)[^}]*&&|v-if=\"[^\"]*(?:isAdmin|role))",
      "informational", "low", "CWE-602",
      "Hiding UI is not access control. Verify the matching API endpoint enforces the same rule on the server."),

    # ---------------- authentication ----------------
    R("AUTH-JWT-NO-VERIFY", "authentication", "JWT decoded without signature verification",
      JS | PY, r"(?:jwt\.decode\([^)]*(?:verify_signature['\"]?\s*:\s*False|verify\s*=\s*False)|algorithms\s*[:=]\s*\[[^\]]*['\"]none['\"]|jwt\.decode\(\s*\w+\s*\)|jwtService\.decode\()",
      "high", "medium", "CWE-347",
      "Use jwt.verify / jwtService.verify with an explicit algorithm list. Test with a token whose signature is altered."),
    R("AUTH-HARDCODED-JWT-SECRET", "authentication", "JWT signed or verified with a literal secret",
      JS | PY | PHP, r"(?:jwt\.(?:sign|verify|encode|decode)\s*\([^)]*,\s*['\"][^'\"]{4,}['\"]|secret(?:OrPrivateKey)?\s*:\s*['\"][^'\"]{4,}['\"])",
      "high", "medium", "CWE-798",
      "Load the secret from the environment or a secret manager; rotate it if it was committed."),
    R("AUTH-INSECURE-COOKIE", "authentication", "Session/auth cookie without HttpOnly or Secure",
      ALL_CODE | CONF, r"(?i)(?:httpOnly\s*[:=]\s*false|\bsecure\s*[:=]\s*false|SESSION_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False|['\"](?:secure|http_only)['\"]\s*=>\s*false|SESSION_SECURE_COOKIE\s*=\s*false)",
      "medium", "medium", "CWE-614",
      "Set HttpOnly, Secure and SameSite on session cookies. Verify in a real response with the browser or curl -I."),
    R("AUTH-TOKEN-IN-LOCALSTORAGE", "authentication", "Auth token stored in localStorage/sessionStorage",
      JS, r"(?:local|session)Storage\.setItem\(\s*['\"`][^'\"`]*(?:token|jwt|auth|session)[^'\"`]*['\"`]",
      "low", "high", "CWE-922",
      "Any XSS can read it. Prefer HttpOnly cookies, or document the accepted risk."),
    R("AUTH-WEAK-HASH", "authentication", "Weak hash used near a password",
      ALL_CODE, r"(?i)(?:md5|sha1)\s*\(.*passw|passw.*(?:md5|sha1)\s*\(|createHash\(\s*['\"](?:md5|sha1)['\"]\)[^;]*passw|hashlib\.(?:md5|sha1)\([^)]*passw",
      "high", "medium", "CWE-916",
      "Use bcrypt, argon2 or scrypt (password_hash() in PHP)."),
    R("AUTH-PLAINTEXT-PASSWORD-COMPARE", "authentication", "Password compared as plain text",
      ALL_CODE, r"(?i)(?:\.password\s*===?\s*(?:req|request|\$request|password)|password\s*===?\s*(?:user|row|account)\.password|\$user->password\s*===?\s*\$)",
      "high", "medium", "CWE-256",
      "Store password hashes and compare with bcrypt.compare / password_verify / check_password_hash."),
    R("AUTH-INSECURE-RANDOM-TOKEN", "authentication", "Non-cryptographic random used for a token or code",
      ALL_CODE, r"(?i)(?:token|otp|reset|nonce|verification|secret)\w*\s*[:=][^;\n]*(?:Math\.random\(\)|\brandom\.(?:random|randint|choice|choices)\(|\b(?:rand|mt_rand|uniqid)\()",
      "medium", "low", "CWE-338",
      "Use crypto.randomBytes / secrets.token_urlsafe / random_bytes for tokens, OTPs and reset links."),

    # ---------------- injection ----------------
    R("INJ-SQL-STRING-BUILD", "injection-testing", "SQL built with string concatenation or interpolation",
      JS, r"(?i)(?:\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:`[^`]*\$\{|\"[^\"]*(?:select|insert|update|delete)[^\"]*\"\s*\+|'[^']*(?:select|insert|update|delete)[^']*'\s*\+))|(?:\$queryRawUnsafe|\$executeRawUnsafe)\(",
      "high", "medium", "CWE-89",
      "Use parameterized queries (?, $1) or the ORM query builder. Confirm with a harmless payload such as a single quote and observe SQL errors."),
    R("INJ-SQL-STRING-BUILD", "injection-testing", "SQL built with string concatenation or interpolation",
      PY, r"(?i)(?:execute|executemany|raw|text)\s*\(\s*(?:f['\"][^'\"]*(?:select|insert|update|delete|where)|\"[^\"]*(?:select|insert|update|delete|where)[^\"]*\"\s*(?:%|\+|\.format)|'[^']*(?:select|insert|update|delete|where)[^']*'\s*(?:%|\+|\.format))",
      "high", "medium", "CWE-89",
      "Pass parameters separately: cursor.execute(sql, (value,)) or SQLAlchemy bound parameters."),
    R("INJ-SQL-STRING-BUILD", "injection-testing", "SQL built with string concatenation or interpolation",
      PHP, r"(?i)(?:(?:mysqli_query|->query|->exec|DB::(?:select|statement|unprepared)|DB::raw|(?:where|order|select|having)Raw)\s*\([^;]*(?:\.\s*\$|\"[^\"]*\$\w|\{\$))",
      "high", "medium", "CWE-89",
      "Use bindings: DB::select('... ?', [$v]) or Eloquent. Confirm with a harmless payload."),
    R("INJ-COMMAND", "injection-testing", "OS command built from variable input",
      JS, r"(?:\b(?:exec|execSync|spawn|spawnSync)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+|\w+\s*\+)|shell\s*:\s*true)",
      "critical", "medium", "CWE-78",
      "Use execFile/spawn with an argument array and no shell. Confirm only with a harmless marker (e.g. `;echo SA_MARKER`)."),
    R("INJ-COMMAND", "injection-testing", "OS command built from variable input",
      PY, r"(?:os\.(?:system|popen)\s*\(|subprocess\.\w+\([^)]*shell\s*=\s*True|commands\.getoutput\()",
      "critical", "medium", "CWE-78",
      "Use subprocess.run([...]) with shell=False and validated arguments."),
    R("INJ-COMMAND", "injection-testing", "OS command built from variable input",
      PHP, r"\b(?:shell_exec|system|exec|passthru|popen|proc_open)\s*\([^)]*\$|`[^`]*\$\w+[^`]*`",
      "critical", "medium", "CWE-78",
      "Avoid shell calls; otherwise use escapeshellarg() on every argument."),
    R("INJ-CODE-EVAL", "injection-testing", "Dynamic code evaluation",
      ALL_CODE, r"(?:\beval\s*\(\s*(?!['\"`][^'\"`]*['\"`]\s*\))|new\s+Function\s*\(|\bexec\s*\(\s*(?:compile|request|input)|\bassert\s*\(\s*\$)",
      "high", "low", "CWE-95",
      "Remove eval of input. Check whether any user-controlled value can reach this call."),
    R("INJ-PATH-TRAVERSAL", "injection-testing", "File path built from request input",
      JS, r"(?:readFile|readFileSync|createReadStream|sendFile|download|unlink|writeFile|access|stat)\w*\s*\([^)]*req\.(?:params|query|body)",
      "high", "medium", "CWE-22",
      "Resolve the path and check it stays inside the allowed directory. Confirm with ../ on a test file only."),
    R("INJ-PATH-TRAVERSAL", "injection-testing", "File path built from request input",
      PY, r"(?:open|send_file|send_from_directory|FileResponse|os\.path\.join)\s*\([^)]*request\.(?:args|form|values|json|files|GET|POST)",
      "high", "medium", "CWE-22",
      "Use safe_join/werkzeug.utils.secure_filename and check the resolved path."),
    R("INJ-PATH-TRAVERSAL", "injection-testing", "File path built from request input",
      PHP, r"(?:include|require|include_once|require_once|file_get_contents|fopen|readfile|file|unlink|Storage::get)\s*\(?[^;]*(?:\$_(?:GET|POST|REQUEST)|\$request->)",
      "high", "medium", "CWE-22",
      "Map identifiers to paths server-side; never include files named by the client."),
    R("INJ-XSS-RAW-HTML", "injection-testing", "Raw HTML rendering that bypasses escaping",
      JS | TPL, r"(?:dangerouslySetInnerHTML|bypassSecurityTrust(?:Html|Script|Url|ResourceUrl|Style)|\.innerHTML\s*=|\.outerHTML\s*=|document\.write\(|insertAdjacentHTML\(|v-html=|\[innerHTML\]=|\{@html\s)",
      "medium", "medium", "CWE-79",
      "Check whether user data reaches this sink. Confirm with a harmless marker such as <b>SA</b> or <img src=x onerror=console.log('SA')> in a test environment."),
    R("INJ-XSS-RAW-HTML", "injection-testing", "Raw HTML rendering that bypasses escaping",
      PY | TPL, r"(?:\|\s*safe\b|Markup\s*\(|render_template_string\s*\(|mark_safe\s*\(|\{%\s*autoescape\s+false)",
      "medium", "medium", "CWE-79",
      "render_template_string with user input can also mean template injection (SSTI). Confirm with {{7*7}} in a test environment."),
    R("INJ-XSS-RAW-HTML", "injection-testing", "Raw HTML rendering that bypasses escaping",
      PHP | TPL, r"(?:\{!!.*!!\}|echo\s+\$_(?:GET|POST|REQUEST)|print\s+\$_(?:GET|POST|REQUEST)|<\?=\s*\$_(?:GET|POST|REQUEST))",
      "medium", "medium", "CWE-79",
      "Use {{ }} in Blade or htmlspecialchars()."),
    R("INJ-DESERIALIZATION", "injection-testing", "Unsafe deserialization",
      PY, r"(?:pickle\.loads?\(|cPickle\.loads?\(|yaml\.load\((?![^)]*SafeLoader)|yaml\.unsafe_load\(|marshal\.loads\(|jsonpickle\.decode\()",
      "high", "medium", "CWE-502",
      "Never deserialize untrusted data with pickle/yaml.load. Use json or yaml.safe_load."),
    R("INJ-DESERIALIZATION", "injection-testing", "Unsafe deserialization",
      PHP, r"\bunserialize\s*\(\s*(?:\$_|\$request|base64_decode|\$\w+)",
      "high", "medium", "CWE-502",
      "Use json_decode, or unserialize with ['allowed_classes' => false]."),
    R("INJ-DESERIALIZATION", "injection-testing", "Unsafe deserialization",
      JS, r"(?:require\(\s*['\"]node-serialize['\"]\)|\.unserialize\s*\()",
      "high", "medium", "CWE-502",
      "node-serialize executes functions in payloads. Replace with JSON.parse."),
    R("INJ-NOSQL-OPERATOR", "injection-testing", "Request object passed directly into a NoSQL query",
      JS, r"\.(?:find|findOne|update\w*|delete\w*|count\w*)\s*\(\s*(?:req\.(?:body|query)\s*[,)]|\{[^}]*:\s*req\.(?:body|query)\.\w+\s*[,}])",
      "medium", "low", "CWE-943",
      "Objects such as {\"$ne\": null} can change the query. Cast inputs to strings or validate with a schema."),

    # ---------------- configuration ----------------
    R("CFG-CORS-PERMISSIVE", "configuration", "Permissive CORS policy",
      ALL_CODE | CONF, r"(?i)(?:Access-Control-Allow-Origin['\"]?\s*[,:]\s*['\"]\*|\bcors\(\s*\)|origin\s*:\s*(?:true|['\"]\*['\"])|CORS\(\s*app\s*\)|['\"]allowed_origins['\"]\s*=>\s*\[\s*['\"]\*|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|enableCors\(\s*\))",
      "medium", "medium", "CWE-942",
      "Allow only known origins. Wildcard plus credentials, or a reflected Origin with credentials, is high severity. Verify with an Origin header test."),
    R("CFG-DEBUG-ENABLED", "configuration", "Debug mode enabled",
      PY | PHP | CONF | JS, r"(?:app\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True|APP_DEBUG\s*=\s*true|['\"]debug['\"]\s*=>\s*true|FLASK_DEBUG\s*=\s*1|app\.debug\s*=\s*True)",
      "high", "medium", "CWE-489",
      "Debug mode can expose stack traces, config and (Werkzeug) an interactive console. Confirm the production configuration disables it."),
    R("CFG-ERROR-DETAILS-LEAK", "configuration", "Error details returned to the client",
      JS | PY | PHP, r"(?:res\.(?:send|json|status\(\d+\)\.(?:send|json))\(\s*(?:err|error|e)(?:\.stack|\.message)?\s*\)|(?:err|error)\.stack[^\n]*res\.|traceback\.format_exc\(\)|return\s+str\(e\)|->getTraceAsString\(\))",
      "low", "medium", "CWE-209",
      "Return a generic message; log details server-side. Confirm by triggering a handled error in a test environment."),
    R("CFG-TLS-VERIFY-DISABLED", "configuration", "TLS certificate verification disabled",
      ALL_CODE | CONF, r"(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|verify\s*=\s*False|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|['\"]verify['\"]\s*=>\s*false)",
      "medium", "high", "CWE-295",
      "Keep certificate verification on; use a custom CA bundle if needed."),
    R("CFG-SOURCEMAP-PRODUCTION", "configuration", "Source maps enabled in build configuration",
      CONF | JS, r"(?:\"sourceMap\"\s*:\s*true|productionSourceMap\s*:\s*true|devtool\s*:\s*['\"](?:source-map|eval-source-map|inline-source-map)['\"]|build\s*:\s*\{[^}]*sourcemap\s*:\s*true|GENERATE_SOURCEMAP\s*=\s*true)",
      "low", "low", "CWE-540",
      "Check that this applies to the production build. Public source maps reveal original source code and comments."),
    R("CFG-XPOWEREDBY", "configuration", "Framework banner not disabled",
      JS, r"\bexpress\(\)",
      "informational", "low", "CWE-200",
      "Express sends X-Powered-By unless app.disable('x-powered-by') or helmet is used.",
      file_absent=r"x-powered-by|helmet"),

    # ---------------- payment integrity ----------------
    R("PAY-NO-IDEMPOTENCY-KEY", "payment-integrity", "Payment created without an idempotency key",
      ALL_CODE, r"(?:charges\.create|paymentIntents\.create|checkout\.sessions\.create|refunds\.create|Charge::create|PaymentIntent::create|Refund::create|stripe\.(?:Charge|PaymentIntent|Refund)\.create|orders\.create\()",
      "high", "low", "CWE-837",
      "Pass an idempotency key derived from the order, and guard the order state server-side. Confirm with a concurrency test in a sandbox.",
      file_absent=r"idempoten"),
    R("PAY-WEBHOOK-NO-SIGNATURE", "payment-integrity", "Payment webhook handler without signature verification",
      ALL_CODE, r"(?i)(?:(?:post|route|Route::post)\s*\(\s*['\"][^'\"]*webhook[^'\"]*['\"]|@(?:app|bp|\w+)\.(?:route|post)\(\s*['\"][^'\"]*webhook|@Post\(\s*['\"][^'\"]*webhook)",
      "high", "low", "CWE-345",
      "Verify the provider signature (stripe.webhooks.constructEvent, Webhook::constructEvent) and deduplicate by event ID.",
      file_absent=r"constructEvent|construct_event|verify_?signature|verifyWebhook|Stripe-Signature|hmac|webhook_?secret|whsec"),
    R("PAY-AMOUNT-FROM-CLIENT", "payment-integrity", "Payment amount or price taken from the client",
      ALL_CODE, r"(?i)(?:amount|price|total|unit_amount)['\"]?\s*(?:[:=]|=>)\s*(?:Number\(|parseInt\(|parseFloat\(|float\(|int\()?\s*(?:req\.(?:body|query)|request\.(?:json|form|args|get_json\(\))|\$request->(?:input|get)\(|\$_(?:POST|GET|REQUEST))",
      "high", "medium", "CWE-602",
      "Compute the amount on the server from the product/order. Test by sending a modified amount in a sandbox."),
    R("PAY-STATE-NOT-CHECKED", "payment-integrity", "Order marked as paid without visible state check or lock",
      ALL_CODE, r"(?i)(?:status\s*[:=]\s*['\"]paid['\"]|->status\s*=\s*['\"]paid['\"]|\.paid\s*=\s*(?:true|True)|markAsPaid\()",
      "medium", "low", "CWE-362",
      "Check-then-update without a transaction/row lock or conditional UPDATE ... WHERE status='pending' allows double processing.",
      file_absent=r"forUpdate|FOR UPDATE|lockForUpdate|with_for_update|transaction|isolationLevel|WHERE[^\n]*status|updateMany\(\s*\{\s*where[^}]*status|idempoten"),

]


def project_level_checks(root: Path, stack: dict) -> list[dict]:
    """Checks that depend on which libraries are (not) installed."""
    results = []
    libs = set(stack.get("security_libraries", []))
    fws = set(stack.get("frameworks", []))

    def add(rule_id, module, title, severity, advice, cwe):
        results.append({
            "rule_id": rule_id, "module": module, "title": title, "file": None, "line": None,
            "snippet": None, "severity_hint": severity, "confidence": "low", "cwe": cwe,
            "status": "potential", "advice": advice,
        })

    if "Express" in fws and "NestJS" not in fws and "helmet" not in libs:
        add("CFG-NO-SECURITY-HEADERS-LIB", "configuration", "Express app without helmet", "low",
            "Security headers may be missing. Verify real response headers (CSP, HSTS, X-Content-Type-Options, frame-ancestors).", "CWE-693")
    if "NestJS" in fws and "helmet" not in libs:
        add("CFG-NO-SECURITY-HEADERS-LIB", "configuration", "NestJS app without helmet", "low",
            "Verify real response headers; NestJS does not set security headers by default.", "CWE-693")
    if "Flask" in fws and "Flask-Talisman" not in libs:
        add("CFG-NO-SECURITY-HEADERS-LIB", "configuration", "Flask app without Flask-Talisman", "low",
            "Verify real response headers or check for an after_request hook that sets them.", "CWE-693")
    rate_libs = {"express-rate-limit", "rate-limiter-flexible", "@nestjs/throttler", "Flask-Limiter"}
    backends = fws & {"Express", "NestJS", "Flask", "Fastify", "Koa", "FastAPI", "Django"}
    if backends and not (libs & rate_libs):
        add("CFG-NO-RATE-LIMIT-LIB", "configuration", "No rate-limiting library detected", "medium",
            "Login, password reset and payment endpoints need rate limits. The limit may live in a proxy/WAF: confirm before reporting.", "CWE-307")
    if stack.get("risky_libraries"):
        add("INJ-RISKY-DEPENDENCY", "injection-testing",
            f"Risky dependency: {', '.join(stack['risky_libraries'])}", "high",
            "Check whether untrusted input reaches this library.", "CWE-502")
    return results


def scan(root: Path, modules: set[str], include_build: bool) -> tuple[list[dict], int]:
    findings = []
    files_scanned = 0
    rules = [r for r in RULES if r["module"] in modules]
    for path in iter_files(root, include_build=include_build):
        suffix = path.suffix.lower()
        name = path.name.lower()
        if name.startswith(".env"):
            suffix = ".env"
        applicable = [r for r in rules if suffix in r["exts"]]
        if not applicable:
            continue
        text = read_text(path)
        if text is None:
            continue
        files_scanned += 1
        relpath = rel(path, root)
        lines = text.splitlines()
        seen = set()
        for rule in applicable:
            if rule["file_absent"] is not None and rule["file_absent"].search(text):
                continue
            if rule["file_present"] is not None and not rule["file_present"].search(text):
                continue
            for lineno, line in enumerate(lines, 1):
                if len(line) > MAX_LINE_CHARS or COMMENT_RE.match(line):
                    continue
                if rule["regex"].search(line):
                    ctx = rule["context_before"]
                    if ctx is not None and not any(
                            ctx.search(prev) for prev in lines[max(0, lineno - 1 - rule["context_lines"]): lineno - 1]):
                        continue
                    key = (rule["id"], lineno)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append({
                        "rule_id": rule["id"], "module": rule["module"], "title": rule["title"],
                        "file": relpath, "line": lineno, "snippet": redact_snippet(line),
                        "severity_hint": rule["severity_hint"], "confidence": rule["confidence"],
                        "cwe": rule["cwe"], "status": "potential", "advice": rule["advice"],
                    })
    return findings, files_scanned


def main() -> None:
    parser = argparse.ArgumentParser(description="Static pattern scan (read-only). Results are leads, not confirmed vulnerabilities.")
    parser.add_argument("project", nargs="?", help="Path to the project to audit")
    parser.add_argument("--module", action="append", choices=MODULES,
                        help="Limit to one module (repeatable). Default: all")
    parser.add_argument("--include-build", action="store_true", help="Also scan build output (dist/, build/)")
    parser.add_argument("--list-rules", action="store_true", help="Print the rule catalogue and exit")
    parser.add_argument("--output", help="Write JSON here (must be outside the project)")
    args = parser.parse_args()

    if args.list_rules:
        catalogue = {}
        for r in RULES:
            catalogue.setdefault(r["id"], {"module": r["module"], "title": r["title"], "cwe": r["cwe"],
                                           "severity_hint": r["severity_hint"], "confidence": r["confidence"]})
        print(json.dumps(catalogue, indent=2))
        return
    if not args.project:
        parser.error("project path is required")
    root = resolve_project(args.project)
    modules = set(args.module or MODULES)
    stack = detect_stack.detect(root)
    findings, files_scanned = scan(root, modules, args.include_build)
    findings += [f for f in project_level_checks(root, stack) if f["module"] in modules]
    by_module = {}
    for f in findings:
        by_module[f["module"]] = by_module.get(f["module"], 0) + 1
    emit({
        "tool": "security-audit/scan_patterns",
        "version": VERSION,
        "project": str(root),
        "note": "Every result is a lead (status: potential). Read the code and confirm before reporting.",
        "modules": sorted(modules),
        "files_scanned": files_scanned,
        "summary": by_module,
        "findings": findings,
    }, args.output, root)


if __name__ == "__main__":
    main()
