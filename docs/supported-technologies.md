# Supported Technologies

"Tested" means there is a lab project in `tests/fixtures/labs` and
automated tests that check detection, routes and rules for it.

| Technology | Detection | Routes | Specific rules | Tested lab |
|---|---|---|---|---|
| Node.js | `package.json` | - | yes | `express-shop` |
| Express | `express` dependency | `app/router.get(...)` | yes | `express-shop`, `clean-express` |
| NestJS | `@nestjs/core`, `nest-cli.json` | `@Controller` + `@Get/...` | yes | `nest-angular` |
| Angular | `@angular/core`, `angular.json` | `Routes` arrays (client routes) | yes | `nest-angular` |
| React | `react` dependency | `<Route path>` (client routes) | yes | `react-spa` |
| PHP | `.php` files | - | yes | `laravel-orders` |
| Laravel | `laravel/framework`, `artisan` | `Route::get(...)` | yes | `laravel-orders` |
| Python | `.py` files, requirements | - | yes | `flask-notes` |
| Flask | `flask` dependency | `@app.route(...)` | yes | `flask-notes` |

Detected, with generic checks only (no lab, fewer hints): Next.js, Vue,
Svelte, Fastify, Koa, Django, FastAPI, Symfony, Slim. The six audit modules
still apply; route listing and framework hints may be incomplete.

Also detected: databases (PostgreSQL, MySQL, SQLite, MongoDB, Redis), ORMs
(Prisma, TypeORM, Sequelize, Knex, Drizzle, SQLAlchemy, Eloquent),
authentication libraries (JWT libraries, Passport, sessions, Flask-Login,
Sanctum, Passport, Fortify), payment SDKs (Stripe, PayPal, Braintree,
Mercado Pago, Adyen) and security libraries (helmet, cors, rate limiters,
Flask-Talisman, CSRF).

## When something is not supported

- A module that does not apply is reported as **not applicable** with a
  reason (for example, no payment code).
- A check that could not be performed is **not verified**, with what was
  missing.
- Claude still reads the code manually; the scripts are aids, not the whole
  audit.

## Adding a technology

See [CONTRIBUTING.md](../CONTRIBUTING.md): add detection in
`detect_stack.py`, route patterns in `list_routes.py`, rules in
`scan_patterns.py`, notes in `references/technologies.md`, and a small lab
with tests.
