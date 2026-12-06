# Technology Notes

Where to look first in each supported stack. `detect_stack.py` finds them;
these notes say what to read. If a technology is not listed here the audit
still applies: use the module references and say in the report that
framework-specific hints were not available.

## Node.js / Express

- Entry: `package.json` `main`/`scripts.start`, `app.js`, `server.js`, `src/index.*`.
- Middleware order matters: auth applied with `app.use` before routers
  protects everything after it.
- Security libs: `helmet`, `cors`, `express-rate-limit`, `csurf` (deprecated),
  `express-session` options, `cookie-parser`.
- Data: `mysql2`, `pg`, `mongoose`, `sequelize`, `knex`, `prisma`, `typeorm`.
- Error handler: `app.use((err, req, res, next) => ...)`.

## NestJS

- `main.ts`: `enableCors`, `helmet`, `ValidationPipe({ whitelist: true, forbidNonWhitelisted: true })`,
  global guards (`app.useGlobalGuards`) and `APP_GUARD` providers in modules.
- Controllers: `@Controller`, `@Get/@Post...`, `@UseGuards`, `@Roles`,
  custom `@Public()` decorators that skip global guards.
- Services: TypeORM/Prisma queries scoped to `user.id`?
- DTOs with `class-validator`; entities returned directly may leak fields
  (use `ClassSerializerInterceptor` + `@Exclude`).

## Angular

- `angular.json` production configuration: `sourceMap`, `optimization`.
- `src/environments/environment*.ts`: everything there is public.
- Route guards (`canActivate`, `canMatch`) are UI only.
- XSS: `bypassSecurityTrust*`, `[innerHTML]`, `ElementRef.nativeElement.innerHTML`.
- HTTP interceptors: where tokens are stored and attached.

## React

- Build tool: Vite (`VITE_*` env vars public), CRA (`REACT_APP_*`,
  `GENERATE_SOURCEMAP`), Next.js (`NEXT_PUBLIC_*`; also has a backend:
  `pages/api`, `app/**/route.ts`, server actions → audit as backend).
- XSS: `dangerouslySetInnerHTML`, `href={userValue}`.
- Auth: token storage, `ProtectedRoute`-style components (UI only).

## Laravel / PHP

- Routes: `routes/web.php`, `routes/api.php`; middleware groups (`auth`,
  `auth:sanctum`, `throttle`, `can:`).
- Authorization: `app/Policies`, `Gate::define`, `$this->authorize()`,
  `authorizeResource`.
- Models: `$fillable` / `$guarded`, `$hidden` for sensitive attributes.
- Config: `.env` (`APP_DEBUG`, `APP_KEY`, `APP_ENV`), `config/cors.php`,
  `config/session.php` (`secure`, `http_only`, `same_site`).
- Raw SQL: `DB::raw`, `DB::select` with interpolation, `*Raw` methods.
- Blade: `{!! !!}`. Uploads: `storage/app/public`, mime validation.
- Plain PHP: `$_GET/$_POST` into SQL (`mysqli_query`), `include`, `eval`,
  `unserialize`; `password_hash`/`password_verify`.

## Python / Flask

- App factory or `app.py`; blueprints (`Blueprint(...)`, `register_blueprint`).
- `app.run(debug=True)`, `FLASK_DEBUG`, `app.config[...]` (`SECRET_KEY`,
  `SESSION_COOKIE_*`).
- Auth: `@login_required` (Flask-Login), `@jwt_required` (Flask-JWT-Extended);
  must appear **below** `@app.route`.
- SQL: `cursor.execute` with f-strings or `%` formatting; SQLAlchemy
  `text()` with interpolation.
- Templates: Jinja2 `|safe`, `Markup`, `render_template_string`.
- Files: `send_file`, `send_from_directory`, `secure_filename`.

## Other Python (Django, FastAPI)

Detected but with fewer specific hints: Django `DEBUG`, `ALLOWED_HOSTS`,
`raw()`/`extra()`, `mark_safe`, object-level permissions; FastAPI
dependencies (`Depends(get_current_user)`) and response models.
