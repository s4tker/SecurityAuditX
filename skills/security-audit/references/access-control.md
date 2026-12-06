# Module A: Access Control

Goal: find places where a user can read or change data, or run actions,
that they are not allowed to.

Covers: IDOR (Insecure Direct Object Reference), BOLA (Broken Object Level
Authorization, OWASP API1), horizontal escalation (user A → user B's data),
vertical escalation (user → admin), unauthenticated access to private
routes, missing ownership checks, authentication-vs-authorization confusion,
RBAC errors, mass assignment of privileged fields.

## Key ideas

- **Authentication** answers "who are you?". **Authorization** answers
  "may you do this to this object?". Many apps check the first and forget
  the second: `requireAuth` on a route does not mean the user owns `:id`.
- **Hiding a button is not protection.** Frontend guards (`*ngIf="isAdmin"`,
  `canActivate`, `{user.isAdmin && ...}`, `ProtectedRoute`) only change
  the UI. The API must enforce every rule itself. A frontend-only guard is
  informational; the matching unprotected endpoint is the finding.
- Ownership must be enforced **in the backend query or policy**, not by
  comparing IDs sent by the client.
- 403 vs 404: returning 404 for foreign objects avoids confirming they exist
  (good practice, not a vulnerability if 403 is used).

## Static analysis

1. From `list_routes.py`, take every route with an `object-id` tag and every
   `admin` route.
2. For each handler, follow the code to the data access and answer:
   - Is the query scoped to the current user (`WHERE id = ? AND user_id = ?`,
     `where: { id, ownerId: user.id }`, `$user->orders()->findOrFail($id)`)?
   - Or is there an explicit policy/guard (`authorize()`, `Gate`, `@Roles`,
     `can:`, CASL/Casbin rule, custom `checkOwnership`)?
   - Does the check cover every verb (GET, PUT, PATCH, DELETE) and nested
     resources (`/users/:uid/orders/:oid` must check both)?
3. Look for privileged fields accepted from the client: `role`, `isAdmin`,
   `permissions`, `ownerId`, `userId`, `tenantId`, `price`, `status`
   (`scan_patterns.py` rules AC-ROLE-FROM-CLIENT, AC-MASS-ASSIGNMENT).
4. Check how the current user is derived: from a verified token/session
   (good) or from a header/body/query parameter like `X-User-Id` (bad).
5. Multi-tenant apps: every query must include the tenant.
6. Admin routes: verify a role check exists on the server for each one.
   Check that role checks are not only in a frontend route guard.
7. GraphQL: resolvers need the same object-level checks; check field-level
   authorization for sensitive fields.

Framework notes:

| Framework | Where to look | Good signs |
|---|---|---|
| Express | route handlers, middleware order (`app.use`) | ownership in query; middleware like `loadOrder` + `assertOwner` |
| NestJS | controllers, guards, `@UseGuards`, global `APP_GUARD` | guard + service query scoped to `req.user` |
| Laravel | `routes/*.php`, controllers, `app/Policies`, `$this->authorize` | route model binding + policy; `auth()->user()->orders()` |
| Flask | view functions, `@login_required`, blueprints | `Note.query.filter_by(id=id, owner_id=current_user.id)` |
| Angular / React | route guards, conditional rendering | treat as UI only; check the API |

## Dynamic test design (Mode 2)

Prerequisites: two or more **test** accounts with the same role (horizontal)
and one with a lower role than admin (vertical), and fictional resources
owned by each.

1. As user A, list A's resources and note their IDs. Do the same for B.
2. Build a plan for `http_probe.py`: each of A's resources with
   `owner: user_a`. The probe requests each as A, as B and anonymously.
3. Vertical: request admin endpoints (GET only in Mode 2) as a normal user.
4. Try ID variations only on known test IDs: sequential neighbours of your
   own IDs, other user's IDs. Do not enumerate large ranges.
5. Write operations (PUT/PATCH a foreign object, mass assignment of `role`)
   are Mode 3: only on test objects, one request, then verify and restore
   if the tester asks.

Result interpretation:

- B gets 200 with the **same body** as A: **confirmed** (record status,
  body hash, which identity, the test data used).
- B gets 200 with a different body: review manually (could be a generic page).
- B gets 401/403/404: not reproducible for that endpoint.
- A cannot access own resource: test is inconclusive (fix the test data).

## Severity guide

| Situation | Typical severity |
|---|---|
| Read/modify any user's sensitive data (PII, payments, health) by changing an ID | High; Critical if unauthenticated or mass-scale and trivial |
| Any user can become admin (role from body, unprotected admin API) | Critical |
| Access to low-sensitivity data of other users | Medium |
| Object existence disclosed via 403 vs 404 | Low / Informational |
| Frontend-only guard with correctly protected API | Informational |

## Common false positives

- `findById(req.params.id)` followed by `if (doc.owner !== req.user.id) return 403`.
- Global guards (`APP_GUARD`, `app.use(auth)` before the router, Laravel
  route group middleware) that the route scanner did not see.
- Public-by-design resources (product catalogue, public profiles).
- Admin panels protected by network controls; still report as potential
  if the app itself has no check, and say why.
