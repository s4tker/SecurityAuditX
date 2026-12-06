# Module C: Payment Integrity

Goal: check that money operations cannot be duplicated, skipped or
manipulated.

Covers: double click on pay buttons, simultaneous requests, replayed
requests, missing idempotency, race conditions, duplicate transaction
processing, repeated webhooks, transaction state validation, consistency
between frontend, backend and database.

## Absolute rules

- **Sandbox only.** Stripe test mode (`sk_test_`), PayPal sandbox, Adyen
  test, Mercado Pago test credentials, etc. If the configured keys look
  live (`sk_live_`, production endpoints), **stop** and report.
- **Never use real cards** or real customer data. Use the provider's
  documented test cards only.
- Concurrency tests are **Controlled Testing** (Mode 3): they change test
  data. They need `scope.payment_sandbox = true`, `--payment` and
  `--confirm-controlled`.
- A disabled button in the frontend is **not** protection: the API can be
  called directly, retried by the network, or by a second tab.

## Static analysis

Trace the full payment flow: create order → compute amount → create
payment (intent/charge/session) → confirm → webhook → fulfil
(mark paid, ship, credit balance, send email).

For each step check:

1. **Amount source**: computed on the server from the order/products, never
   from `req.body.amount`/price fields (rule PAY-AMOUNT-FROM-CLIENT).
   Also check currency, quantity (negative?), discounts/coupons.
2. **Idempotency on provider calls**: Stripe `idempotencyKey`, PayPal
   `PayPal-Request-Id`, etc., derived from the order (not random per
   request) (rule PAY-NO-IDEMPOTENCY-KEY).
3. **Idempotency on your own API**: does the pay endpoint accept an
   `Idempotency-Key`, or deduplicate by order state?
4. **State machine**: is "pending → paid" an atomic conditional update
   (`UPDATE ... SET status='paid' WHERE id=? AND status='pending'` and check
   affected rows), a row lock (`SELECT ... FOR UPDATE`, `lockForUpdate()`,
   `with_for_update()`), or a unique constraint? A read-then-write without
   these is a race condition (rule PAY-STATE-NOT-CHECKED).
5. **Webhooks**: signature verified with the raw body
   (`stripe.webhooks.constructEvent`, `Webhook::constructEvent`); events
   deduplicated by event ID (providers retry and can deliver twice);
   handlers tolerant to out-of-order events; amount/currency in the event
   checked against the order (rule PAY-WEBHOOK-NO-SIGNATURE).
6. **Fulfilment trusts the right source**: the order is fulfilled from the
   verified webhook or a server-side status check, not from a client-side
   "success" redirect (`/success?order=42`).
7. **Database constraints**: unique index on provider payment/event ID.
8. **Refunds/credits/wallets/coupons**: same checks; balance updates should
   be atomic (`balance = balance - ?` with a check), not read-modify-write.

## Controlled tests (Mode 3, sandbox)

Use `race_probe.py`. Run each test 3 times; races are probabilistic.

| Test | How | Expected safe result |
|---|---|---|
| Double click | `--count 2`, no idempotency key | 1 success, 1 rejected/same result; 1 charge |
| Burst | `--count 10` | Exactly 1 charge, order paid once |
| Replay with same key | `--idempotency same --count 5` | Same response for all, 1 charge |
| Retry after success | Send again after first completes | Rejected or same result |
| Webhook replay | Resend the same test event (provider CLI, e.g. `stripe events resend` in test mode, only if the user runs/approves it) | Processed once |
| Amount tampering | Change `amount` in the body (1 request) | Ignored or rejected |

Always use `--verify-path` (or a read-only DB query the user approves) to
count charges/orders after the test. Record before and after state.

Interpretation: more than one charge or fulfilment for one order is
**confirmed** (Critical/High). One success in 3 runs of 10 concurrent
requests: **not reproducible** under those conditions (say so; it is not
proof of safety).

## Severity guide

| Situation | Typical severity |
|---|---|
| Client controls amount/price and it is charged | Critical |
| Webhook without signature verification that marks orders paid | Critical |
| Duplicate charge or duplicate fulfilment reproduced | High (Critical if it creates value: credits, payouts) |
| No idempotency key, state guarded by atomic update | Low |
| Webhook not deduplicated, handler idempotent by state | Low / Informational |
