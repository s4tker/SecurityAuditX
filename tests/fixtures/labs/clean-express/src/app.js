// Control project: safe patterns.
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const Stripe = require('stripe');

const app = express();
app.use(helmet());
app.use(express.json());
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const stripe = Stripe(process.env.STRIPE_SECRET_KEY);
const JWT_SECRET = process.env.JWT_SECRET;

function requireAuth(req, res, next) {
  try {
    const token = (req.headers.authorization || '').replace('Bearer ', '');
    req.user = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    next();
  } catch {
    res.status(401).json({ error: 'unauthorized' });
  }
}

app.use('/api/login', rateLimit({ windowMs: 60_000, limit: 5 }));

app.get('/api/orders/:orderId', requireAuth, async (req, res) => {
  const { rows } = await pool.query(
    'SELECT id, total, status FROM orders WHERE id = $1 AND user_id = $2',
    [req.params.orderId, req.user.sub],
  );
  if (!rows[0]) return res.status(404).json({ error: 'not found' });
  res.json(rows[0]);
});

app.post('/api/orders/:orderId/pay', requireAuth, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      "SELECT id, total FROM orders WHERE id = $1 AND user_id = $2 AND status = 'pending' FOR UPDATE",
      [req.params.orderId, req.user.sub],
    );
    if (!rows[0]) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'order not payable' });
    }
    const intent = await stripe.paymentIntents.create(
      { amount: rows[0].total, currency: 'eur', metadata: { orderId: rows[0].id } },
      { idempotencyKey: `order-${rows[0].id}` },
    );
    await client.query("UPDATE orders SET status = 'processing' WHERE id = $1", [rows[0].id]);
    await client.query('COMMIT');
    res.json({ clientSecret: intent.client_secret });
  } catch (e) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: 'payment failed' });
  } finally {
    client.release();
  }
});

app.listen(3000);
