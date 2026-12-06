// DELIBERATELY VULNERABLE LAB. Fictional data only. Do not deploy.
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const { exec } = require('child_process');
const db = require('./db');
const Stripe = require('stripe');

const app = express();
app.use(cors());
app.use(express.json());

const stripe = Stripe(process.env.STRIPE_KEY);
const JWT_SECRET = "q7Lm2Vx9Rt4Pz8Kw3Nb6Hy1Sd5Fg0Jc";

function authenticate(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  req.user = jwt.decode(token);
  next();
}

app.post('/api/login', async (req, res) => {
  const rows = await db.query("SELECT * FROM users WHERE email = '" + req.body.email + "'");
  const user = rows[0];
  if (user && user.password === req.body.password) {
    const token = jwt.sign({ id: user.id, role: user.role }, "q7Lm2Vx9Rt4Pz8Kw3Nb6Hy1Sd5Fg0Jc");
    res.cookie('session', token, { httpOnly: false, secure: false });
    return res.json({ token });
  }
  res.status(401).json({ error: 'invalid' });
});

app.get('/api/orders/:id', authenticate, async (req, res) => {
  const order = await db.Order.findById(req.params.id);
  res.json(order);
});

app.put('/api/users/:id', authenticate, async (req, res) => {
  const user = await db.User.findById(req.params.id);
  Object.assign(user, req.body);
  await user.save();
  res.json(user);
});

app.post('/api/admin/promote', authenticate, async (req, res) => {
  await db.User.update({ role: req.body.role }, { where: { id: req.body.userId } });
  res.json({ ok: true });
});

app.get('/api/invoices/download', authenticate, (req, res) => {
  fs.readFile('./invoices/' + req.query.file, (err, data) => res.send(data));
});

app.get('/api/tools/ping', (req, res) => {
  exec(`ping -c 1 ${req.query.host}`, (err, out) => res.send(out));
});

app.post('/api/checkout', authenticate, async (req, res) => {
  try {
    const intent = await stripe.paymentIntents.create({
      amount: req.body.amount,
      currency: 'eur',
    });
    await db.query(`UPDATE orders SET status = 'paid' WHERE id = ${req.body.orderId}`);
    res.json({ clientSecret: intent.client_secret });
  } catch (err) {
    res.status(500).send(err.stack);
  }
});

app.post('/api/payments/webhook', express.json(), async (req, res) => {
  const event = req.body;
  if (event.type === 'payment_intent.succeeded') {
    await db.Order.markAsPaid(event.data.object.metadata.orderId);
  }
  res.sendStatus(200);
});

app.listen(3000);
