const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json({ limit: '100kb' }));

const FRONT = (process.env.FRONTEND_URL || 'http://localhost:4000').split(',');
const API_URL = process.env.API_URL || 'https://api.payzen.lat';
const STATIC_URL = process.env.STATIC_URL || 'https://static.payzen.lat/static/js/krypton-client/V4.0';

app.use((req, res, next) => {
  if (FRONT.includes(req.headers.origin)) {
    res.set('Access-Control-Allow-Origin', req.headers.origin);
    res.set('Access-Control-Allow-Headers', 'Content-Type, X-Tienda');
    res.set('Access-Control-Allow-Methods', 'GET,POST,DELETE,OPTIONS');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// Tiendas SOLO en memoria: se pierden al apagar el servidor (no hay base de datos)
const tiendas = new Map();

// Solo se permite llamar a dominios de la pasarela
function hostValido(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'https:' && /\.(payzen\.lat|payzen\.eu|lyra\.com)$/.test(u.hostname);
  } catch { return false; }
}

const authDe = (t) => 'Basic ' + Buffer.from(`${t.username}:${t.password}`).toString('base64');

app.get('/api/tiendas', (req, res) => res.json([...tiendas.keys()]));

app.post('/api/tiendas', (req, res) => {
  const { username, password, publicKey, sha256 } = req.body;
  const endpoint = String(req.body.endpoint || '').trim() || API_URL;
  if (![username, password, publicKey, sha256].every((x) => typeof x === 'string' && x.trim())) {
    return res.status(400).json({ error: 'Completa las 4 credenciales.' });
  }
  if (!hostValido(endpoint)) return res.status(400).json({ error: 'Endpoint no permitido.' });
  const t = {
    username: username.trim(), password: password.trim(),
    publicKey: publicKey.trim(), sha256: sha256.trim(), endpoint: new URL(endpoint).origin
  };
  tiendas.set(t.username, t);
  res.json({ id: t.username });
});

app.delete('/api/tiendas/:id', (req, res) => {
  tiendas.delete(req.params.id);
  res.json({ ok: true });
});

function tienda(req, res, next) {
  req.tienda = tiendas.get(req.get('X-Tienda'));
  if (!req.tienda) return res.status(401).json({ error: 'Tienda no encontrada: vuelve a guardarla.' });
  next();
}

app.get('/api/config', tienda, (req, res) => {
  const t = req.tienda;
  res.json({ publicKey: t.publicKey, authorization: authDe(t), staticUrl: STATIC_URL });
});

// Proxy genérico a cualquier Web Service (la URL completa nunca sale del servidor)
const RE_WS = /^[A-Za-z]+(\/[A-Za-z]+){0,3}$/;
app.post('/api/ws', tienda, async (req, res) => {
  const { ws, body } = req.body;
  if (!RE_WS.test(String(ws))) return res.status(400).json({ error: 'Servicio no válido.' });
  const t = req.tienda;
  try {
    const r = await fetch(`${t.endpoint}/api-payment/V4/${ws}`, {
      method: 'POST',
      headers: { Authorization: authDe(t), 'Content-Type': 'application/json' },
      body: JSON.stringify(body ?? {}),
      signal: AbortSignal.timeout(20000)
    });
    res.json({ path: `/api-payment/V4/${ws}`, httpStatus: r.status, respuesta: await r.json() });
  } catch (e) {
    console.error(e);
    res.status(502).json({ error: 'No se pudo completar la llamada.' });
  }
});

// Valida la firma de la respuesta del formulario
app.post('/api/validar', tienda, (req, res) => {
  const { rawClientAnswer, hash, hashKey } = req.body;
  const clave = hashKey === 'password' ? req.tienda.password : req.tienda.sha256;
  const esperado = crypto.createHmac('sha256', clave).update(String(rawClientAnswer)).digest('hex');
  res.json({ firmaValida: esperado === hash });
});

app.listen(process.env.PORT || 3000, () => console.log('Backend listo'));