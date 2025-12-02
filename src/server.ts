import express from 'express';
import path from 'path';
import { registerPasswordUser, loginPasswordUser } from './auth/password';
import { registerTotpUser, verifyTotpLogin } from './auth/totp';
import {
  generatePasskeyAuthenticationOptions,
  generatePasskeyRegistrationOptions,
  verifyPasskeyAuthentication,
  verifyPasskeyRegistration,
} from './auth/passkey';
import { findUserByEmail, Scheme } from './db';
import { logAuthEvent, logAttackEvent } from './logging';

const app = express();
app.use(express.json());

const publicDir = path.join(__dirname, '../public');
app.use(express.static(publicDir));

function timestamps(reqBody: any) {
  const startedAt = typeof reqBody?.startedAt === 'number' ? reqBody.startedAt : Date.now();
  const finishedAt = typeof reqBody?.finishedAt === 'number' ? reqBody.finishedAt : Date.now();
  return { startedAt, finishedAt };
}

// Password-only
app.post('/api/password/register', async (req, res) => {
  const { email, password, participantId } = req.body;
  const { startedAt, finishedAt } = timestamps(req.body);
  let success = false;
  let errorCategory = '';
  try {
    await registerPasswordUser(email, password);
    success = true;
    res.json({ ok: true });
  } catch (err) {
    errorCategory = 'register-failed';
    res.status(400).json({ ok: false, error: String(err) });
  } finally {
    logAuthEvent(participantId, 'password', 'register', startedAt, finishedAt, success, errorCategory || null);
  }
});

app.post('/api/password/login', async (req, res) => {
  const { email, password, participantId } = req.body;
  const { startedAt, finishedAt } = timestamps(req.body);
  let success = false;
  let errorCategory = '';
  try {
    success = await loginPasswordUser(email, password);
    if (!success) errorCategory = 'bad-credentials';
    res.json({ ok: success });
  } catch (err) {
    errorCategory = 'server-error';
    res.status(500).json({ ok: false, error: String(err) });
  } finally {
    logAuthEvent(participantId, 'password', 'login', startedAt, finishedAt, success, errorCategory || null);
  }
});

app.post('/api/password/recover', (req, res) => {
  const { participantId } = req.body;
  const { startedAt, finishedAt } = timestamps(req.body);
  logAuthEvent(participantId, 'password', 'recover', startedAt, finishedAt, true, null);
  res.json({ ok: true, message: 'Password reset link simulated.' });
});

// TOTP
app.post('/api/totp/register', (req, res) => {
  const { email, password, participantId } = req.body;
  const { startedAt, finishedAt } = timestamps(req.body);
  let success = false;
  let otpauthUrl = '';
  try {
    const data = registerTotpUser(email, password);
    otpauthUrl = data.otpauthUrl;
    success = true;
    res.json({ ok: true, otpauthUrl });
  } catch (err) {
    res.status(400).json({ ok: false, error: String(err) });
  } finally {
    logAuthEvent(participantId, 'totp', 'register', startedAt, finishedAt, success, success ? null : 'register-failed');
  }
});

app.post('/api/totp/verify', async (req, res) => {
  const { email, password, token, participantId } = req.body;
  const { startedAt, finishedAt } = timestamps(req.body);
  let success = false;
  let errorCategory = '';
  try {
    success = await verifyTotpLogin(email, password, token);
    if (!success) errorCategory = 'bad-credentials';
    res.json({ ok: success });
  } catch (err) {
    errorCategory = 'server-error';
    res.status(500).json({ ok: false, error: String(err) });
  } finally {
    logAuthEvent(participantId, 'totp', 'login', startedAt, finishedAt, success, errorCategory || null);
  }
});

app.post('/api/totp/recover', (req, res) => {
  const { participantId } = req.body;
  const { startedAt, finishedAt } = timestamps(req.body);
  logAuthEvent(participantId, 'totp', 'recover', startedAt, finishedAt, true, null);
  res.json({ ok: true, message: 'Recovery code accepted (simulated).' });
});

// Passkeys
app.post('/api/passkey/register/options', async (req, res) => {
  const { email } = req.body;
  try {
    const options = await generatePasskeyRegistrationOptions(email);
    res.json(options);
  } catch (err) {
    res.status(400).json({ error: String(err) });
  }
});

app.post('/api/passkey/register/complete', async (req, res) => {
  const { email, attestation, participantId } = req.body;
  const { startedAt, finishedAt } = timestamps(req.body);
  let success = false;
  let errorCategory = '';
  try {
    success = await verifyPasskeyRegistration(email, attestation);
    if (!success) errorCategory = 'verification-failed';
    res.json({ ok: success });
  } catch (err) {
    errorCategory = 'server-error';
    res.status(500).json({ ok: false, error: String(err) });
  } finally {
    logAuthEvent(participantId, 'passkey', 'register', startedAt, finishedAt, success, errorCategory || null);
  }
});

app.post('/api/passkey/login/options', async (req, res) => {
  const { email } = req.body;
  try {
    const options = await generatePasskeyAuthenticationOptions(email);
    res.json(options);
  } catch (err) {
    res.status(400).json({ error: String(err) });
  }
});

app.post('/api/passkey/login/complete', async (req, res) => {
  const { email, assertion, participantId } = req.body;
  const { startedAt, finishedAt } = timestamps(req.body);
  let success = false;
  let errorCategory = '';
  try {
    success = await verifyPasskeyAuthentication(email, assertion);
    if (!success) errorCategory = 'verification-failed';
    res.json({ ok: success });
  } catch (err) {
    errorCategory = 'server-error';
    res.status(500).json({ ok: false, error: String(err) });
  } finally {
    logAuthEvent(participantId, 'passkey', 'login', startedAt, finishedAt, success, errorCategory || null);
  }
});

app.post('/api/passkey/recover', (req, res) => {
  const { participantId } = req.body;
  const { startedAt, finishedAt } = timestamps(req.body);
  logAuthEvent(participantId, 'passkey', 'recover', startedAt, finishedAt, true, null);
  res.json({ ok: true, message: 'Second authenticator added (simulated).' });
});

// Attacks
app.post('/api/attack/credential-stuffing', async (req, res) => {
  const attempts = Array.isArray(req.body.attempts) ? req.body.attempts : [req.body];
  const results: any[] = [];
  for (const attempt of attempts) {
    const scheme: Scheme = attempt.scheme;
    let succeeded = false;
    if (scheme === 'password') {
      succeeded = await loginPasswordUser(attempt.email, attempt.password);
    } else if (scheme === 'totp') {
      succeeded = await verifyTotpLogin(attempt.email, attempt.password, attempt.token || '');
    }
    logAttackEvent(scheme, 'credential-stuffing', succeeded);
    results.push({ email: attempt.email, scheme, succeeded });
  }
  res.json({ results });
});

app.post('/api/attack/phishing/password', async (req, res) => {
  const { email, password } = req.body;
  const user = findUserByEmail(email);
  let succeeded = false;
  let scheme: Scheme = 'password';
  if (user?.scheme === 'totp') {
    scheme = 'totp';
    succeeded = await verifyTotpLogin(email, password, '');
  } else {
    succeeded = await loginPasswordUser(email, password);
  }
  logAttackEvent(scheme, 'phishing', succeeded);
  res.json({ ok: true, forwardedSuccess: succeeded });
});

app.post('/api/attack/phishing/passkey', (req, res) => {
  logAttackEvent('passkey', 'phishing', false);
  res.json({ ok: false, message: 'Passkey authentication not allowed on phishing origin.' });
});

const port = process.env.PORT ? Number(process.env.PORT) : 3000;
app.listen(port, () => {
  console.log(`Auth study server listening on http://localhost:${port}`);
});
