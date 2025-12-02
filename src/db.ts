import Database from 'better-sqlite3';

export type Scheme = 'password' | 'totp' | 'passkey';

export interface UserRecord {
  id: number;
  email: string;
  scheme: Scheme;
  password_hash?: string | null;
  totp_secret?: string | null;
  passkey_credential_id?: Buffer | null;
  passkey_public_key?: Buffer | null;
}

export const db = new Database('study.db');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  email TEXT UNIQUE,
  scheme TEXT NOT NULL,
  password_hash TEXT,
  totp_secret TEXT,
  passkey_credential_id BLOB,
  passkey_public_key BLOB
);
CREATE TABLE IF NOT EXISTS auth_events(
  id INTEGER PRIMARY KEY,
  participant_id TEXT,
  scheme TEXT,
  task TEXT,
  started_at INTEGER,
  finished_at INTEGER,
  success INTEGER,
  error_category TEXT
);
CREATE TABLE IF NOT EXISTS attack_events(
  id INTEGER PRIMARY KEY,
  scheme TEXT,
  attack_type TEXT,
  succeeded INTEGER,
  created_at INTEGER
);
`);

export function insertUser(args: {
  email: string;
  scheme: Scheme;
  passwordHash?: string | null;
  totpSecret?: string | null;
  passkeyCredentialId?: Buffer | null;
  passkeyPublicKey?: Buffer | null;
}): UserRecord {
  const stmt = db.prepare(
    `INSERT OR IGNORE INTO users (email, scheme, password_hash, totp_secret, passkey_credential_id, passkey_public_key)
     VALUES (@email, @scheme, @password_hash, @totp_secret, @passkey_credential_id, @passkey_public_key)`
  );
  stmt.run({
    email: args.email,
    scheme: args.scheme,
    password_hash: args.passwordHash ?? null,
    totp_secret: args.totpSecret ?? null,
    passkey_credential_id: args.passkeyCredentialId ?? null,
    passkey_public_key: args.passkeyPublicKey ?? null,
  });
  return findUserByEmail(args.email)!;
}

export function upsertUser(args: {
  email: string;
  scheme: Scheme;
  passwordHash?: string | null;
  totpSecret?: string | null;
  passkeyCredentialId?: Buffer | null;
  passkeyPublicKey?: Buffer | null;
}): UserRecord {
  const existing = findUserByEmail(args.email);
  if (!existing) {
    return insertUser(args);
  }
  const fields: string[] = [];
  const values: any[] = [];
  if (args.passwordHash !== undefined) {
    fields.push('password_hash = ?');
    values.push(args.passwordHash);
  }
  if (args.totpSecret !== undefined) {
    fields.push('totp_secret = ?');
    values.push(args.totpSecret);
  }
  if (args.passkeyCredentialId !== undefined) {
    fields.push('passkey_credential_id = ?');
    values.push(args.passkeyCredentialId);
  }
  if (args.passkeyPublicKey !== undefined) {
    fields.push('passkey_public_key = ?');
    values.push(args.passkeyPublicKey);
  }
  fields.push('scheme = ?');
  values.push(args.scheme);
  values.push(args.email);
  db.prepare(`UPDATE users SET ${fields.join(', ')} WHERE email = ?`).run(values);
  return findUserByEmail(args.email)!;
}

export function findUserByEmail(email: string): UserRecord | null {
  const row = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!row) return null;
  return row as UserRecord;
}

export function listUsers(): UserRecord[] {
  return db.prepare('SELECT * FROM users').all() as UserRecord[];
}

export function updatePasskeyData(email: string, credentialId: Buffer, publicKey: Buffer): void {
  db.prepare(
    `UPDATE users SET passkey_credential_id = ?, passkey_public_key = ?, scheme = 'passkey' WHERE email = ?`
  ).run(credentialId, publicKey, email);
}
