import bcrypt from 'bcrypt';
import speakeasy from 'speakeasy';
import { findUserByEmail, insertUser, upsertUser } from '../db';

export function registerTotpUser(
  email: string,
  password: string
): { otpauthUrl: string; secret: string } {
  const passwordHash = bcrypt.hashSync(password, 10);
  const secret = speakeasy.generateSecret({
    length: 20,
    name: `Study:${email}`,
  });
  const existing = findUserByEmail(email);
  if (existing) {
    upsertUser({ email, scheme: 'totp', passwordHash, totpSecret: secret.base32 });
  } else {
    insertUser({ email, scheme: 'totp', passwordHash, totpSecret: secret.base32 });
  }
  return { otpauthUrl: secret.otpauth_url || '', secret: secret.base32 };
}

export async function verifyTotpLogin(email: string, password: string, token: string): Promise<boolean> {
  const user = findUserByEmail(email);
  if (!user || !user.password_hash || !user.totp_secret) return false;
  const passwordOk = await bcrypt.compare(password, user.password_hash);
  if (!passwordOk) return false;
  return speakeasy.totp.verify({
    secret: user.totp_secret,
    token,
    encoding: 'base32',
    window: 1,
  });
}
