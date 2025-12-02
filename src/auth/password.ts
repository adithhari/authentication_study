import bcrypt from 'bcrypt';
import { findUserByEmail, insertUser, upsertUser } from '../db';

export async function registerPasswordUser(email: string, password: string): Promise<void> {
  const passwordHash = await bcrypt.hash(password, 10);
  const existing = findUserByEmail(email);
  if (existing) {
    upsertUser({ email, scheme: 'password', passwordHash });
  } else {
    insertUser({ email, scheme: 'password', passwordHash });
  }
}

export async function loginPasswordUser(email: string, password: string): Promise<boolean> {
  const user = findUserByEmail(email);
  if (!user || !user.password_hash) return false;
  return bcrypt.compare(password, user.password_hash);
}
