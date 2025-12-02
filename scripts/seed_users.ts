import bcrypt from 'bcrypt';
import { insertUser } from '../src/db';

function randomPassword(length = 12) {
  const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*';
  let pwd = '';
  for (let i = 0; i < length; i++) {
    pwd += chars[Math.floor(Math.random() * chars.length)];
  }
  return pwd;
}

function main() {
  const reusedPassword = 'Password123!';
  for (let i = 1; i <= 100; i++) {
    const email = `user${i}@example.com`;
    const pwd = i <= 31 ? reusedPassword : randomPassword();
    const hash = bcrypt.hashSync(pwd, 10);
    insertUser({ email, scheme: 'password', passwordHash: hash });
  }
  console.log('Seeded 100 users into study.db');
}

main();
