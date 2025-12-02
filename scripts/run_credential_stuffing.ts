import { listUsers } from '../src/db';

const BASE = process.env.API_BASE || 'http://localhost:3000';
const reusedPassword = 'Password123!';

async function attemptLogin(email: string, scheme: 'password' | 'totp') {
  const body = {
    attempts: [
      {
        email,
        password: reusedPassword,
        scheme,
      },
    ],
  };
  const res = await fetch(`${BASE}/api/attack/credential-stuffing`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  const result = data.results?.[0] || { succeeded: false };
  return result.succeeded ? 1 : 0;
}

async function main() {
  const users = listUsers();
  let compromisedPassword = 0;
  let compromisedTotp = 0;

  for (const user of users) {
    if (user.scheme === 'password') {
      compromisedPassword += await attemptLogin(user.email, 'password');
    } else if (user.scheme === 'totp') {
      compromisedTotp += await attemptLogin(user.email, 'totp');
    }
  }

  console.log('Credential stuffing summary:');
  console.log(`Password-only compromised: ${compromisedPassword}`);
  console.log(`Password+TOTP compromised: ${compromisedTotp}`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
