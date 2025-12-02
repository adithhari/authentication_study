import { db } from '../src/db';

type Scheme = 'password' | 'totp' | 'passkey';

type AuthRow = {
  scheme: Scheme;
  task: string;
  started_at: number;
  finished_at: number;
  error_category?: string | null;
};

type AttackRow = {
  scheme: Scheme;
  attack_type: string;
  succeeded: number;
};

function median(values: number[]): number {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}

function main() {
  const authRows = db.prepare('SELECT * FROM auth_events').all() as AuthRow[];
  const attackRows = db
    .prepare("SELECT * FROM attack_events WHERE attack_type = 'credential-stuffing'")
    .all() as AttackRow[];

  const schemes: Scheme[] = ['password', 'totp', 'passkey'];
  for (const scheme of schemes) {
    const regTimes = authRows
      .filter((r: AuthRow) => r.scheme === scheme && r.task === 'register')
      .map((r: AuthRow) => r.finished_at - r.started_at);
    const loginTimes = authRows
      .filter((r: AuthRow) => r.scheme === scheme && r.task === 'login')
      .map((r: AuthRow) => r.finished_at - r.started_at);
    const recoverTimes = authRows
      .filter((r: AuthRow) => r.scheme === scheme && r.task === 'recover')
      .map((r: AuthRow) => r.finished_at - r.started_at);

    const errorCounts: Record<string, number> = {};
    authRows
      .filter((r: AuthRow) => r.scheme === scheme && r.error_category)
      .forEach((r: AuthRow) => {
        if (!r.error_category) return;
        errorCounts[r.error_category] = (errorCounts[r.error_category] || 0) + 1;
      });

    const compromised = attackRows.filter((r: AttackRow) => r.scheme === scheme && r.succeeded === 1).length;

    console.log(`=== ${scheme} ===`);
    console.log(`Median register time: ${median(regTimes)} ms`);
    console.log(`Median login time: ${median(loginTimes)} ms`);
    console.log(`Median recovery time: ${median(recoverTimes)} ms`);
    console.log(`Error categories: ${JSON.stringify(errorCounts)}`);
    console.log(`Successful credential-stuffing: ${compromised}`);
    console.log('');
  }
}

main();
