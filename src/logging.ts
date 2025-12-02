import { db, Scheme } from './db';

type Task = 'register' | 'login' | 'recover';

export function logAuthEvent(
  participantId: string | undefined,
  scheme: Scheme,
  task: Task,
  startedAt: number,
  finishedAt: number,
  success: boolean,
  errorCategory?: string | null
) {
  db.prepare(
    `INSERT INTO auth_events (participant_id, scheme, task, started_at, finished_at, success, error_category)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(participantId ?? null, scheme, task, startedAt, finishedAt, success ? 1 : 0, errorCategory ?? null);
}

export function logAttackEvent(scheme: Scheme, attackType: string, succeeded: boolean) {
  db.prepare(
    `INSERT INTO attack_events (scheme, attack_type, succeeded, created_at) VALUES (?, ?, ?, ?)`
  ).run(scheme, attackType, succeeded ? 1 : 0, Date.now());
}
