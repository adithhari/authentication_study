import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  GenerateAuthenticationOptionsOpts,
  GenerateRegistrationOptionsOpts,
} from '@simplewebauthn/server';
import { findUserByEmail, insertUser, updatePasskeyData } from '../db';

const rpID = process.env.PASSKEY_RPID || 'localhost';
const rpName = process.env.PASSKEY_RP_NAME || 'Auth Study Demo';
const expectedOrigin = process.env.PASSKEY_ORIGIN || 'http://localhost:3000';

const registrationChallenges = new Map<string, string>();
const authenticationChallenges = new Map<string, string>();

function toBase64Url(buf: Buffer) {
  return buf.toString('base64url');
}

export async function generatePasskeyRegistrationOptions(email: string) {
  let user = findUserByEmail(email);
  if (!user) {
    user = insertUser({ email, scheme: 'passkey' });
  }
  const opts: GenerateRegistrationOptionsOpts = {
    rpName,
    rpID,
    userID: Buffer.from(user.id.toString()),
    userName: email,
    attestationType: 'none',
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'preferred',
    },
    excludeCredentials: user.passkey_credential_id
      ? [{ id: toBase64Url(user.passkey_credential_id) }]
      : [],
  };
  const options = await generateRegistrationOptions(opts);
  registrationChallenges.set(email, options.challenge);
  return options;
}

export async function verifyPasskeyRegistration(email: string, attResp: any): Promise<boolean> {
  const expectedChallenge = registrationChallenges.get(email);
  if (!expectedChallenge) return false;
  const verification = await verifyRegistrationResponse({
    response: attResp,
    expectedChallenge,
    expectedOrigin,
    expectedRPID: rpID,
  });
  if (verification.verified && verification.registrationInfo) {
    const { credentialPublicKey, credentialID } = verification.registrationInfo;
    updatePasskeyData(
      email,
      Buffer.from(credentialID, 'base64url'),
      Buffer.from(credentialPublicKey)
    );
  }
  return verification.verified;
}

export async function generatePasskeyAuthenticationOptions(email: string) {
  const user = findUserByEmail(email);
  if (!user || !user.passkey_credential_id) {
    throw new Error('User not found or no passkey registered');
  }
  const opts: GenerateAuthenticationOptionsOpts = {
    rpID,
    userVerification: 'preferred',
    allowCredentials: [
      {
        id: toBase64Url(user.passkey_credential_id),
      },
    ],
  };
  const options = await generateAuthenticationOptions(opts);
  authenticationChallenges.set(email, options.challenge);
  return options;
}

export async function verifyPasskeyAuthentication(email: string, authResp: any): Promise<boolean> {
  const user = findUserByEmail(email);
  const expectedChallenge = authenticationChallenges.get(email);
  if (!user || !user.passkey_credential_id || !user.passkey_public_key || !expectedChallenge) {
    return false;
  }
  const verification = await verifyAuthenticationResponse({
    response: authResp,
    expectedChallenge,
    expectedOrigin,
    expectedRPID: rpID,
    authenticator: {
      credentialID: toBase64Url(user.passkey_credential_id),
      credentialPublicKey: new Uint8Array(user.passkey_public_key),
      counter: 0,
      transports: ['internal'],
    },
  });
  return verification.verified;
}
