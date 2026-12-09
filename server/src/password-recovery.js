import { createHash, randomBytes } from 'node:crypto';

export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 72;
export const RECOVERY_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export function createRecoveryToken() {
  return randomBytes(32).toString('base64url');
}

export function hashRecoveryToken(token) {
  return createHash('sha256').update(token).digest('hex');
}

export function isValidRecoveryToken(token) {
  return typeof token === 'string' && RECOVERY_TOKEN_PATTERN.test(token);
}

export function isValidPassword(password) {
  return typeof password === 'string' &&
    password.length >= PASSWORD_MIN_LENGTH &&
    password.length <= PASSWORD_MAX_LENGTH &&
    Buffer.byteLength(password,'utf8') <= PASSWORD_MAX_LENGTH;
}

export function createRecoveryUrl(origin, token, parameter) {
  const url = new URL('/', origin);
  url.hash = new URLSearchParams({ [parameter]: token }).toString();
  return url.toString();
}
