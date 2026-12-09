import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createRecoveryToken,
  createRecoveryUrl,
  hashRecoveryToken,
  isValidPassword,
  isValidRecoveryToken
} from './password-recovery.js';
import { getMailer } from './mailer.js';

test('recovery tokens are URL-safe, random, and stored as one-way hashes', () => {
  const first = createRecoveryToken();
  const second = createRecoveryToken();
  assert.equal(first.length, 43);
  assert.equal(isValidRecoveryToken(first), true);
  assert.notEqual(first, second);
  assert.notEqual(hashRecoveryToken(first), first);
  assert.equal(hashRecoveryToken(first).length, 64);
  assert.equal(isValidRecoveryToken('short'), false);
});

test('recovery URLs preserve configured origin and use the selected token parameter', () => {
  const url = new URL(createRecoveryUrl('https://facility.example', 'abc_123', 'resetToken'));
  assert.equal(url.origin, 'https://facility.example');
  assert.equal(url.pathname, '/');
  assert.equal(url.searchParams.get('resetToken'), null);
  assert.equal(new URLSearchParams(url.hash.slice(1)).get('resetToken'), 'abc_123');
});

test('password policy enforces both minimum and maximum lengths', () => {
  assert.equal(isValidPassword('a'.repeat(11)), false);
  assert.equal(isValidPassword('a'.repeat(12)), true);
  assert.equal(isValidPassword('a'.repeat(72)), true);
  assert.equal(isValidPassword('a'.repeat(73)), false);
  assert.equal(isValidPassword('界'.repeat(25)), false);
  assert.equal(isValidPassword(null), false);
});

test('mail delivery stays optional until SMTP credentials are configured', () => {
  assert.equal(getMailer({SMTP_HOST:'',SMTP_PORT:'587',SMTP_SECURE:'false',SMTP_USER:'',SMTP_PASSWORD:'',SMTP_FROM:''}),null);
  assert.throws(() => getMailer({SMTP_HOST:'smtp.example',SMTP_PORT:'587'}), error => error.code==='SMTP_CONFIG_INVALID');
});
