const DB_NAME = 'hosp-offline';
const DB_VERSION = 1;
const STORE = 'records';
const OFFLINE_SESSION_MS = 8 * 60 * 60 * 1000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
let active = null;

function isAvailable() {
  return typeof window !== 'undefined' && window.isSecureContext && Boolean(window.indexedDB && window.crypto?.subtle);
}

export function isOfflineStorageAvailable() {
  return isAvailable();
}

function openDatabase() {
  if (!isAvailable()) return Promise.reject(new Error('Offline storage requires a secure HTTPS connection and browser storage.'));
  return new Promise((resolve, reject) => {
    const request = window.indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE, { keyPath: 'key' });
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('Could not open offline storage.'));
  });
}

async function readRecord(key) {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const request = db.transaction(STORE, 'readonly').objectStore(STORE).get(key);
    request.onsuccess = () => { db.close(); resolve(request.result || null); };
    request.onerror = () => { db.close(); reject(request.error || new Error('Could not read offline storage.')); };
  });
}

async function writeRecord(record) {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction(STORE, 'readwrite');
    transaction.objectStore(STORE).put(record);
    transaction.oncomplete = () => { db.close(); resolve(); };
    transaction.onerror = () => { db.close(); reject(transaction.error || new Error('Could not save offline storage.')); };
    transaction.onabort = () => { db.close(); reject(transaction.error || new Error('Offline storage write was aborted.')); };
  });
}

async function removeRecord(key) {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction(STORE, 'readwrite');
    transaction.objectStore(STORE).delete(key);
    transaction.oncomplete = () => { db.close(); resolve(); };
    transaction.onerror = () => { db.close(); reject(transaction.error || new Error('Could not remove offline storage.')); };
  });
}

async function readRecords(prefix) {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const request = db.transaction(STORE, 'readonly').objectStore(STORE).getAll();
    request.onsuccess = () => { db.close(); resolve(request.result.filter(row => row.key.startsWith(prefix))); };
    request.onerror = () => { db.close(); reject(request.error || new Error('Could not read offline queue.')); };
  });
}

function randomBytes(length) {
  return window.crypto.getRandomValues(new Uint8Array(length));
}

async function deriveWrappingKey(email, password, salt) {
  const material = await window.crypto.subtle.importKey('raw', encoder.encode(`${email.toLowerCase()}:${password}`), 'PBKDF2', false, ['deriveKey']);
  return window.crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 210000, hash: 'SHA-256' }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function encrypt(key, value) {
  const iv = randomBytes(12);
  const ciphertext = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoder.encode(JSON.stringify(value)));
  return { iv, ciphertext };
}

async function decrypt(key, iv, ciphertext) {
  const plaintext = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  return JSON.parse(decoder.decode(plaintext));
}

export async function saveOfflineSession(user, email, password) {
  if (!isAvailable()) return { available: false, reason: 'Offline patient data is disabled on insecure connections. Use HTTPS on facility devices.' };
  const userId = String(user.id);
  const sessionKey = `offline-session:${email.toLowerCase()}`;
  const previous = await readRecord(sessionKey);
  let raw;
  if (previous) {
    try {
      const previousWrappingKey = await deriveWrappingKey(email, password, previous.salt);
      raw = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv: previous.wrappedIv }, previousWrappingKey, previous.wrappedKey);
    } catch {
      const pending = await readRecords(`mutation:${userId}:`);
      if (pending.length) throw new Error('Pending offline changes cannot be unlocked with this password. Sync them before changing the account password.');
      raw = randomBytes(32);
    }
  } else raw = randomBytes(32);
  const cryptoKey = await window.crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  const salt = randomBytes(16);
  const wrappingKey = await deriveWrappingKey(email, password, salt);
  const wrappedIv = randomBytes(12);
  const wrappedKey = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrappedIv }, wrappingKey, raw);
  const encryptedSession = await encrypt(cryptoKey, user);
  await writeRecord({ key: `encryption-key:${userId}`, cryptoKey });
  await writeRecord({
    key: sessionKey,
    userId,
    facilityId: Number(user.facilityId),
    salt,
    wrappedIv,
    wrappedKey,
    ...encryptedSession,
    expiresAt: Date.now() + OFFLINE_SESSION_MS
  });
  active = { userId, facilityId: Number(user.facilityId), cryptoKey };
  return { available: true };
}

export async function changeOfflineSessionPassword(user, email, currentPassword, newPassword) {
  if (!isAvailable()) return false;
  const sessionKey = `offline-session:${String(email).toLowerCase()}`;
  const record = await readRecord(sessionKey);
  if (!record) return false;
  const pending = await readRecords(`mutation:${user.id}:`);
  if (pending.length) throw new Error('Synchronize pending offline changes before changing the account password.');
  const currentWrappingKey = await deriveWrappingKey(email, currentPassword, record.salt);
  const raw = await window.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: record.wrappedIv },
    currentWrappingKey,
    record.wrappedKey
  );
  const nextSalt = randomBytes(16);
  const nextWrappingKey = await deriveWrappingKey(email, newPassword, nextSalt);
  const wrappedIv = randomBytes(12);
  const wrappedKey = await window.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: wrappedIv },
    nextWrappingKey,
    raw
  );
  await writeRecord({ ...record, salt: nextSalt, wrappedIv, wrappedKey });
  return true;
}

export async function restoreOfflineSession(user) {
  if (!isAvailable()) return false;
  const userId = String(user.id);
  const record = await readRecord(`offline-session:${String(user.email).toLowerCase()}`);
  const key = await readRecord(`encryption-key:${userId}`);
  if (!record || !key?.cryptoKey || record.userId !== userId) return false;
  const savedUser = await decrypt(key.cryptoKey, record.iv, record.ciphertext);
  await writeRecord({ ...record, ...await encrypt(key.cryptoKey, savedUser), expiresAt: Date.now() + OFFLINE_SESSION_MS });
  active = { userId, facilityId: Number(user.facilityId), cryptoKey: key.cryptoKey };
  return true;
}

export async function unlockOfflineSession(email, password) {
  if (!isAvailable()) throw new Error('Offline sign-in requires HTTPS and browser storage on this device.');
  const normalizedEmail = email.trim().toLowerCase();
  const record = await readRecord(`offline-session:${normalizedEmail}`);
  if (!record || record.expiresAt < Date.now()) throw new Error('No current offline session is available. Sign in while connected first.');
  let cryptoKey;
  let user;
  try {
    const wrappingKey = await deriveWrappingKey(normalizedEmail, password, record.salt);
    const raw = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv: record.wrappedIv }, wrappingKey, record.wrappedKey);
    cryptoKey = await window.crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
    user = await decrypt(cryptoKey, record.iv, record.ciphertext);
    if (String(user.id) !== record.userId || String(user.facilityId) !== String(record.facilityId)) throw new Error('Offline account does not match the saved facility session.');
  } catch {
    throw new Error('Offline sign-in failed. Check the email and password, or reconnect and sign in again.');
  }
  await writeRecord({ ...record, ...await encrypt(cryptoKey, user) });
  active = { userId: record.userId, facilityId: Number(record.facilityId), cryptoKey };
  return user;
}

export async function clearOfflineSession(user) {
  if (!user?.email) return;
  await removeRecord(`offline-session:${String(user.email).toLowerCase()}`);
  const pending = await readRecords(`mutation:${user.id}:`);
  if (!pending.length) {
    await removeRecord(`encryption-key:${user.id}`);
    await removeRecord(`patients:${user.id}:${user.facilityId}`);
  }
  if (active?.userId === String(user.id)) active = null;
}

export async function cachePatients(user, patients) {
  if (!active || active.userId !== String(user.id)) return;
  const encrypted = await encrypt(active.cryptoKey, patients);
  await writeRecord({ key: `patients:${active.userId}:${active.facilityId}`, ...encrypted });
}

export async function getCachedPatients(user) {
  if (!active || active.userId !== String(user.id)) return [];
  const record = await readRecord(`patients:${active.userId}:${active.facilityId}`);
  return record ? decrypt(active.cryptoKey, record.iv, record.ciphertext) : [];
}

export async function enqueueOfflineMutation({ id = window.crypto.randomUUID(), kind, url, body }) {
  if (!active) throw new Error('Reconnect and sign in before enabling offline entry on this device.');
  const localPatientId = kind === 'patient' ? `local:${id}` : null;
  const encrypted = await encrypt(active.cryptoKey, body);
  await writeRecord({
    key: `mutation:${active.userId}:${id}`,
    id,
    userId: active.userId,
    facilityId: active.facilityId,
    kind,
    localPatientId,
    createdAt: Date.now(),
    state: 'PENDING',
    ...encrypted
  });
  return { id, localPatientId };
}

export async function getOfflineQueueStatus(user) {
  if (!user) return [];
  const rows = await readRecords(`mutation:${user.id}:`);
  return rows.sort((a, b) => a.createdAt - b.createdAt).map(({ id, kind, state, error, createdAt }) => ({ id, kind, state, error, createdAt }));
}

export async function discardOfflineMutation(id, user) {
  if (!user) return;
  await removeRecord(`mutation:${user.id}:${id}`);
}

async function readPatientMapping(localPatientId) {
  const key = `patient-map:${active.userId}:${localPatientId}`;
  const record = await readRecord(key);
  return record ? decrypt(active.cryptoKey, record.iv, record.ciphertext) : null;
}

export async function syncOfflineQueue(fetcher = fetch) {
  if (!active) return { synced: 0, pending: 0, error: 'Offline data is locked. Sign in again to sync.' };
  const rows = (await readRecords(`mutation:${active.userId}:`)).sort((a, b) => a.createdAt - b.createdAt);
  let synced = 0;
  for (const row of rows) {
    if (row.state !== 'PENDING') break;
    const body = await decrypt(active.cryptoKey, row.iv, row.ciphertext);
    if (row.kind === 'encounter' && String(body.patientId).startsWith('local:')) {
      const mapping = await readPatientMapping(String(body.patientId));
      if (!mapping) return { synced, pending: rows.length - synced, error: 'A new patient record must sync before its visit.' };
      body.patientId = mapping.patientId;
    }
    let response;
    try {
      response = await fetcher(row.url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': row.id },
        body: JSON.stringify(body)
      });
    } catch {
      return { synced, pending: rows.length - synced, error: 'Waiting for an API connection.' };
    }
    if (response.status === 401) return { synced, pending: rows.length - synced, error: 'Sign in online to continue syncing.' };
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      if (response.status >= 500 || response.status === 429) return { synced, pending: rows.length - synced, error: result.error || `Server temporarily unavailable (HTTP ${response.status}).` };
      await writeRecord({ ...row, state: 'CONFLICT', error: result.error || `Sync failed (HTTP ${response.status}).` });
      return { synced, pending: rows.length - synced, error: result.error || 'A queued change needs review before syncing can continue.' };
    }
    if (row.kind === 'patient' && row.localPatientId && result.id) {
      const mapping = await encrypt(active.cryptoKey, { patientId: result.id });
      await writeRecord({ key: `patient-map:${active.userId}:${row.localPatientId}`, ...mapping });
    }
    await removeRecord(row.key);
    synced += 1;
  }
  return { synced, pending: rows.length - synced, error: '' };
}
