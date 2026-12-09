import test from 'node:test';
import assert from 'node:assert/strict';
import { seedFacilityOperations, servicesForType } from './facility-profile.js';

test('facility service defaults reflect community, outpatient, and inpatient scope', () => {
  const chps = servicesForType('CHPS');
  const clinic = servicesForType('CLINIC');
  const hospital = servicesForType('DISTRICT_HOSPITAL');

  assert.ok(chps.includes('community_care'));
  assert.ok(!chps.includes('admissions'));
  assert.ok(!clinic.includes('community_care'));
  assert.ok(!clinic.includes('admissions'));
  assert.ok(hospital.includes('admissions'));
  assert.ok(hospital.includes('laboratory'));
});

test('unknown facility types use the outpatient profile', () => {
  assert.deepEqual(servicesForType('UNLISTED'), servicesForType('CLINIC'));
});

test('facility defaults do not overwrite administrator service toggles', async () => {
  const statements = [];
  await seedFacilityOperations({ query: async (sql) => { statements.push(sql); return [[], []]; } }, 4, 'CHPS');
  assert.ok(statements.some(sql => sql.startsWith('INSERT IGNORE INTO facility_services')));
  assert.ok(!statements.some(sql => sql.startsWith('UPDATE facility_services')));
});
