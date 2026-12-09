import test from 'node:test';
import assert from 'node:assert/strict';
import { isPatientInScope, patientScopeCondition } from './patient-scope.js';

test('facility and individual caseload scopes produce tenant-bound conditions', () => {
  assert.deepEqual(patientScopeCondition('FACILITY', 'p.id', 'pf.facility_id', 8), { sql: '1=1', params: [] });
  const assigned = patientScopeCondition('ASSIGNED_PATIENTS', 'p.id', 'pf.facility_id', 8);
  assert.match(assigned.sql, /patient_user_assignments/);
  assert.match(assigned.sql, /facility_id=pf\.facility_id AND user_id=\?/);
  assert.deepEqual(assigned.params, [8]);
});

test('unit scopes require the same active work unit for staff and patient', () => {
  const ward = patientScopeCondition('WARD', 'p.id', 'pf.facility_id', 8);
  assert.match(ward.sql, /patient_work_unit_assignments/);
  assert.match(ward.sql, /staff_work_unit_assignments/);
  assert.match(ward.sql, /wu\.unit_type=\? AND wu\.active=1/);
  assert.deepEqual(ward.params, [8, 'WARD', 8, 'WARD']);
  assert.deepEqual(patientScopeCondition('UNKNOWN', 'p.id', 'pf.facility_id', 8), { sql: '1=0', params: [] });
});

test('patient membership checks fail closed for restricted scopes', () => {
  assert.equal(isPatientInScope(12, new Set([12, 14])), true);
  assert.equal(isPatientInScope(13, new Set([12, 14])), false);
  assert.equal(isPatientInScope(13, null), true);
});
