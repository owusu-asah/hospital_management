export const PATIENT_SCOPES = ['FACILITY', 'ASSIGNED_PATIENTS', 'DEPARTMENT', 'WARD', 'CHPS_ZONE', 'CARE_TEAM'];

const WORK_UNIT_TYPES = {
  DEPARTMENT: 'DEPARTMENT',
  WARD: 'WARD',
  CHPS_ZONE: 'CHPS_ZONE',
  CARE_TEAM: 'CARE_TEAM'
};

export function patientScopeCondition(scope, patientIdExpression, facilityIdExpression, userId) {
  if (scope === 'FACILITY') return { sql: '1=1', params: [] };
  if (scope === 'ASSIGNED_PATIENTS') {
    return {
      sql: `${patientIdExpression} IN (
        SELECT patient_id FROM patient_user_assignments
        WHERE facility_id=${facilityIdExpression} AND user_id=?
      )`,
      params: [userId]
    };
  }
  const unitType = WORK_UNIT_TYPES[scope];
  if (!unitType) return { sql: '1=0', params: [] };
  if (scope === 'WARD') {
    return {
      sql: `${patientIdExpression} IN (
        SELECT pua.patient_id FROM patient_work_unit_assignments pua
        JOIN staff_work_unit_assignments sua
          ON sua.facility_id=pua.facility_id AND sua.work_unit_id=pua.work_unit_id
        JOIN facility_work_units wu
          ON wu.id=pua.work_unit_id AND wu.facility_id=pua.facility_id
        WHERE pua.facility_id=${facilityIdExpression} AND sua.user_id=?
          AND wu.unit_type=? AND wu.active=1
        UNION
        SELECT admit_enc.patient_id FROM encounters admit_enc
        JOIN admissions a ON a.encounter_id=admit_enc.id AND a.facility_id=admit_enc.facility_id AND a.status='ADMITTED'
        JOIN beds b ON b.id=a.bed_id AND b.facility_id=a.facility_id
        JOIN staff_work_unit_assignments sua
          ON sua.facility_id=b.facility_id AND sua.work_unit_id=b.work_unit_id
        JOIN facility_work_units wu
          ON wu.id=b.work_unit_id AND wu.facility_id=b.facility_id
        WHERE admit_enc.facility_id=${facilityIdExpression} AND sua.user_id=?
          AND wu.unit_type=? AND wu.active=1
      )`,
      params: [userId, unitType, userId, unitType]
    };
  }
  return {
    sql: `${patientIdExpression} IN (
      SELECT pua.patient_id FROM patient_work_unit_assignments pua
      JOIN staff_work_unit_assignments sua
        ON sua.facility_id=pua.facility_id AND sua.work_unit_id=pua.work_unit_id
      JOIN facility_work_units wu
        ON wu.id=pua.work_unit_id AND wu.facility_id=pua.facility_id
      WHERE pua.facility_id=${facilityIdExpression} AND sua.user_id=?
        AND wu.unit_type=? AND wu.active=1
    )`,
    params: [userId, unitType]
  };
}

export function isPatientInScope(patientId, patientIds) {
  return patientIds == null || patientIds.has(Number(patientId));
}
