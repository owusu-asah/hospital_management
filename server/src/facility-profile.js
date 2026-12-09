export const ALWAYS_ON = ['overview', 'staff_access', 'facility_settings', 'team_messages'];

export const FACILITY_SERVICE_CATALOG = [
  ['patients', 'Patient records'], ['visits', 'OPD and visits'], ['clinical_records', 'Clinical notes and diagnoses'],
  ['appointments', 'Appointments'], ['referrals', 'Referrals'], ['admissions', 'Admissions and beds'],
  ['laboratory', 'Laboratory'], ['procedures', 'Procedures'], ['therapy', 'Therapy'],
  ['prescriptions', 'Prescriptions'], ['pharmacy', 'Pharmacy'], ['medication_safety', 'Medication and allergy safety'],
  ['billing', 'Billing'], ['maternal_child', 'Maternal and child health'], ['community_care', 'Community care'],
  ['reports', 'Reports']
].map(([key, label]) => ({ key, label, required: ['patients','visits'].includes(key) }));

const shared = ['patients', 'visits', 'clinical_records', 'appointments', 'referrals', 'prescriptions', 'pharmacy', 'medication_safety', 'billing', 'maternal_child', 'reports', 'claims'];
const outpatient = [...shared, 'laboratory', 'therapy'];
const inpatient = [...outpatient, 'admissions', 'procedures'];
const hospital = [...inpatient, 'theatre', 'imaging', 'blood_bank', 'diet'];

export const FACILITY_PROFILES = {
  CHPS: [...shared, 'community_care'],
  CLINIC: outpatient,
  HEALTH_CENTRE: [...outpatient, 'community_care'],
  MATERNITY_HOME: [...inpatient, 'diet'],
  POLYCLINIC: [...inpatient, 'diet'],
  DISTRICT_HOSPITAL: hospital,
  REGIONAL_HOSPITAL: hospital,
  TEACHING_HOSPITAL: hospital,
  SPECIALIST: hospital,
  OTHER: outpatient
};

export function servicesForType(facilityType) {
  return FACILITY_PROFILES[facilityType] || outpatient;
}

const TARIFFS = {
  CHPS: [['CONSULT', 'OPD consultation', 'CONSULTATION', 0], ['MEDICINE', 'Dispensed medicine', 'MEDICINE', 0], ['LAB', 'Point-of-care test', 'LAB', 0]],
  CLINIC: [['CONSULT', 'OPD consultation', 'CONSULTATION', 20], ['LAB', 'Laboratory test', 'LAB', 15], ['MEDICINE', 'Dispensed medicine', 'MEDICINE', 0], ['PROC', 'Minor procedure', 'PROCEDURE', 40]],
  HEALTH_CENTRE: [['CONSULT', 'OPD consultation', 'CONSULTATION', 15], ['LAB', 'Laboratory test', 'LAB', 10], ['MEDICINE', 'Dispensed medicine', 'MEDICINE', 0], ['PROC', 'Minor procedure', 'PROCEDURE', 30]],
  MATERNITY_HOME: [['CONSULT', 'Maternity consultation', 'CONSULTATION', 20], ['LAB', 'Laboratory test', 'LAB', 15], ['BED-DAY', 'Lying-in day', 'BED', 25], ['PROC', 'Delivery care', 'PROCEDURE', 80]],
  POLYCLINIC: [['CONSULT', 'OPD consultation', 'CONSULTATION', 25], ['LAB', 'Laboratory test', 'LAB', 20], ['BED-DAY', 'Short-stay bed day', 'BED', 30], ['PROC', 'Procedure', 'PROCEDURE', 60]],
  HOSPITAL: [['CONSULT', 'OPD consultation', 'CONSULTATION', 40], ['LAB', 'Laboratory test', 'LAB', 25], ['BED-DAY', 'Inpatient bed day', 'BED', 50], ['PROC', 'Procedure', 'PROCEDURE', 120], ['THEATRE', 'Theatre case', 'PROCEDURE', 250], ['IMAGING', 'Imaging study', 'OTHER', 80], ['DIET', 'Inpatient diet day', 'OTHER', 15]]
};

function tariffKey(facilityType) {
  if (['DISTRICT_HOSPITAL', 'REGIONAL_HOSPITAL', 'TEACHING_HOSPITAL', 'SPECIALIST'].includes(facilityType)) return 'HOSPITAL';
  return TARIFFS[facilityType] ? facilityType : 'CLINIC';
}

export async function seedFacilityOperations(connection, facilityId, facilityType) {
  const allowed = new Set(servicesForType(facilityType));
  for (const serviceKey of allowed) {
    await connection.query('INSERT IGNORE INTO facility_services (facility_id,service_key,enabled) VALUES (?,?,1)', [facilityId, serviceKey]);
  }
  for (const [code, name, category, amount] of TARIFFS[tariffKey(facilityType)]) {
    await connection.query(`INSERT IGNORE INTO service_prices (facility_id,service_code,name,category,amount) VALUES (?,?,?,?,?)`, [facilityId, code, name, category, amount]);
  }
  if (facilityType === 'CHPS') {
    await connection.query(`INSERT IGNORE INTO facility_work_units (facility_id,unit_type,code,name) VALUES (?,?,?,?)`, [facilityId, 'CHPS_ZONE', 'ZONE-1', 'Community zone']);
  }
  if (!allowed.has('admissions')) return;
  const wards = facilityType === 'MATERNITY_HOME' || facilityType === 'POLYCLINIC'
    ? [['LW', 'WARD', 'Lying-in']]
    : [['MW', 'WARD', 'Male ward'], ['FW', 'WARD', 'Female ward'], ['MAT', 'WARD', 'Maternity']];
  for (const [code, unitType, name] of wards) {
    await connection.query('INSERT IGNORE INTO facility_work_units (facility_id,unit_type,code,name) VALUES (?,?,?,?)', [facilityId, unitType, code, name]);
    const [[unit]] = await connection.query('SELECT id FROM facility_work_units WHERE facility_id=? AND unit_type=? AND code=?', [facilityId, unitType, code]);
    for (let bed = 1; bed <= 4; bed += 1) {
      await connection.query('INSERT IGNORE INTO beds (facility_id,work_unit_id,bed_code,status) VALUES (?,?,?,?)', [facilityId, unit.id, `${code}-${bed}`, 'EMPTY']);
    }
  }
}

export async function chargeVisit(connection, { facilityId, patientId, encounterId, sourceType, sourceId, description, amount }) {
  const value = Number(amount);
  if (!Number.isFinite(value) || value < 0 || !encounterId || !patientId) return null;
  const [[existing]] = await connection.query('SELECT id FROM invoice_lines WHERE source_type=? AND source_id=?', [sourceType, sourceId]);
  if (existing) return existing.id;
  let [[invoice]] = await connection.query(`SELECT id,total_amount,amount_paid FROM invoices
    WHERE facility_id=? AND encounter_id=? AND status IN ('OPEN','PARTIALLY_PAID') ORDER BY id DESC LIMIT 1 FOR UPDATE`, [facilityId, encounterId]);
  if (!invoice) {
    const number = `GH-${facilityId}-${Date.now()}-${sourceId}`;
    const [created] = await connection.query(`INSERT INTO invoices
      (facility_id,patient_id,encounter_id,invoice_number,description,total_amount,payer)
      VALUES (?,?,?,?,?,0,'CASH')`, [facilityId, patientId, encounterId, number, 'Visit charges']);
    invoice = { id: created.insertId, total_amount: 0, amount_paid: 0 };
  }
  await connection.query(`INSERT INTO invoice_lines (invoice_id,description,quantity,unit_amount,source_type,source_id)
    VALUES (?,?,1,?,?,?)`, [invoice.id, description.slice(0, 240), value, sourceType, sourceId]);
  const total = Number(invoice.total_amount) + value;
  const paid = Number(invoice.amount_paid);
  const status = total === 0 || paid >= total ? 'PAID' : paid > 0 ? 'PARTIALLY_PAID' : 'OPEN';
  await connection.query('UPDATE invoices SET total_amount=?,status=? WHERE id=?', [total, status, invoice.id]);
  return invoice.id;
}

export async function priceAmount(connection, facilityId, serviceCode) {
  const [[row]] = await connection.query('SELECT amount,name FROM service_prices WHERE facility_id=? AND service_code=? AND active=1', [facilityId, serviceCode]);
  return { amount: Number(row?.amount || 0), name: row?.name || serviceCode };
}
