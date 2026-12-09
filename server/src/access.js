export const ACCESS_MODULES = [
  ['overview', 'Overview'], ['patients', 'Patients'], ['visits', 'Visits'], ['clinical_records', 'Clinical notes & diagnoses'], ['appointments', 'Appointments'],
  ['referrals', 'Referrals'], ['admissions', 'Admissions'], ['laboratory', 'Laboratory'], ['procedures', 'Procedures'],
  ['therapy', 'Therapy'], ['prescriptions', 'Prescriptions'], ['pharmacy', 'Pharmacy'], ['medication_safety', 'Medication & allergy safety'], ['billing', 'Billing'],
  ['maternal_child', 'Maternal & child'], ['community_care', 'Community care'], ['team_messages', 'Team messages'],
  ['reports', 'Reports'], ['staff_access', 'Staff & access'], ['facility_settings', 'Facility settings']
].map(([key, label]) => ({ key, label }));

export const ACCESS_ROLES = [
  'FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE','LAB_TECH','PHARMACIST','RECORDS_OFFICER','CASHIER','REPORTING_OFFICER'
];

export const ACCESS_ROLE_PROFILES = [
  { role:'SYSTEM_ADMIN', description:'Platform operator. Can provision facilities and their first staff accounts; clinical and patient data remain limited to the administrator’s own facility.' },
  { role:'FACILITY_ADMIN', description:'Hospital administrator. Full access within one facility, including staff, role profiles, settings, and facility records.' },
  { role:'CLINICIAN', description:'Provides clinical care: assigned or facility patient demographics, visits, notes, diagnoses, orders, referrals, and care plans as granted.' },
  { role:'NURSE_MIDWIFE', description:'Provides nursing, maternity, child welfare, triage, and follow-up care as granted; patient details follow the facility’s field and caseload policy.' },
  { role:'LAB_TECH', description:'Works laboratory orders and results, with limited patient identifiers needed to match specimens.' },
  { role:'PHARMACIST', description:'Manages prescriptions and medicine stock and can review medication and allergy safety records, with limited patient identifiers needed for dispensing.' },
  { role:'RECORDS_OFFICER', description:'Registers and maintains demographic records, appointments, and referral/admin records as granted; clinical notes are separately restricted.' },
  { role:'CASHIER', description:'Handles invoices, payment status, and permitted NHIS/identity fields; no clinical notes by default.' },
  { role:'REPORTING_OFFICER', description:'Views facility service summaries and routine aggregate exports; no patient-level records by default.' }
];

export const PATIENT_DATA_FIELDS = [
  ['patient_name','Patient name'], ['patient_number','Patient number'], ['sex','Sex'],
  ['date_of_birth','Date of birth'], ['phone','Phone number'], ['community','Community'], ['district','District'],
  ['nhis_number','NHIS number'], ['national_id','Ghana Card / National ID'], ['emergency_contact','Emergency contact']
].map(([key,label])=>({key,label}));

const all = ACCESS_MODULES.map(module => module.key);
const readable = {
  FACILITY_ADMIN: all,
  CLINICIAN: ['overview','patients','visits','clinical_records','appointments','referrals','admissions','laboratory','procedures','therapy','prescriptions','medication_safety','maternal_child','community_care','team_messages'],
  NURSE_MIDWIFE: ['overview','patients','visits','clinical_records','appointments','referrals','admissions','laboratory','therapy','prescriptions','medication_safety','maternal_child','community_care','team_messages'],
  LAB_TECH: ['overview','patients','laboratory','team_messages'],
  PHARMACIST: ['overview','patients','prescriptions','pharmacy','medication_safety','team_messages'],
  RECORDS_OFFICER: ['overview','patients','visits','appointments','referrals','admissions','reports'],
  CASHIER: ['overview','patients','billing'],
  REPORTING_OFFICER: ['overview','reports']
};
const writable = {
  FACILITY_ADMIN: all,
  CLINICIAN: ['patients','visits','clinical_records','appointments','referrals','admissions','laboratory','procedures','therapy','prescriptions','medication_safety','maternal_child','community_care','team_messages'],
  NURSE_MIDWIFE: ['patients','visits','clinical_records','appointments','referrals','admissions','laboratory','therapy','prescriptions','medication_safety','maternal_child','community_care','team_messages'],
  LAB_TECH: ['laboratory','team_messages'],
  PHARMACIST: ['pharmacy','medication_safety','team_messages'],
  RECORDS_OFFICER: ['patients','visits','appointments','referrals'],
  CASHIER: ['billing'],
  REPORTING_OFFICER: []
};

export function defaultRolePermission(role, moduleKey) {
  const canView = (readable[role] || []).includes(moduleKey);
  const canWrite = (writable[role] || []).includes(moduleKey);
  const roleOverrides = {
    PHARMACIST: { prescriptions: { canCreate: false, canUpdate: true } },
    LAB_TECH: { laboratory: { canCreate: false, canUpdate: true } }
  };
  return { canView, canCreate: roleOverrides[role]?.[moduleKey]?.canCreate ?? canWrite,
    canUpdate: roleOverrides[role]?.[moduleKey]?.canUpdate ?? canWrite, canDelete: false };
}

export function defaultRoleDataPolicy(role) {
  const fullClinical=['patient_name','patient_number','sex','date_of_birth','phone','community','district','nhis_number','emergency_contact'];
  const fields={
    FACILITY_ADMIN:PATIENT_DATA_FIELDS.map(f=>f.key), CLINICIAN:fullClinical, NURSE_MIDWIFE:fullClinical,
    LAB_TECH:['patient_name','patient_number','sex'], PHARMACIST:['patient_name','patient_number','sex'],
    RECORDS_OFFICER:['patient_name','patient_number','sex','date_of_birth','phone','community','district','nhis_number','national_id'],
    CASHIER:['patient_name','patient_number','nhis_number'], REPORTING_OFFICER:[]
  };
  return {patient_scope:'FACILITY',visible_fields:fields[role]||[]};
}

export function moduleForApiPath(path) {
  if (/^\/(auth\/|health$)/.test(path)) return null;
  if (/^\/dashboard(?:\/|$)/.test(path)) return 'overview';
  if (/^\/patients(?:\/|$)/.test(path)) return 'patients';
  if (/^\/clinical-notes(?:\/|$)/.test(path) || /^\/diagnoses(?:\/|$)/.test(path) || /^\/encounters\/\d+\/diagnoses(?:\/|$)/.test(path)) return 'clinical_records';
  if (/^\/patient-safety(?:\/|$)/.test(path)) return 'medication_safety';
  if (/^\/encounters(?:\/|$)/.test(path)) return 'visits';
  if (/^\/appointments(?:\/|$)/.test(path)) return 'appointments';
  if (/^\/referrals(?:\/|$)/.test(path) || /^\/facilities(?:\/|$)/.test(path)) return 'referrals';
  if (/^\/admissions(?:\/|$)/.test(path)) return 'admissions';
  if (/^\/lab-orders(?:\/|$)/.test(path)) return 'laboratory';
  if (/^\/procedures(?:\/|$)/.test(path)) return 'procedures';
  if (/^\/therapy(?:\/|$)/.test(path)) return 'therapy';
  if (/^\/prescriptions(?:\/|$)/.test(path)) return 'prescriptions';
  if (/^\/(medicines|stock-movements|wards)(?:\/|$)/.test(path)) return 'pharmacy';
  if (/^\/billing(?:\/|$)/.test(path)) return 'billing';
  if (/^\/(maternal|deliveries|immunisations|child-growth|nutrition)(?:\/|$)/.test(path)) return 'maternal_child';
  if (/^\/(households|outreach)(?:\/|$)/.test(path)) return 'community_care';
  if (/^\/(messages|staff\/colleagues)(?:\/|$)/.test(path)) return 'team_messages';
  if (/^\/reports(?:\/|$)/.test(path)) return 'reports';
  if (/^\/beds(?:\/|$)/.test(path)) return 'admissions';
  if (/^\/facility-services(?:\/|$)/.test(path) || /^\/facility-(?:wards|beds|reporting-settings)(?:\/|$)/.test(path)) return 'facility_settings';
  if (/^\/admin(?:\/|$)/.test(path)) return 'staff_access';
  if (/^\/facility-settings(?:\/|$)/.test(path)) return 'facility_settings';
  return null;
}

export function permissionAction(method, path = '') {
  if (method === 'GET' || method === 'HEAD') return 'can_view';
  if (method === 'POST' && /\/dispense$/.test(path)) return 'can_update';
  if (method === 'POST') return 'can_create';
  if (method === 'PATCH' || method === 'PUT') return 'can_update';
  if (method === 'DELETE') return 'can_delete';
  return null;
}

export async function seedFacilityRolePermissions(connection, facilityId) {
  const values = [];
  for (const role of ACCESS_ROLES) {
    for (const { key } of ACCESS_MODULES) {
      const permission = defaultRolePermission(role, key);
      values.push([facilityId, role, key, permission.canView, permission.canCreate, permission.canUpdate, permission.canDelete]);
    }
  }
  await connection.query(`INSERT IGNORE INTO facility_role_permissions
    (facility_id,role,module_key,can_view,can_create,can_update,can_delete) VALUES ?`, [values]);
  for (const role of ACCESS_ROLES) {
    const policy=defaultRoleDataPolicy(role);
    await connection.query(`INSERT IGNORE INTO facility_role_data_policies
      (facility_id,role,patient_scope,visible_fields) VALUES (?,?,?,?)`,
    [facilityId,role,policy.patient_scope,JSON.stringify(policy.visible_fields)]);
  }
}
