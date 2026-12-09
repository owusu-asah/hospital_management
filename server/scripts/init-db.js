import '../src/env.js';
import mysql from 'mysql2/promise';
import bcrypt from 'bcryptjs';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { seedFacilityRolePermissions } from '../src/access.js';
import { seedFacilityOperations } from '../src/facility-profile.js';
import { isValidPassword } from '../src/password-recovery.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const dbName = process.env.DB_NAME || 'hosp_ghana';
if (!/^[A-Za-z0-9_]+$/.test(dbName)) throw new Error('DB_NAME may contain only letters, digits, and underscores.');
const bootstrapPassword=process.env.BOOTSTRAP_ADMIN_PASSWORD;
const demoPassword=process.env.DEMO_USERS_PASSWORD||bootstrapPassword;
if(!isValidPassword(bootstrapPassword))throw new Error('Set BOOTSTRAP_ADMIN_PASSWORD to 12–72 characters (maximum 72 UTF-8 bytes) in .env before initializing.');
if(!isValidPassword(demoPassword))throw new Error('DEMO_USERS_PASSWORD must be 12–72 characters (maximum 72 UTF-8 bytes).');
const connection = await mysql.createConnection({ host: process.env.DB_HOST || '127.0.0.1', port: Number(process.env.DB_PORT || 3306), user: process.env.DB_USER || 'root', password: process.env.DB_PASSWORD || '', multipleStatements: true });

async function hasIndex(table, index) {
  const [[row]] = await connection.query(`SELECT 1 AS present FROM information_schema.statistics
    WHERE table_schema=DATABASE() AND table_name=? AND index_name=? LIMIT 1`, [table, index]);
  return Boolean(row);
}

async function hasConstraint(table, constraint) {
  const [[row]] = await connection.query(`SELECT 1 AS present FROM information_schema.table_constraints
    WHERE constraint_schema=DATABASE() AND table_name=? AND constraint_name=? LIMIT 1`, [table, constraint]);
  return Boolean(row);
}

async function hasColumn(table, column) {
  const [[row]] = await connection.query(`SELECT 1 AS present FROM information_schema.columns
    WHERE table_schema=DATABASE() AND table_name=? AND column_name=? LIMIT 1`, [table, column]);
  return Boolean(row);
}

async function ensureSchemaForeignKeyPrerequisites() {
  const [[usersTable]] = await connection.query(`SELECT 1 AS present FROM information_schema.tables
    WHERE table_schema=DATABASE() AND table_name='users' LIMIT 1`);
  if (!usersTable || await hasIndex('users', 'uq_user_id_facility')) return;
  if (!await hasColumn('users', 'facility_id')) {
    throw new Error('Cannot add facility-scoped work-unit constraints: the existing users table has no facility_id column.');
  }
  await connection.query('ALTER TABLE users ADD UNIQUE KEY uq_user_id_facility (id,facility_id)');
}

async function ensureTenantIntegrity() {
  const [[orphanEncounters]] = await connection.query(`SELECT COUNT(*) AS total FROM encounters e
    LEFT JOIN patient_facilities pf ON pf.patient_id=e.patient_id AND pf.facility_id=e.facility_id
    WHERE pf.patient_id IS NULL`);
  const [[invalidAssignments]] = await connection.query(`SELECT COUNT(*) AS total FROM patient_user_assignments a
    LEFT JOIN patient_facilities pf ON pf.patient_id=a.patient_id AND pf.facility_id=a.facility_id
    LEFT JOIN users u ON u.id=a.user_id AND u.facility_id=a.facility_id
    LEFT JOIN users assigner ON assigner.id=a.assigned_by AND assigner.facility_id=a.facility_id
    WHERE pf.patient_id IS NULL OR u.id IS NULL OR (a.assigned_by IS NOT NULL AND assigner.id IS NULL)`);
  if (Number(orphanEncounters.total) || Number(invalidAssignments.total)) {
    throw new Error(`Tenant-integrity migration stopped: found ${orphanEncounters.total} encounters and ${invalidAssignments.total} patient assignments linked across facilities or to missing facility records. Back up the database and correct those rows before retrying.`);
  }

  if (!await hasIndex('users', 'uq_user_id_facility')) {
    await connection.query('ALTER TABLE users ADD UNIQUE KEY uq_user_id_facility (id,facility_id)');
  }
  if (!await hasIndex('encounters', 'uq_encounter_id_facility')) {
    await connection.query('ALTER TABLE encounters ADD UNIQUE KEY uq_encounter_id_facility (id,facility_id)');
  }

  const foreignKeys = [
    ['encounters', 'fk_enc_patient_facility', 'ALTER TABLE encounters ADD CONSTRAINT fk_enc_patient_facility FOREIGN KEY (patient_id,facility_id) REFERENCES patient_facilities(patient_id,facility_id)'],
    ['patient_user_assignments', 'fk_assignment_patient_facility', 'ALTER TABLE patient_user_assignments ADD CONSTRAINT fk_assignment_patient_facility FOREIGN KEY (patient_id,facility_id) REFERENCES patient_facilities(patient_id,facility_id)'],
    ['patient_user_assignments', 'fk_assignment_user_facility', 'ALTER TABLE patient_user_assignments ADD CONSTRAINT fk_assignment_user_facility FOREIGN KEY (user_id,facility_id) REFERENCES users(id,facility_id)'],
    ['patient_user_assignments', 'fk_assignment_assigner_facility', 'ALTER TABLE patient_user_assignments ADD CONSTRAINT fk_assignment_assigner_facility FOREIGN KEY (assigned_by,facility_id) REFERENCES users(id,facility_id)']
  ];
  for (const [table, name, sql] of foreignKeys) {
    if (!await hasConstraint(table, name)) await connection.query(sql);
  }
}

async function ensureLabWorkflow() {
  const columns = [
    ['specimen_barcode', 'VARCHAR(64) NULL'],
    ['collected_at', 'TIMESTAMP NULL'], ['collected_by', 'BIGINT UNSIGNED NULL'],
    ['resulted_by', 'BIGINT UNSIGNED NULL'], ['verified_at', 'TIMESTAMP NULL'], ['verified_by', 'BIGINT UNSIGNED NULL'],
    ['is_critical', 'BOOLEAN NOT NULL DEFAULT FALSE'], ['critical_notified_at', 'TIMESTAMP NULL'],
    ['critical_acknowledged_at', 'TIMESTAMP NULL'], ['critical_acknowledged_by', 'BIGINT UNSIGNED NULL'],
    ['rejection_reason', 'VARCHAR(500) NULL'], ['rejected_at', 'TIMESTAMP NULL'], ['rejected_by', 'BIGINT UNSIGNED NULL']
  ];
  for (const [name, definition] of columns) {
    if (!await hasColumn('lab_orders', name)) await connection.query(`ALTER TABLE lab_orders ADD COLUMN ${name} ${definition}`);
  }
  const [[statusColumn]] = await connection.query(`SELECT column_type FROM information_schema.columns
    WHERE table_schema=DATABASE() AND table_name='lab_orders' AND column_name='status'`);
  if (statusColumn && !String(statusColumn.column_type).includes('PENDING_VERIFICATION')) {
    await connection.query(`ALTER TABLE lab_orders MODIFY status
      ENUM('ORDERED','COLLECTED','IN_PROGRESS','PENDING_VERIFICATION','RESULTED','REJECTED','CANCELLED') NOT NULL DEFAULT 'ORDERED'`);
  }
  if (!await hasIndex('lab_orders', 'uq_lab_specimen_barcode')) {
    await connection.query('ALTER TABLE lab_orders ADD UNIQUE KEY uq_lab_specimen_barcode (specimen_barcode)');
  }
  if (!await hasIndex('lab_orders', 'idx_lab_critical')) {
    await connection.query('ALTER TABLE lab_orders ADD INDEX idx_lab_critical (is_critical,critical_acknowledged_at)');
  }
}

async function ensureScopedAccessAndSessions() {
  const userColumns = [
    ['failed_login_attempts', 'INT UNSIGNED NOT NULL DEFAULT 0'],
    ['locked_until', 'TIMESTAMP NULL'],
    ['session_version', 'INT UNSIGNED NOT NULL DEFAULT 0'],
    ['must_change_password', 'BOOLEAN NOT NULL DEFAULT FALSE'],
    ['password_changed_at', 'TIMESTAMP NULL']
  ];
  for (const [name, definition] of userColumns) {
    if (!await hasColumn('users', name)) await connection.query(`ALTER TABLE users ADD COLUMN ${name} ${definition}`);
  }
  await connection.query(`ALTER TABLE facility_role_data_policies MODIFY patient_scope
    ENUM('FACILITY','ASSIGNED_PATIENTS','DEPARTMENT','WARD','CHPS_ZONE','CARE_TEAM') NOT NULL DEFAULT 'FACILITY'`);
}

async function ensureFacilityProfiles() {
  const columns = [
    ['medicines', 'unit_price', 'DECIMAL(12,2) NOT NULL DEFAULT 0'],
    ['admissions', 'bed_id', 'BIGINT UNSIGNED NULL'],
    ['invoices', 'payer', "ENUM('CASH','NHIS','EXEMPT','MOBILE_MONEY','OTHER') NOT NULL DEFAULT 'CASH'"]
  ];
  for (const [table, name, definition] of columns) {
    if (!await hasColumn(table, name)) await connection.query(`ALTER TABLE ${table} ADD COLUMN ${name} ${definition}`);
  }
  if (!await hasIndex('admissions', 'idx_admission_bed')) {
    await connection.query('ALTER TABLE admissions ADD INDEX idx_admission_bed (facility_id,bed_id,status)');
  }
  if (!await hasConstraint('admissions', 'fk_admission_bed_facility')) {
    await connection.query(`ALTER TABLE admissions ADD CONSTRAINT fk_admission_bed_facility
      FOREIGN KEY (bed_id,facility_id) REFERENCES beds(id,facility_id)`);
  }
}

async function ensureOfflineReporting() {
  const columns = [
    ['facilities', 'dhims_org_unit_id', 'VARCHAR(64) NULL'],
    ['patients', 'client_mutation_id', 'CHAR(36) NULL'],
    ['encounters', 'client_mutation_id', 'CHAR(36) NULL']
  ];
  for (const [table, name, definition] of columns) {
    if (!await hasColumn(table, name)) await connection.query(`ALTER TABLE ${table} ADD COLUMN ${name} ${definition}`);
  }
  if (!await hasIndex('patients', 'uq_patient_client_mutation')) {
    await connection.query('ALTER TABLE patients ADD UNIQUE KEY uq_patient_client_mutation (client_mutation_id)');
  }
  if (!await hasIndex('encounters', 'uq_encounter_client_mutation')) {
    await connection.query('ALTER TABLE encounters ADD UNIQUE KEY uq_encounter_client_mutation (client_mutation_id)');
  }
}

async function ensurePasswordRecovery() {
  if (!await hasColumn('users', 'email_verified_at')) {
    await connection.query('ALTER TABLE users ADD COLUMN email_verified_at TIMESTAMP NULL');
  }
  await connection.query(`CREATE TABLE IF NOT EXISTS auth_recovery_tokens (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    purpose ENUM('PASSWORD_RESET','EMAIL_VERIFICATION') NOT NULL,
    token_hash CHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMP NOT NULL,
    used_at TIMESTAMP NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_auth_recovery_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_auth_recovery_user_purpose (user_id,purpose,created_at),
    INDEX idx_auth_recovery_expiry (expires_at,used_at)
  )`);
}

async function runMigrations() {
  await connection.query(`CREATE TABLE IF NOT EXISTS schema_migrations (
    version VARCHAR(100) PRIMARY KEY, description VARCHAR(240) NOT NULL,
    applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  const migrations = [
    ['001_tenant_integrity', 'Enforce same-facility patient, staff, and encounter relationships', ensureTenantIntegrity],
    ['002_lab_workflow', 'Add specimen collection, verification, and critical-result workflow fields', ensureLabWorkflow],
    ['003_scoped_access_sessions', 'Add work-unit patient scopes and account session controls', ensureScopedAccessAndSessions],
    ['004_facility_profiles', 'Add facility service profiles, configurable pricing, and bed references', ensureFacilityProfiles],
    ['005_offline_reporting', 'Add idempotent offline patient/visit keys and Ghana reporting mappings', ensureOfflineReporting],
    ['006_password_recovery', 'Add verified email and one-time password recovery tokens', ensurePasswordRecovery]
  ];
  for (const [version, description, apply] of migrations) {
    const [[row]] = await connection.query('SELECT version FROM schema_migrations WHERE version=?', [version]);
    if (row) continue;
    await apply();
    await connection.query('INSERT INTO schema_migrations (version,description) VALUES (?,?)', [version, description]);
    console.log(`Applied database migration ${version}: ${description}`);
  }
}

try {
  await connection.query(`CREATE DATABASE IF NOT EXISTS \`${dbName}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci`);
  await connection.query(`USE \`${dbName}\``);
  await ensureSchemaForeignKeyPrerequisites();
  const schema = await readFile(path.join(here, '..', 'sql', 'schema.sql'), 'utf8');
  await connection.query(schema);
  await runMigrations();
  const [facilities] = await connection.query('SELECT id,facility_type FROM facilities');
  for (const facility of facilities) {
    await seedFacilityRolePermissions(connection, facility.id);
    await seedFacilityOperations(connection, facility.id, facility.facility_type);
  }
  const passwordHash = await bcrypt.hash(bootstrapPassword, 12);
  await connection.query(`INSERT IGNORE INTO users (facility_id, display_name, email, password_hash, role)
    VALUES (1, 'System Administrator', ?, ?, 'SYSTEM_ADMIN')`,
    [process.env.BOOTSTRAP_ADMIN_EMAIL || 'admin@hosp.local', passwordHash]);

  // Fictional role walkthrough accounts. INSERT IGNORE keeps passwords and
  // facility assignments intact when this additive initializer is rerun.
  const demoPasswordHash = await bcrypt.hash(demoPassword, 12);
  const facilityRows = await connection.query('SELECT id,code,name,facility_type FROM facilities WHERE code IN (?,?,?,?,?,?)',
    ['FAC-001','FAC-002','FAC-003','FAC-004','FAC-005','FAC-006']);
  const facilityByCode = new Map(facilityRows[0].map(row => [row.code,row]));
  const demoStaff = [
    ['FAC-001','admin.adom@demo.hosp.local','Adom Facility Administrator','FACILITY_ADMIN'],
    ['FAC-001','clinician.adom@demo.hosp.local','Adom Clinician','CLINICIAN'],
    ['FAC-001','nurse.adom@demo.hosp.local','Adom Nurse Midwife','NURSE_MIDWIFE'],
    ['FAC-001','records.adom@demo.hosp.local','Adom Records Officer','RECORDS_OFFICER'],
    ['FAC-002','admin.gaeast@demo.hosp.local','Ga East Facility Administrator','FACILITY_ADMIN'],
    ['FAC-002','clinician.gaeast@demo.hosp.local','Ga East Clinician','CLINICIAN'],
    ['FAC-002','nurse.gaeast@demo.hosp.local','Ga East Nurse Midwife','NURSE_MIDWIFE'],
    ['FAC-002','lab.gaeast@demo.hosp.local','Ga East Lab Technician','LAB_TECH'],
    ['FAC-002','pharmacy.gaeast@demo.hosp.local','Ga East Pharmacist','PHARMACIST'],
    ['FAC-002','cashier.gaeast@demo.hosp.local','Ga East Cashier','CASHIER'],
    ['FAC-002','records.gaeast@demo.hosp.local','Ga East Records Officer','RECORDS_OFFICER'],
    ['FAC-002','reports.gaeast@demo.hosp.local','Ga East Reporting Officer','REPORTING_OFFICER'],
    ['FAC-003','admin.dome@demo.hosp.local','Dome Facility Administrator','FACILITY_ADMIN'],
    ['FAC-003','clinician.dome@demo.hosp.local','Dome Clinician','CLINICIAN'],
    ['FAC-003','records.dome@demo.hosp.local','Dome Records Officer','RECORDS_OFFICER'],
    ['FAC-004','admin.chps@demo.hosp.local','Abokobi CHPS Facility Administrator','FACILITY_ADMIN'],
    ['FAC-004','nurse.chps@demo.hosp.local','Abokobi CHPS Community Nurse','NURSE_MIDWIFE'],
    ['FAC-004','clinician.chps@demo.hosp.local','Abokobi CHPS Clinician','CLINICIAN'],
    ['FAC-005','admin.madina@demo.hosp.local','Madina Polyclinic Administrator','FACILITY_ADMIN'],
    ['FAC-005','clinician.madina@demo.hosp.local','Madina Polyclinic Clinician','CLINICIAN'],
    ['FAC-005','nurse.madina@demo.hosp.local','Madina Polyclinic Nurse Midwife','NURSE_MIDWIFE'],
    ['FAC-005','lab.madina@demo.hosp.local','Madina Polyclinic Lab Technician','LAB_TECH'],
    ['FAC-005','cashier.madina@demo.hosp.local','Madina Polyclinic Cashier','CASHIER'],
    ['FAC-006','admin.garh@demo.hosp.local','Regional Hospital Administrator','FACILITY_ADMIN'],
    ['FAC-006','clinician.garh@demo.hosp.local','Regional Hospital Clinician','CLINICIAN'],
    ['FAC-006','nurse.garh@demo.hosp.local','Regional Hospital Nurse Midwife','NURSE_MIDWIFE'],
    ['FAC-006','lab.garh@demo.hosp.local','Regional Hospital Lab Technician','LAB_TECH'],
    ['FAC-006','pharmacy.garh@demo.hosp.local','Regional Hospital Pharmacist','PHARMACIST'],
    ['FAC-006','cashier.garh@demo.hosp.local','Regional Hospital Cashier','CASHIER'],
    ['FAC-006','records.garh@demo.hosp.local','Regional Hospital Records Officer','RECORDS_OFFICER'],
    ['FAC-006','reports.garh@demo.hosp.local','Regional Hospital Reporting Officer','REPORTING_OFFICER']
  ];
  for (const [facilityCode,email,displayName,role] of demoStaff) {
    const facility = facilityByCode.get(facilityCode);
    if (!facility) throw new Error(`Seed facility ${facilityCode} is missing.`);
    await connection.query('INSERT IGNORE INTO users (facility_id,display_name,email,password_hash,role) VALUES (?,?,?,?,?)',
      [facility.id,displayName,email,demoPasswordHash,role]);
  }

  const demoPatients = [
    ['FAC-001','GH-DEMO-ADOM-001','Akosua','Nyarko','F','1992-04-17','0240001001','Abokobi','Ga East'],
    ['FAC-001','GH-DEMO-ADOM-002','Kofi','Tetteh','M','1986-09-02','0240001002','Abokobi','Ga East'],
    ['FAC-002','GH-DEMO-GAEAST-001','Mabel','Ofori','F','1977-02-11','0240002001','Ashongman','Ga East'],
    ['FAC-002','GH-DEMO-GAEAST-002','Kwame','Agyeman','M','2001-06-29','0240002002','Haatso','Ga East'],
    ['FAC-003','GH-DEMO-DOME-001','Esi','Boadu','F','1998-12-05','0240003001','Dome','Ga East'],
    ['FAC-003','GH-DEMO-DOME-002','Yaw','Addo','M','1989-03-21','0240003002','Dome','Ga East'],
    ['FAC-004','GH-DEMO-CHPS-001','Abena','Asante','F','1995-08-14','0240004001','Abokobi','Ga East'],
    ['FAC-004','GH-DEMO-CHPS-002','Yaw','Owusu','M','2019-01-08','0240004002','Abokobi','Ga East'],
    ['FAC-005','GH-DEMO-MADINA-001','Efua','Quaye','F','1984-05-26','0240005001','Madina','La Nkwantanang-Madina'],
    ['FAC-005','GH-DEMO-MADINA-002','Nana','Boateng','M','2012-10-30','0240005002','Madina','La Nkwantanang-Madina'],
    ['FAC-006','GH-DEMO-REGIONAL-001','Adwoa','Kusi','F','1969-11-13','0240006001','Osu','Accra Metropolitan'],
    ['FAC-006','GH-DEMO-REGIONAL-002','Kwesi','Lartey','M','1990-07-19','0240006002','Kaneshie','Accra Metropolitan']
  ];
  for (const [facilityCode,number,givenName,familyName,sex,dob,phone,community,district] of demoPatients) {
    const facility = facilityByCode.get(facilityCode);
    await connection.query(`INSERT IGNORE INTO patients
      (patient_number,given_name,family_name,sex,date_of_birth,phone,community,district,nhis_number)
      VALUES (?,?,?,?,?,?,?,?,?)`,[number,givenName,familyName,sex,dob,phone,community,district,`DEMO-NHIS-${number.slice(-3)}`]);
    const [[patient]] = await connection.query('SELECT id FROM patients WHERE patient_number=?',[number]);
    await connection.query('INSERT IGNORE INTO patient_facilities (patient_id,facility_id,local_record_number) VALUES (?,?,?)',
      [patient.id,facility.id,number]);
    const nurseEmail = demoStaff.find(item => item[0]===facilityCode && item[3]==='NURSE_MIDWIFE')?.[1];
    const clinicianEmail = demoStaff.find(item => item[0]===facilityCode && item[3]==='CLINICIAN')?.[1];
    const assignedEmail = number.endsWith('001') ? nurseEmail : clinicianEmail;
    if (assignedEmail) {
      const [[staff]] = await connection.query('SELECT id FROM users WHERE email=? AND facility_id=?',[assignedEmail,facility.id]);
      await connection.query('INSERT IGNORE INTO patient_user_assignments (facility_id,patient_id,user_id,assigned_by) VALUES (?,?,?,?)',
        [facility.id,patient.id,staff.id,staff.id]);
    }
    const reason = `Demo scenario: ${number}`;
    await connection.query(`INSERT INTO encounters (patient_id,facility_id,encounter_type,reason,status)
      SELECT ?,?, 'OPD', ?, 'REGISTERED' WHERE NOT EXISTS
      (SELECT 1 FROM encounters WHERE patient_id=? AND facility_id=? AND reason=?)`,
      [patient.id,facility.id,reason,patient.id,facility.id,reason]);
    const [[encounter]] = await connection.query('SELECT id FROM encounters WHERE patient_id=? AND facility_id=? AND reason=? ORDER BY id LIMIT 1',
      [patient.id,facility.id,reason]);
    await connection.query(`INSERT IGNORE INTO clinical_notes (encounter_id,assessment,history,plan)
      VALUES (?,?,?,?)`,[encounter.id,'Fictional demo note for role access demonstration.',
      'Seeded demonstration content only; no real patient information.','Demo only. Not for clinical use.']);
  }
  const adomFacility=facilityByCode.get('FAC-001');
  const [[demoAllergyPatient]]=await connection.query('SELECT id FROM patients WHERE patient_number=?',['GH-DEMO-ADOM-001']);
  const [[demoAllergyRecorder]]=await connection.query('SELECT id FROM users WHERE email=? AND facility_id=?',['admin.adom@demo.hosp.local',adomFacility.id]);
  await connection.query(`INSERT IGNORE INTO patient_allergies
    (facility_id,patient_id,allergen,reaction,severity,status,notes,recorded_by)
    VALUES (?,?,?,'Fictional test reaction only.','MILD','UNCONFIRMED','Seeded example for testing; verify before any care.',?)`,
    [adomFacility.id,demoAllergyPatient.id,'Demo: penicillin',demoAllergyRecorder.id]);
  const gaEastFacility=facilityByCode.get('FAC-002');
  await connection.query(`INSERT INTO lab_orders (encounter_id,test_name,specimen,priority)
    SELECT e.id,'Demo malaria RDT','Whole blood','URGENT' FROM encounters e
    WHERE e.facility_id=? AND e.reason='Demo scenario: GH-DEMO-GAEAST-001'
      AND NOT EXISTS (SELECT 1 FROM lab_orders l WHERE l.encounter_id=e.id AND l.test_name='Demo malaria RDT')`,[gaEastFacility.id]);
  const chpsId = facilityByCode.get('FAC-004').id;
  const hospitalId = facilityByCode.get('FAC-002').id;
  const [[referralEncounter]] = await connection.query(`SELECT id FROM encounters
    WHERE facility_id=? AND reason='Demo scenario: GH-DEMO-CHPS-002' ORDER BY id LIMIT 1`,[chpsId]);
  if (referralEncounter) {
    await connection.query(`INSERT INTO referrals
      (encounter_id,from_facility_id,to_facility_id,urgency,reason,clinical_summary)
      SELECT ?,?,?,'URGENT','Demo referral from CHPS to district hospital',
        'Fictional handover for access-control demonstration; no real patient data.'
      WHERE NOT EXISTS (SELECT 1 FROM referrals WHERE encounter_id=? AND to_facility_id=?)`,
      [referralEncounter.id,chpsId,hospitalId,referralEncounter.id,hospitalId]);
    await connection.query("UPDATE encounters SET status='REFERRED' WHERE id=? AND status='REGISTERED'",[referralEncounter.id]);
  }
  console.log(`Initialized ${dbName}: ${facilityByCode.size} demo facilities, ${demoStaff.length} staff profiles, ${demoPatients.length} fictional patients.`);
} finally { await connection.end(); }
