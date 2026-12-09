CREATE TABLE IF NOT EXISTS facilities (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  code VARCHAR(32) NOT NULL UNIQUE,
  name VARCHAR(160) NOT NULL,
  facility_type ENUM('CHPS','CLINIC','MATERNITY_HOME','HEALTH_CENTRE','POLYCLINIC','DISTRICT_HOSPITAL','REGIONAL_HOSPITAL','TEACHING_HOSPITAL','SPECIALIST','OTHER') NOT NULL,
  region VARCHAR(80) NOT NULL DEFAULT '', district VARCHAR(100) NOT NULL DEFAULT '', sub_district VARCHAR(100) NULL,
  dhims_org_unit_id VARCHAR(64) NULL,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  failed_login_attempts INT UNSIGNED NOT NULL DEFAULT 0,
  locked_until TIMESTAMP NULL,
  session_version INT UNSIGNED NOT NULL DEFAULT 0,
  must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
  password_changed_at TIMESTAMP NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS facility_services (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  facility_id BIGINT UNSIGNED NOT NULL,
  service_key VARCHAR(48) NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_facility_service (facility_id, service_key),
  CONSTRAINT fk_facility_service_facility FOREIGN KEY (facility_id) REFERENCES facilities(id)
);

CREATE TABLE IF NOT EXISTS service_prices (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  facility_id BIGINT UNSIGNED NOT NULL,
  service_code VARCHAR(48) NOT NULL,
  name VARCHAR(160) NOT NULL,
  category VARCHAR(48) NOT NULL,
  amount DECIMAL(12,2) NOT NULL DEFAULT 0,
  active BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uq_facility_service_price (facility_id, service_code),
  CONSTRAINT fk_service_price_facility FOREIGN KEY (facility_id) REFERENCES facilities(id)
);

CREATE TABLE IF NOT EXISTS facility_reporting_mappings (
  facility_id BIGINT UNSIGNED NOT NULL,
  metric_key VARCHAR(48) NOT NULL,
  data_element_id VARCHAR(64) NOT NULL,
  category_option_combo_id VARCHAR(64) NULL,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (facility_id,metric_key),
  CONSTRAINT fk_reporting_mapping_facility FOREIGN KEY (facility_id) REFERENCES facilities(id)
);

CREATE TABLE IF NOT EXISTS patients (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  client_mutation_id CHAR(36) NULL,
  patient_number VARCHAR(40) NOT NULL UNIQUE,
  given_name VARCHAR(100) NOT NULL, family_name VARCHAR(100) NOT NULL,
  other_names VARCHAR(150) NULL,
  sex ENUM('F','M','X','U') NOT NULL,
  date_of_birth DATE NULL, phone VARCHAR(30) NULL,
  community VARCHAR(120) NULL, district VARCHAR(100) NULL,
  nhis_number VARCHAR(60) NULL, national_id VARCHAR(60) NULL,
  emergency_contact_name VARCHAR(160) NULL, emergency_contact_phone VARCHAR(30) NULL,
  archived_at TIMESTAMP NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uq_patient_client_mutation (client_mutation_id),
  INDEX idx_patient_name (family_name, given_name), INDEX idx_patient_phone (phone), INDEX idx_patient_nhis (nhis_number)
);

CREATE TABLE IF NOT EXISTS patient_facilities (
  patient_id BIGINT UNSIGNED NOT NULL,
  facility_id BIGINT UNSIGNED NOT NULL,
  local_record_number VARCHAR(48) NOT NULL,
  registered_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (patient_id,facility_id),
  UNIQUE KEY uq_local_patient_number (facility_id,local_record_number),
  CONSTRAINT fk_patient_facility_patient FOREIGN KEY (patient_id) REFERENCES patients(id),
  CONSTRAINT fk_patient_facility_facility FOREIGN KEY (facility_id) REFERENCES facilities(id)
);

CREATE TABLE IF NOT EXISTS encounters (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  client_mutation_id CHAR(36) NULL,
  patient_id BIGINT UNSIGNED NOT NULL, facility_id BIGINT UNSIGNED NOT NULL,
  encounter_type ENUM('OPD','IPD','COMMUNITY','MATERNITY','EMERGENCY') NOT NULL DEFAULT 'OPD',
  started_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  reason VARCHAR(500) NOT NULL,
  status ENUM('REGISTERED','TRIAGE','IN_CARE','COMPLETED','REFERRED','CANCELLED') NOT NULL DEFAULT 'REGISTERED',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_enc_patient FOREIGN KEY (patient_id) REFERENCES patients(id),
  CONSTRAINT fk_enc_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  UNIQUE KEY uq_encounter_id_facility (id,facility_id),
  CONSTRAINT fk_enc_patient_facility FOREIGN KEY (patient_id,facility_id) REFERENCES patient_facilities(patient_id,facility_id),
  UNIQUE KEY uq_encounter_client_mutation (client_mutation_id),
  INDEX idx_enc_facility_date (facility_id, started_at), INDEX idx_enc_status (status)
);

CREATE TABLE IF NOT EXISTS medicines (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  facility_id BIGINT UNSIGNED NOT NULL,
  code VARCHAR(50) NOT NULL, name VARCHAR(160) NOT NULL,
  strength VARCHAR(80) NULL, dosage_form VARCHAR(80) NULL,
  unit_price DECIMAL(12,2) NOT NULL DEFAULT 0,
  on_hand DECIMAL(12,2) NOT NULL DEFAULT 0, reorder_level DECIMAL(12,2) NOT NULL DEFAULT 0,
  active BOOLEAN NOT NULL DEFAULT TRUE, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_medicine_facility_code (facility_id, code),
  CONSTRAINT fk_medicine_facility FOREIGN KEY (facility_id) REFERENCES facilities(id)
);
CREATE TABLE IF NOT EXISTS medicine_lots (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  medicine_id BIGINT UNSIGNED NOT NULL,
  lot_number VARCHAR(80) NOT NULL,
  expiry_date DATE NULL,
  quantity_on_hand DECIMAL(12,2) NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_medicine_lot (medicine_id,lot_number),
  CONSTRAINT fk_lot_medicine FOREIGN KEY (medicine_id) REFERENCES medicines(id),
  INDEX idx_lot_fefo (medicine_id,expiry_date,quantity_on_hand)
);
CREATE TABLE IF NOT EXISTS ward_stock (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  medicine_id BIGINT UNSIGNED NOT NULL, lot_number VARCHAR(80) NOT NULL,
  ward VARCHAR(120) NOT NULL, quantity_on_hand DECIMAL(12,2) NOT NULL DEFAULT 0,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uq_ward_lot (medicine_id,lot_number,ward),
  CONSTRAINT fk_ward_stock_medicine FOREIGN KEY (medicine_id) REFERENCES medicines(id)
);

CREATE TABLE IF NOT EXISTS clinical_notes (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  encounter_id BIGINT UNSIGNED NOT NULL UNIQUE,
  history TEXT NULL, examination TEXT NULL, assessment TEXT NOT NULL, plan TEXT NULL,
  blood_pressure VARCHAR(20) NULL, pulse_bpm SMALLINT UNSIGNED NULL,
  temperature_c DECIMAL(4,1) NULL, weight_kg DECIMAL(5,2) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_note_encounter FOREIGN KEY (encounter_id) REFERENCES encounters(id)
);

CREATE TABLE IF NOT EXISTS referrals (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  encounter_id BIGINT UNSIGNED NOT NULL,
  from_facility_id BIGINT UNSIGNED NOT NULL, to_facility_id BIGINT UNSIGNED NOT NULL,
  urgency ENUM('ROUTINE','URGENT','EMERGENCY') NOT NULL DEFAULT 'ROUTINE',
  reason TEXT NOT NULL, clinical_summary TEXT NULL,
  status ENUM('SENT','ACCEPTED','COMPLETED','DECLINED') NOT NULL DEFAULT 'SENT',
  outcome TEXT NULL, referred_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_ref_encounter FOREIGN KEY (encounter_id) REFERENCES encounters(id),
  CONSTRAINT fk_ref_from FOREIGN KEY (from_facility_id) REFERENCES facilities(id),
  CONSTRAINT fk_ref_to FOREIGN KEY (to_facility_id) REFERENCES facilities(id),
  INDEX idx_ref_to_status (to_facility_id, status)
);

CREATE TABLE IF NOT EXISTS admissions (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  encounter_id BIGINT UNSIGNED NOT NULL,
  facility_id BIGINT UNSIGNED NOT NULL, ward VARCHAR(120) NOT NULL,
  bed_id BIGINT UNSIGNED NULL,
  admitted_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  discharged_at TIMESTAMP NULL, discharge_summary TEXT NULL,
  status ENUM('ADMITTED','DISCHARGED','TRANSFERRED') NOT NULL DEFAULT 'ADMITTED',
  CONSTRAINT fk_adm_encounter FOREIGN KEY (encounter_id) REFERENCES encounters(id),
  CONSTRAINT fk_adm_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  INDEX idx_admission_status (facility_id, status)
);

CREATE TABLE IF NOT EXISTS lab_orders (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  encounter_id BIGINT UNSIGNED NOT NULL,
  test_name VARCHAR(160) NOT NULL, specimen VARCHAR(100) NULL,
  specimen_barcode VARCHAR(64) NULL,
  priority ENUM('ROUTINE','URGENT','STAT') NOT NULL DEFAULT 'ROUTINE',
  status ENUM('ORDERED','COLLECTED','IN_PROGRESS','PENDING_VERIFICATION','RESULTED','REJECTED','CANCELLED') NOT NULL DEFAULT 'ORDERED',
  result TEXT NULL, ordered_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  collected_at TIMESTAMP NULL, collected_by BIGINT UNSIGNED NULL,
  resulted_at TIMESTAMP NULL, resulted_by BIGINT UNSIGNED NULL,
  verified_at TIMESTAMP NULL, verified_by BIGINT UNSIGNED NULL,
  is_critical BOOLEAN NOT NULL DEFAULT FALSE, critical_notified_at TIMESTAMP NULL,
  critical_acknowledged_at TIMESTAMP NULL, critical_acknowledged_by BIGINT UNSIGNED NULL,
  rejection_reason VARCHAR(500) NULL, rejected_at TIMESTAMP NULL, rejected_by BIGINT UNSIGNED NULL,
  CONSTRAINT fk_lab_encounter FOREIGN KEY (encounter_id) REFERENCES encounters(id),
  UNIQUE KEY uq_lab_specimen_barcode (specimen_barcode),
  INDEX idx_lab_status (status, ordered_at),
  INDEX idx_lab_critical (is_critical,critical_acknowledged_at)
);

CREATE TABLE IF NOT EXISTS appointments (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  facility_id BIGINT UNSIGNED NOT NULL, patient_id BIGINT UNSIGNED NOT NULL,
  encounter_id BIGINT UNSIGNED NULL, scheduled_at DATETIME NOT NULL,
  service VARCHAR(140) NOT NULL, notes VARCHAR(400) NULL,
  status ENUM('SCHEDULED','ARRIVED','COMPLETED','CANCELLED','MISSED') NOT NULL DEFAULT 'SCHEDULED',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_appointment_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  CONSTRAINT fk_appointment_patient FOREIGN KEY (patient_id) REFERENCES patients(id),
  CONSTRAINT fk_appointment_encounter FOREIGN KEY (encounter_id) REFERENCES encounters(id),
  INDEX idx_appointment_schedule (facility_id,scheduled_at,status)
);

CREATE TABLE IF NOT EXISTS stock_movements (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  medicine_id BIGINT UNSIGNED NOT NULL,
  movement_type ENUM('RECEIPT','DISPENSE','ADJUSTMENT','TRANSFER') NOT NULL,
  quantity DECIMAL(12,2) NOT NULL,
  lot_number VARCHAR(80) NULL, expiry_date DATE NULL, destination_ward VARCHAR(120) NULL, reference_note VARCHAR(200) NULL,
  moved_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_move_medicine FOREIGN KEY (medicine_id) REFERENCES medicines(id),
  INDEX idx_stock_medicine_date (medicine_id, moved_at)
);

CREATE TABLE IF NOT EXISTS users (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  facility_id BIGINT UNSIGNED NOT NULL,
  display_name VARCHAR(160) NOT NULL,
  email VARCHAR(190) NOT NULL UNIQUE,
  email_verified_at TIMESTAMP NULL,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('SYSTEM_ADMIN','FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE','LAB_TECH','PHARMACIST','RECORDS_OFFICER','CASHIER','REPORTING_OFFICER') NOT NULL,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_user_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  UNIQUE KEY uq_user_id_facility (id,facility_id)
);

CREATE TABLE IF NOT EXISTS auth_recovery_tokens (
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
);

CREATE TABLE IF NOT EXISTS patient_allergies (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  facility_id BIGINT UNSIGNED NOT NULL,
  patient_id BIGINT UNSIGNED NOT NULL,
  allergen VARCHAR(180) NOT NULL,
  reaction VARCHAR(500) NULL,
  severity ENUM('UNKNOWN','MILD','MODERATE','SEVERE') NOT NULL DEFAULT 'UNKNOWN',
  status ENUM('ACTIVE','UNCONFIRMED','INACTIVE') NOT NULL DEFAULT 'ACTIVE',
  notes TEXT NULL,
  recorded_by BIGINT UNSIGNED NOT NULL,
  recorded_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_allergy_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  CONSTRAINT fk_allergy_patient_facility FOREIGN KEY (patient_id,facility_id) REFERENCES patient_facilities(patient_id,facility_id),
  CONSTRAINT fk_allergy_recorded_by FOREIGN KEY (recorded_by) REFERENCES users(id),
  UNIQUE KEY uq_patient_allergen (facility_id,patient_id,allergen),
  INDEX idx_patient_allergy_status (facility_id,patient_id,status)
);

CREATE TABLE IF NOT EXISTS patient_identity_reviews (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  facility_id BIGINT UNSIGNED NOT NULL,
  matched_patient_id BIGINT UNSIGNED NOT NULL,
  created_patient_id BIGINT UNSIGNED NOT NULL,
  reviewed_by BIGINT UNSIGNED NOT NULL,
  rationale VARCHAR(500) NOT NULL,
  reviewed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_identity_review_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  CONSTRAINT fk_identity_review_match_facility FOREIGN KEY (matched_patient_id,facility_id) REFERENCES patient_facilities(patient_id,facility_id),
  CONSTRAINT fk_identity_review_created_facility FOREIGN KEY (created_patient_id,facility_id) REFERENCES patient_facilities(patient_id,facility_id),
  CONSTRAINT fk_identity_review_user FOREIGN KEY (reviewed_by) REFERENCES users(id),
  INDEX idx_identity_review_facility_date (facility_id,reviewed_at)
);

CREATE TABLE IF NOT EXISTS facility_role_permissions (
  facility_id BIGINT UNSIGNED NOT NULL,
  role VARCHAR(32) NOT NULL,
  module_key VARCHAR(48) NOT NULL,
  can_view BOOLEAN NOT NULL DEFAULT FALSE,
  can_create BOOLEAN NOT NULL DEFAULT FALSE,
  can_update BOOLEAN NOT NULL DEFAULT FALSE,
  can_delete BOOLEAN NOT NULL DEFAULT FALSE,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (facility_id,role,module_key),
  CONSTRAINT fk_role_permission_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  INDEX idx_role_permission_lookup (facility_id,role)
);

CREATE TABLE IF NOT EXISTS facility_role_data_policies (
  facility_id BIGINT UNSIGNED NOT NULL,
  role VARCHAR(32) NOT NULL,
  patient_scope ENUM('FACILITY','ASSIGNED_PATIENTS','DEPARTMENT','WARD','CHPS_ZONE','CARE_TEAM') NOT NULL DEFAULT 'FACILITY',
  visible_fields JSON NOT NULL,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (facility_id,role),
  CONSTRAINT fk_role_data_policy_facility FOREIGN KEY (facility_id) REFERENCES facilities(id)
);

CREATE TABLE IF NOT EXISTS patient_user_assignments (
  facility_id BIGINT UNSIGNED NOT NULL,
  patient_id BIGINT UNSIGNED NOT NULL,
  user_id BIGINT UNSIGNED NOT NULL,
  assigned_by BIGINT UNSIGNED NULL,
  assigned_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (facility_id,patient_id,user_id),
  CONSTRAINT fk_patient_assignment_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  CONSTRAINT fk_patient_assignment_patient FOREIGN KEY (patient_id) REFERENCES patients(id),
  CONSTRAINT fk_patient_assignment_user FOREIGN KEY (user_id) REFERENCES users(id),
  CONSTRAINT fk_patient_assignment_assigned_by FOREIGN KEY (assigned_by) REFERENCES users(id),
  CONSTRAINT fk_assignment_patient_facility FOREIGN KEY (patient_id,facility_id) REFERENCES patient_facilities(patient_id,facility_id),
  CONSTRAINT fk_assignment_user_facility FOREIGN KEY (user_id,facility_id) REFERENCES users(id,facility_id),
  CONSTRAINT fk_assignment_assigner_facility FOREIGN KEY (assigned_by,facility_id) REFERENCES users(id,facility_id),
  INDEX idx_patient_assignment_user (facility_id,user_id,patient_id)
);

CREATE TABLE IF NOT EXISTS facility_work_units (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  facility_id BIGINT UNSIGNED NOT NULL,
  unit_type ENUM('DEPARTMENT','WARD','CHPS_ZONE','CARE_TEAM') NOT NULL,
  code VARCHAR(48) NOT NULL,
  name VARCHAR(160) NOT NULL,
  parent_unit_id BIGINT UNSIGNED NULL,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_work_unit_code (facility_id,unit_type,code),
  UNIQUE KEY uq_work_unit_id_facility (id,facility_id),
  CONSTRAINT fk_work_unit_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  CONSTRAINT fk_work_unit_parent_facility FOREIGN KEY (parent_unit_id,facility_id) REFERENCES facility_work_units(id,facility_id)
);

CREATE TABLE IF NOT EXISTS staff_work_unit_assignments (
  facility_id BIGINT UNSIGNED NOT NULL,
  user_id BIGINT UNSIGNED NOT NULL,
  work_unit_id BIGINT UNSIGNED NOT NULL,
  assigned_by BIGINT UNSIGNED NULL,
  assigned_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (facility_id,user_id,work_unit_id),
  CONSTRAINT fk_staff_unit_user FOREIGN KEY (user_id,facility_id) REFERENCES users(id,facility_id),
  CONSTRAINT fk_staff_unit_unit FOREIGN KEY (work_unit_id,facility_id) REFERENCES facility_work_units(id,facility_id),
  CONSTRAINT fk_staff_unit_assigner FOREIGN KEY (assigned_by,facility_id) REFERENCES users(id,facility_id)
);

CREATE TABLE IF NOT EXISTS patient_work_unit_assignments (
  facility_id BIGINT UNSIGNED NOT NULL,
  patient_id BIGINT UNSIGNED NOT NULL,
  work_unit_id BIGINT UNSIGNED NOT NULL,
  assigned_by BIGINT UNSIGNED NULL,
  assigned_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (facility_id,patient_id,work_unit_id),
  CONSTRAINT fk_patient_unit_patient FOREIGN KEY (patient_id,facility_id) REFERENCES patient_facilities(patient_id,facility_id),
  CONSTRAINT fk_patient_unit_unit FOREIGN KEY (work_unit_id,facility_id) REFERENCES facility_work_units(id,facility_id),
  CONSTRAINT fk_patient_unit_assigner FOREIGN KEY (assigned_by,facility_id) REFERENCES users(id,facility_id)
);

CREATE TABLE IF NOT EXISTS beds (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  facility_id BIGINT UNSIGNED NOT NULL,
  work_unit_id BIGINT UNSIGNED NOT NULL,
  bed_code VARCHAR(48) NOT NULL,
  status ENUM('EMPTY','OCCUPIED','OUT_OF_SERVICE') NOT NULL DEFAULT 'EMPTY',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_bed_facility_code (facility_id,bed_code),
  UNIQUE KEY uq_bed_id_facility (id,facility_id),
  CONSTRAINT fk_bed_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  CONSTRAINT fk_bed_work_unit_facility FOREIGN KEY (work_unit_id,facility_id) REFERENCES facility_work_units(id,facility_id),
  INDEX idx_bed_unit_status (facility_id,work_unit_id,status)
);

CREATE TABLE IF NOT EXISTS audit_events (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT UNSIGNED NULL, facility_id BIGINT UNSIGNED NOT NULL,
  action VARCHAR(60) NOT NULL, entity_type VARCHAR(60) NOT NULL,
  entity_id BIGINT UNSIGNED NULL, occurred_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_audit_user FOREIGN KEY (user_id) REFERENCES users(id),
  CONSTRAINT fk_audit_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  INDEX idx_audit_facility_date (facility_id, occurred_at)
);

CREATE TABLE IF NOT EXISTS encounter_diagnoses (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  encounter_id BIGINT UNSIGNED NOT NULL,
  code VARCHAR(40) NOT NULL, description VARCHAR(240) NOT NULL,
  is_primary BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_diagnosis_encounter FOREIGN KEY (encounter_id) REFERENCES encounters(id),
  INDEX idx_diagnosis_encounter (encounter_id)
);

CREATE TABLE IF NOT EXISTS prescriptions (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  encounter_id BIGINT UNSIGNED NOT NULL,
  prescribed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  status ENUM('PRESCRIBED','PARTIALLY_DISPENSED','DISPENSED','CANCELLED') NOT NULL DEFAULT 'PRESCRIBED',
  notes TEXT NULL,
  CONSTRAINT fk_prescription_encounter FOREIGN KEY (encounter_id) REFERENCES encounters(id)
);
CREATE TABLE IF NOT EXISTS prescription_items (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  prescription_id BIGINT UNSIGNED NOT NULL,
  medicine_id BIGINT UNSIGNED NOT NULL,
  dosage VARCHAR(160) NOT NULL, quantity DECIMAL(12,2) NOT NULL,
  duration VARCHAR(80) NULL, instructions VARCHAR(240) NULL,
  dispensed_quantity DECIMAL(12,2) NOT NULL DEFAULT 0,
  CONSTRAINT fk_prescription_item_prescription FOREIGN KEY (prescription_id) REFERENCES prescriptions(id),
  CONSTRAINT fk_prescription_item_medicine FOREIGN KEY (medicine_id) REFERENCES medicines(id)
);

CREATE TABLE IF NOT EXISTS invoices (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  facility_id BIGINT UNSIGNED NOT NULL, patient_id BIGINT UNSIGNED NOT NULL,
  encounter_id BIGINT UNSIGNED NULL, invoice_number VARCHAR(48) NOT NULL UNIQUE,
  description VARCHAR(240) NOT NULL, total_amount DECIMAL(12,2) NOT NULL,
  payer ENUM('CASH','NHIS','EXEMPT','MOBILE_MONEY','OTHER') NOT NULL DEFAULT 'CASH',
  amount_paid DECIMAL(12,2) NOT NULL DEFAULT 0,
  status ENUM('OPEN','PARTIALLY_PAID','PAID','VOID') NOT NULL DEFAULT 'OPEN',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_invoice_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  CONSTRAINT fk_invoice_patient FOREIGN KEY (patient_id) REFERENCES patients(id),
  CONSTRAINT fk_invoice_encounter FOREIGN KEY (encounter_id) REFERENCES encounters(id),
  INDEX idx_invoice_facility_status (facility_id,status,created_at)
);
CREATE TABLE IF NOT EXISTS payments (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  invoice_id BIGINT UNSIGNED NOT NULL,
  amount DECIMAL(12,2) NOT NULL,
  method ENUM('CASH','MOBILE_MONEY','NHIS','BANK','OTHER') NOT NULL,
  reference VARCHAR(120) NULL,
  received_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_payment_invoice FOREIGN KEY (invoice_id) REFERENCES invoices(id)
);

CREATE TABLE IF NOT EXISTS maternal_records (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  patient_id BIGINT UNSIGNED NOT NULL, facility_id BIGINT UNSIGNED NOT NULL,
  lmp DATE NULL, estimated_delivery DATE NULL, gravida TINYINT UNSIGNED NULL,
  parity TINYINT UNSIGNED NULL,
  status ENUM('ANTENATAL','DELIVERED','POSTNATAL','CLOSED') NOT NULL DEFAULT 'ANTENATAL',
  notes TEXT NULL, registered_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_maternal_patient FOREIGN KEY (patient_id) REFERENCES patients(id),
  CONSTRAINT fk_maternal_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  INDEX idx_maternal_facility_status (facility_id,status)
);
CREATE TABLE IF NOT EXISTS deliveries (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  maternal_record_id BIGINT UNSIGNED NOT NULL, facility_id BIGINT UNSIGNED NOT NULL,
  delivered_at DATETIME NOT NULL, mode ENUM('VAGINAL','ASSISTED','CAESAREAN','OTHER') NOT NULL,
  outcome ENUM('LIVE_BIRTH','STILLBIRTH','OTHER') NOT NULL DEFAULT 'LIVE_BIRTH',
  newborn_sex ENUM('F','M','X','U') NOT NULL DEFAULT 'U',
  birth_weight_kg DECIMAL(5,2) NULL, gestational_weeks TINYINT UNSIGNED NULL,
  newborn_patient_id BIGINT UNSIGNED NULL, notes TEXT NULL,
  CONSTRAINT fk_delivery_maternal FOREIGN KEY (maternal_record_id) REFERENCES maternal_records(id),
  CONSTRAINT fk_delivery_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  CONSTRAINT fk_delivery_newborn FOREIGN KEY (newborn_patient_id) REFERENCES patients(id),
  INDEX idx_delivery_facility_date (facility_id,delivered_at)
);
CREATE TABLE IF NOT EXISTS immunisations (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  patient_id BIGINT UNSIGNED NOT NULL, facility_id BIGINT UNSIGNED NOT NULL,
  vaccine VARCHAR(120) NOT NULL, dose VARCHAR(60) NULL,
  administered_on DATE NOT NULL, next_due DATE NULL, batch_number VARCHAR(80) NULL,
  CONSTRAINT fk_immunisation_patient FOREIGN KEY (patient_id) REFERENCES patients(id),
  CONSTRAINT fk_immunisation_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  INDEX idx_immunisation_due (facility_id,next_due)
);
CREATE TABLE IF NOT EXISTS child_growth (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  patient_id BIGINT UNSIGNED NOT NULL, facility_id BIGINT UNSIGNED NOT NULL,
  measured_on DATE NOT NULL, weight_kg DECIMAL(5,2) NOT NULL,
  height_cm DECIMAL(5,2) NULL, muac_cm DECIMAL(5,2) NULL,
  notes VARCHAR(300) NULL,
  CONSTRAINT fk_growth_patient FOREIGN KEY (patient_id) REFERENCES patients(id),
  CONSTRAINT fk_growth_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  INDEX idx_growth_patient_date (patient_id,measured_on)
);
CREATE TABLE IF NOT EXISTS malnutrition_screenings (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  patient_id BIGINT UNSIGNED NOT NULL, facility_id BIGINT UNSIGNED NOT NULL,
  screened_on DATE NOT NULL, weight_kg DECIMAL(5,2) NOT NULL,
  height_cm DECIMAL(5,2) NULL, muac_cm DECIMAL(5,2) NULL,
  oedema BOOLEAN NOT NULL DEFAULT FALSE,
  classification ENUM('NORMAL','MODERATE','SEVERE','AT_RISK') NOT NULL,
  action_taken TEXT NULL, referred BOOLEAN NOT NULL DEFAULT FALSE,
  CONSTRAINT fk_malnutrition_patient FOREIGN KEY (patient_id) REFERENCES patients(id),
  CONSTRAINT fk_malnutrition_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  INDEX idx_malnutrition_followup (facility_id,screened_on,classification)
);

CREATE TABLE IF NOT EXISTS procedures (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  encounter_id BIGINT UNSIGNED NOT NULL, procedure_name VARCHAR(180) NOT NULL,
  performed_at DATETIME NOT NULL, performed_by VARCHAR(160) NULL,
  outcome TEXT NULL, notes TEXT NULL,
  CONSTRAINT fk_procedure_encounter FOREIGN KEY (encounter_id) REFERENCES encounters(id),
  INDEX idx_procedure_encounter (encounter_id,performed_at)
);
CREATE TABLE IF NOT EXISTS therapy_plans (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  encounter_id BIGINT UNSIGNED NOT NULL, therapy TEXT NOT NULL,
  start_date DATE NULL, review_date DATE NULL,
  status ENUM('ACTIVE','COMPLETED','STOPPED') NOT NULL DEFAULT 'ACTIVE',
  notes TEXT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_therapy_encounter FOREIGN KEY (encounter_id) REFERENCES encounters(id),
  INDEX idx_therapy_review (review_date,status)
);
CREATE TABLE IF NOT EXISTS internal_messages (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  facility_id BIGINT UNSIGNED NOT NULL, sender_id BIGINT UNSIGNED NOT NULL,
  recipient_id BIGINT UNSIGNED NOT NULL, subject VARCHAR(180) NOT NULL,
  body TEXT NOT NULL, sent_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  read_at TIMESTAMP NULL,
  CONSTRAINT fk_message_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  CONSTRAINT fk_message_sender FOREIGN KEY (sender_id) REFERENCES users(id),
  CONSTRAINT fk_message_recipient FOREIGN KEY (recipient_id) REFERENCES users(id),
  INDEX idx_message_inbox (recipient_id,read_at,sent_at)
);

CREATE TABLE IF NOT EXISTS households (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  facility_id BIGINT UNSIGNED NOT NULL, household_code VARCHAR(48) NOT NULL,
  community VARCHAR(120) NOT NULL, head_name VARCHAR(160) NULL,
  phone VARCHAR(30) NULL, landmark VARCHAR(240) NULL,
  latitude DECIMAL(10,7) NULL, longitude DECIMAL(10,7) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_household_facility_code (facility_id,household_code),
  CONSTRAINT fk_household_facility FOREIGN KEY (facility_id) REFERENCES facilities(id)
);
CREATE TABLE IF NOT EXISTS outreach_visits (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  facility_id BIGINT UNSIGNED NOT NULL, household_id BIGINT UNSIGNED NOT NULL,
  patient_id BIGINT UNSIGNED NULL, worker_name VARCHAR(160) NULL,
  activity VARCHAR(180) NOT NULL, outcome TEXT NULL,
  visited_on DATE NOT NULL, follow_up_on DATE NULL,
  status ENUM('COMPLETED','FOLLOW_UP_DUE','REFERRED') NOT NULL DEFAULT 'COMPLETED',
  CONSTRAINT fk_outreach_facility FOREIGN KEY (facility_id) REFERENCES facilities(id),
  CONSTRAINT fk_outreach_household FOREIGN KEY (household_id) REFERENCES households(id),
  CONSTRAINT fk_outreach_patient FOREIGN KEY (patient_id) REFERENCES patients(id),
  INDEX idx_outreach_due (facility_id,status,follow_up_on)
);

INSERT IGNORE INTO facilities (id, code, name, facility_type, region, district, sub_district) VALUES
(1, 'FAC-001', 'Adom Community Health Centre', 'HEALTH_CENTRE', 'Greater Accra', 'Ga East', 'Abokobi'),
(2, 'FAC-002', 'Ga East District Hospital', 'DISTRICT_HOSPITAL', 'Greater Accra', 'Ga East', NULL),
(3, 'FAC-003', 'Dome Community Clinic', 'CLINIC', 'Greater Accra', 'Ga East', 'Dome');
INSERT IGNORE INTO facilities (code, name, facility_type, region, district, sub_district) VALUES
('FAC-004', 'Abokobi CHPS Compound', 'CHPS', 'Greater Accra', 'Ga East', 'Abokobi'),
('FAC-005', 'Madina Polyclinic', 'POLYCLINIC', 'Greater Accra', 'La Nkwantanang-Madina', 'Madina'),
('FAC-006', 'Greater Accra Regional Hospital', 'REGIONAL_HOSPITAL', 'Greater Accra', 'Accra Metropolitan', NULL);
INSERT IGNORE INTO patients (id, patient_number, given_name, family_name, sex, date_of_birth, phone, community, nhis_number) VALUES
(1, 'GH-00010428-37', 'Ama', 'Mensah', 'F', '1994-07-12', '0240001234', 'Abokobi', 'NHIS-EXAMPLE-01'),
(2, 'GH-00010428-52', 'Kojo', 'Asare', 'M', '1981-11-03', '0200005678', 'Dome', NULL);
INSERT IGNORE INTO patient_facilities (patient_id,facility_id,local_record_number) VALUES
(1,1,'GH-00010428-37'),(2,1,'GH-00010428-52');
INSERT IGNORE INTO encounters (id, patient_id, facility_id, encounter_type, reason, status, started_at) VALUES
(1, 1, 1, 'OPD', 'Antenatal follow-up', 'IN_CARE', CURRENT_TIMESTAMP),
(2, 2, 1, 'OPD', 'Headache and fever', 'REGISTERED', CURRENT_TIMESTAMP);
INSERT IGNORE INTO medicines (id, facility_id, code, name, strength, dosage_form, on_hand, reorder_level) VALUES
(1, 1, 'MED-PARA-500', 'Paracetamol', '500 mg', 'Tablet', 34, 50),
(2, 1, 'MED-ORS', 'Oral rehydration salts', '1 sachet', 'Sachet', 120, 30);
INSERT IGNORE INTO medicine_lots (medicine_id,lot_number,expiry_date,quantity_on_hand) VALUES
(1,'DEMO-PARA-LOT','2027-12-31',34),(2,'DEMO-ORS-LOT','2027-12-31',120);
