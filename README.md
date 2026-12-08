<<<<<<< HEAD
# HOSP — Ghana Hospital Management System

A React and Node/MySQL development system for CHPS compounds, clinics, health centres, maternity homes, polyclinics, and hospitals. It follows common patient, visit, referral, inpatient, diagnostics, pharmacy, billing, maternal/child, and community-care workflows.

## Run locally

1. Install Node.js 20+ and MySQL 8+; start the MySQL server. API health at `http://localhost:4000/api/health` reports database connectivity and whether the access-control schema is initialized.
2. Copy `.env.example` to `.env`. Set database credentials, a long random `JWT_SECRET`, and a bootstrap administrator password of at least 12 characters. Optionally set `DEMO_USERS_PASSWORD`; otherwise demo users use the bootstrap password. The initializer creates database `hosp_ghana`.
3. From this directory run `npm install`, then `npm run db:init` to create a fresh schema and fictional demo data.
4. Run `npm run dev` and open `http://localhost:5173`. API health is at `http://localhost:4000/api/health`.
5. Sign in with `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD` from `.env`.

The bootstrap administrator is assigned to the seeded Adom Community Health Centre. Demo records are fictional. The initializer applies additive schema changes, seeds missing default access profiles, and tracks the tenant-integrity and laboratory workflow migrations in `schema_migrations`; existing permission settings are preserved. Continue adding all future production schema changes as versioned migrations.

### Demo facilities and accounts

`npm run db:init` seeds six fictional facilities: a health centre, district hospital, clinic, CHPS compound, polyclinic, and regional hospital. It adds 31 facility staff accounts across the roles, twelve fictional patients, patient assignments, OPD visits with explicitly fictional notes, and one CHPS-to-district referral. Seed rows use `INSERT IGNORE`/existence checks so rerunning the initializer does not reset demo user passwords or duplicate the same patients and visits.

Use the configured `DEMO_USERS_PASSWORD` (or `BOOTSTRAP_ADMIN_PASSWORD` if the optional setting is empty) for these accounts:

| Purpose | Demo login |
| --- | --- |
| Platform System Administrator | `BOOTSTRAP_ADMIN_EMAIL` from `.env` (defaults to `admin@hosp.local`) |
| Adom facility administrator | `admin.adom@demo.hosp.local` |
| Ga East District Hospital administrator | `admin.gaeast@demo.hosp.local` |
| Dome Clinic administrator | `admin.dome@demo.hosp.local` |
| Abokobi CHPS administrator / nurse | `admin.chps@demo.hosp.local` / `nurse.chps@demo.hosp.local` |
| Madina Polyclinic administrator | `admin.madina@demo.hosp.local` |
| Regional Hospital administrator | `admin.garh@demo.hosp.local` |
| Ga East clinician / nurse / records officer | `clinician.gaeast@demo.hosp.local` / `nurse.gaeast@demo.hosp.local` / `records.gaeast@demo.hosp.local` |
| Ga East lab technician / pharmacist / cashier / reporting officer | `lab.gaeast@demo.hosp.local` / `pharmacy.gaeast@demo.hosp.local` / `cashier.gaeast@demo.hosp.local` / `reports.gaeast@demo.hosp.local` |

The System Administrator lands on a platform dashboard showing the facility registry and staff-account totals, without patient or clinical records. Its navigation is limited to platform overview and access/provisioning. The Facility Administrator retains the hospital operations dashboard and manages records and access only within their facility. The role access screen describes each role and separates **Clinical notes & diagnoses** from the visit queue, so a records officer can have visit-list access without seeing clinical notes by default. Referral handover is the explicit cross-facility data-sharing path.

For a quick access walkthrough: sign in as `admin.gaeast@demo.hosp.local` to review Ga East roles and the seeded incoming referral; sign in as `clinician.gaeast@demo.hosp.local` to open a fictional clinical note; then sign in as `records.gaeast@demo.hosp.local` and confirm the visit list is available while the clinical note is denied. Try `lab.gaeast@demo.hosp.local`, `cashier.gaeast@demo.hosp.local`, and `reports.gaeast@demo.hosp.local` to see laboratory, billing, and aggregate-report access. `nurse.chps@demo.hosp.local` is assigned to the CHPS caseload. All demo accounts use the same configured demo password described above.

### Back up the MySQL database on Windows

Before running `npm run db:init` against an existing database, open PowerShell in the project folder and run:

```powershell
$dumpTool = 'C:\Program Files\MySQL\MySQL Server 8.4\bin\mysqldump.exe'
$backupFolder = Join-Path $env:USERPROFILE 'Documents\HOSP-Backups'
New-Item -ItemType Directory -Force -Path $backupFolder | Out-Null
$backupFile = Join-Path $backupFolder ("hosp_ghana_{0}.sql" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
& $dumpTool --protocol=TCP --host=127.0.0.1 --port=3000 --user=root --password --single-transaction --routines --triggers --events --databases hosp_ghana "--result-file=$backupFile"
if ($LASTEXITCODE -ne 0) { throw 'MySQL backup failed. Do not run the initializer until this is resolved.' }
Get-Item $backupFile | Select-Object FullName, Length
```

The `--password` option prompts for the MySQL password without putting it in shell history. Adjust the port, username, database, or `mysqldump.exe` path if your `.env` uses different values. Keep the backup somewhere safe outside the source-code folder.

## Modules and main workflows

- **Overview:** facility-scoped counts, active queue and low-stock indicators.
- **Patients:** register/search, Ghana Card and NHIS identifiers, district/community, emergency contact details, profile edits, and encounter history; patient records are linked to facilities and assigned care lists. Registration checks same-facility NHIS, Ghana Card, phone, and name/date-of-birth matches. A possible duplicate must be reviewed; authorized facility administrators or records officers can proceed only with a written rationale, saved with the identity review record. Clinicians, nurses/midwives, pharmacists, and facility administrators can use the separately permissioned **Medication & allergy safety** workflow to record allergy, reaction, severity, and active/unconfirmed status in the patient chart.
- **Visits:** OPD, maternity, community and emergency visits; triage/status progression; clinical notes, observations, coded diagnosis, plan and follow-up.
- **Appointments:** schedule and track patient follow-ups.
- **Referrals:** send inter-facility referral with urgency and handover; receiving facility updates status and links the patient to its facility roster.
- **Admissions:** ward admission, inpatient list and discharge summary.
- **Laboratory:** order tests, collect and barcode specimens, start analysis, enter results, verify results, reject specimens with a reason, track turnaround time, and notify clinicians/nurses when a verified result is marked critical. Critical results require clinical acknowledgement.
- **Procedures and therapy:** attach procedures/operations and therapy plans to encounters.
- **Prescriptions:** create a visit-linked prescription and dispense against available stock. Allergy safety access is independently configurable and audited.
- **Pharmacy:** medicine catalogue, receipt batches and expiry dates, FEFO stock issue, transfer to ward stock, adjustment/disposal movements and low-stock view.
- **Billing:** GHS invoices and payments by cash, mobile money, NHIS, bank or other method.
- **Maternal and child:** antenatal registration, delivery/birth record, immunisation, child growth and nutrition screening.
- **Community care:** CHPS household register, location/landmark and outreach visits with follow-up status.
- **Team messages:** facility staff messages/read status.
- **Reports:** last-30-day encounter summary and routine CSV export draft.
- **Staff and facility settings:** facility-scoped staff accounts, configurable role permissions, facility creation (system admin), and facility profile editing. Facility administrators can assign module-level view, create, update, and delete rights per staff role; the API enforces the same matrix and hides modules/actions in the interface.

### Facility isolation, role access, and patient assignments

Each staff account belongs to one facility. The API uses that account's facility as the tenant boundary and rejects attempts to select another facility through query or request data, including for the platform system administrator. Patient item routes also verify that the record belongs to the signed-in facility for every role. Database constraints prevent encounters and patient-to-staff assignments from linking a patient or staff member across facilities. The platform administrator can create staff accounts in a selected facility, but that provisioning operation does not grant access to the facility's records; platform APIs expose no patient or clinical records. Patient records, visits, appointments, billing, inventory, community records, and staff accounts are scoped to the signed-in user's facility.

Open **Staff & access → Role permissions** as a facility administrator, choose a role, then set module access, patient field visibility, and patient record scope. Each role has separate view, create, update, and delete controls. Patient scope can cover all facility records or only assigned patients; use **Patient assignments** to link patients to staff. The API checks these permissions and scopes on every request; the interface also hides modules and actions the role cannot use. Sensitive patient fields are masked in API responses and omitted from profile editing when the role cannot view them. Successful reads of patient and clinical modules, writes, and routine report exports are recorded in the facility audit log.

Inter-facility referral is the intentional data-sharing workflow: the receiving facility can see the referral handover, including the patient identity and clinical summary supplied by the sending facility. On acceptance, the patient is linked to the receiving facility and assigned to the accepting user. Keep the handover limited to information needed for continuity of care.

When an existing development database is being upgraded, stop the running app, back up the database, then run `npm run db:init` to apply additive schema changes, recorded migrations, and missing default module/data-policy rows. Existing access profiles are preserved. The initializer stops if existing encounters or assignments cross a facility boundary so those rows can be reviewed before constraints are applied. Always back up the database before applying schema changes.

The interface is a working development build; access control supports facility isolation, module/action permissions, configurable patient field visibility, and assigned-patient scope. It does not yet restrict access by ward or care team, synchronize offline edits, implement a confirmed DHIMS2 submission format, password reset/self-service credential changes, or multi-facility memberships for one staff account. Routine CSV export is not an official DHIMS2 adapter.

## Stack

- React 18, Vite, Lucide icons
- Node.js, Express, mysql2
- MySQL 8+

## Deployment and clinical safety

This is not production-ready clinical software. Before use with real patients, complete Ghana-specific privacy and clinical governance review, ward/care-team access rules, validated migrations, backup/restore drills, encryption-at-rest, security testing, operational monitoring, and review of applicable GHS reporting requirements. Do not enter real patient data or use it for patient care until those controls have been implemented and approved. Seeded records are fictional.
=======
# hospital_management
A multi tenant hospital management that works for the various institutions in Ghana.
>>>>>>> dbf157c0309af21a616f232a9a15ad2dda517fe9
