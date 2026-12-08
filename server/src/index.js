import './env.js';
import express from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { randomUUID } from 'node:crypto';
import { pool } from './db.js';
import { ACCESS_MODULES, ACCESS_ROLES, ACCESS_ROLE_PROFILES, PATIENT_DATA_FIELDS, moduleForApiPath, permissionAction, seedFacilityRolePermissions } from './access.js';

const app = express();
app.use(cors({ origin: process.env.CLIENT_ORIGIN || 'http://localhost:5173', credentials: true }));
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());
app.use('/api', (req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, private, max-age=0');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (!['GET','HEAD','OPTIONS'].includes(req.method)) {
    const origin = req.get('origin');
    const allowedOrigin = process.env.CLIENT_ORIGIN || 'http://localhost:5173';
    if (origin && origin !== allowedOrigin) return res.status(403).json({ error: 'Request origin is not allowed.' });
  }
  next();
});

function parseJsonArray(value) {
  if(Array.isArray(value))return value;
  try{return JSON.parse(value||'[]');}catch{return [];}
}

function applyPatientFieldMask(value,visibleFields,path='') {
  const allowed=new Set(visibleFields||[]);
  const aliases={
    patient_name:['patient_name','patientName','given_name','family_name','other_names','mother_name','givenName','familyName','otherNames'],
    patient_number:['patient_number','patientNumber','local_record_number','mother_number'],
    sex:['sex','newborn_sex'],date_of_birth:['date_of_birth','dateOfBirth'],phone:['phone','patient_phone'],
    community:['community'],district:['district'],nhis_number:['nhis_number','nhisNumber'],national_id:['national_id','nationalId'],
    emergency_contact:['emergency_contact_name','emergency_contact_phone','emergencyContactName','emergencyContactPhone']
  };
  const masked={};for(const [field,keys] of Object.entries(aliases))if(!allowed.has(field))for(const key of keys)masked[key]=true;
  const forceContext=path==='/patients'||path.startsWith('/patients/');
  const visit=(item,patientContext=false)=>Array.isArray(item)?item.map(child=>visit(child,patientContext)):item&&typeof item==='object'?(()=>{const context=patientContext||forceContext||['patient_id','patient_number','patient_name','given_name','family_name','mother_number','mother_name'].some(key=>Object.hasOwn(item,key));return Object.fromEntries(Object.entries(item).map(([key,child])=>[key,context&&masked[key]?null:visit(child,context)]));})():item;
  return visit(value);
}

function filterAssignedPatientRows(value,patientIds,patientNumbers,path='',facilityId=null) {
  if(path.startsWith('/patients/')&&/\/history$/.test(path))return value;
  const assigned=(row)=>{
    if(path==='/referrals'&&Number(row.to_facility_id)===Number(facilityId))return true;
    if(row.patient_id!=null)return patientIds.has(Number(row.patient_id));
    if(row.patient_number!=null)return patientNumbers.has(String(row.patient_number));
    if(path==='/patients'&&row.id!=null)return patientIds.has(Number(row.id));
    if(row.patient_name||row.given_name||row.family_name)return false;
    return true;
  };
  if(Array.isArray(value))return value.filter(row=>!row||typeof row!=='object'||assigned(row)).map(row=>filterAssignedPatientRows(row,patientIds,patientNumbers,path,facilityId));
  if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).map(([key,child])=>[key,filterAssignedPatientRows(child,patientIds,patientNumbers,path,facilityId)]));
  return value;
}

app.post('/api/auth/login', async (req, res, next) => {
  try {
    const [rows] = await pool.query(`SELECT u.id,u.display_name,u.email,u.password_hash,u.role,u.facility_id,
      f.name AS facility_name,f.facility_type FROM users u JOIN facilities f ON f.id=u.facility_id
      WHERE u.email=? AND u.active=1 LIMIT 1`, [String(req.body.email || '').trim().toLowerCase()]);
    if (!rows.length || !(await bcrypt.compare(String(req.body.password || ''), rows[0].password_hash))) {
      return res.status(401).json({ error: 'Email or password is incorrect.' });
    }
    if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) return res.status(503).json({ error: 'Set a secure JWT_SECRET in the server environment.' });
    const user = rows[0];
    const [permissionRows] = await pool.query('SELECT module_key,can_view,can_create,can_update,can_delete FROM facility_role_permissions WHERE facility_id=? AND role=?', [user.facility_id,user.role]);
    const permissions = Object.fromEntries(permissionRows.map(row=>[row.module_key,{can_view:Boolean(row.can_view),can_create:Boolean(row.can_create),can_update:Boolean(row.can_update),can_delete:Boolean(row.can_delete)}]));
    const [[policyRow]] = await pool.query('SELECT patient_scope,visible_fields FROM facility_role_data_policies WHERE facility_id=? AND role=?',[user.facility_id,user.role]);
    const dataPolicy=policyRow?{patientScope:policyRow.patient_scope,visibleFields:parseJsonArray(policyRow.visible_fields)}:{patientScope:'FACILITY',visibleFields:[]};
    const token = jwt.sign({ sub: user.id, facilityId: user.facility_id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '8h' });
    res.cookie('hosp_token', token, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 8 * 60 * 60 * 1000 });
    res.json({ id: user.id, displayName: user.display_name, email: user.email, role: user.role, facilityId: user.facility_id, facilityName: user.facility_name, facilityType: user.facility_type, permissions, dataPolicy });
  } catch (error) {
    if(error.code==='ER_NO_SUCH_TABLE'&&/facility_role_permissions|facility_role_data_policies|patient_user_assignments/.test(error.message))return res.status(503).json({error:'The HOSP database schema is missing access-control tables. Back up the database, then run npm run db:init from the project folder.'});
    next(error);
  }
});

app.use('/api', async (req, res, next) => {
  if (req.path === '/health' || req.path === '/auth/login') return next();
  try {
    const token = req.cookies.hosp_token;
    if (!token || !process.env.JWT_SECRET) return res.status(401).json({ error: 'Sign in to continue.' });
    const claims = jwt.verify(token, process.env.JWT_SECRET);
    const [users] = await pool.query('SELECT id,facility_id,role,display_name FROM users WHERE id=? AND active=1 LIMIT 1', [claims.sub]);
    if (!users.length) return res.status(401).json({ error: 'This account is no longer active.' });
    req.authUser = users[0];
    const [permissionRows] = await pool.query('SELECT module_key,can_view,can_create,can_update,can_delete FROM facility_role_permissions WHERE facility_id=? AND role=?', [req.authUser.facility_id,req.authUser.role]);
    req.authUser.permissions = Object.fromEntries(permissionRows.map(row=>[row.module_key,{can_view:Boolean(row.can_view),can_create:Boolean(row.can_create),can_update:Boolean(row.can_update),can_delete:Boolean(row.can_delete)}]));
    const [[policyRow]] = await pool.query('SELECT patient_scope,visible_fields FROM facility_role_data_policies WHERE facility_id=? AND role=?',[req.authUser.facility_id,req.authUser.role]);
    const privileged=['SYSTEM_ADMIN','FACILITY_ADMIN'].includes(req.authUser.role);
    req.authUser.dataPolicy=privileged?{patientScope:'FACILITY',visibleFields:PATIENT_DATA_FIELDS.map(field=>field.key)}:
      policyRow?{patientScope:policyRow.patient_scope,visibleFields:parseJsonArray(policyRow.visible_fields)}:{patientScope:'FACILITY',visibleFields:[]};
    if(req.authUser.dataPolicy.patientScope==='ASSIGNED_PATIENTS'){
      const [assignments]=await pool.query(`SELECT a.patient_id,p.patient_number FROM patient_user_assignments a
        JOIN patients p ON p.id=a.patient_id WHERE a.facility_id=? AND a.user_id=?`,[req.authUser.facility_id,req.authUser.id]);
      req.authUser.assignedPatientIds=new Set(assignments.map(row=>Number(row.patient_id)));
      req.authUser.assignedPatientNumbers=new Set(assignments.map(row=>row.patient_number));
    }
    const moduleKey = moduleForApiPath(req.path);
    const requiredAction = permissionAction(req.method,req.path);
    if (req.authUser.role === 'SYSTEM_ADMIN' && moduleKey &&
        !['overview','staff_access'].includes(moduleKey) && !(req.path === '/facilities' && req.method === 'GET')) {
      return res.status(403).json({ error: 'The platform administrator has no access to facility clinical or operational records.' });
    }
    if (req.authUser.role === 'SYSTEM_ADMIN' && req.path.startsWith('/admin/patient-access')) {
      return res.status(403).json({ error: 'Patient assignment lists are restricted to the facility administrator.' });
    }
    // Fail closed: newly added API routes must be assigned to a permission module
    // before they can expose data or perform writes.
    if (moduleKey === null && !req.path.startsWith('/auth/')) {
      return res.status(403).json({ error: 'This API route is not assigned to an access-control module.' });
    }
    if (moduleKey && requiredAction && !['SYSTEM_ADMIN','FACILITY_ADMIN'].includes(req.authUser.role) && !req.authUser.permissions[moduleKey]?.[requiredAction]) {
      return res.status(403).json({ error: 'Your facility administrator has not granted access to this module action.' });
    }
    // A user's facility comes from their active account, never from request data.
    // Referral destination is the one intentional cross-facility identifier; the
    // referral payload itself is controlled by the dedicated referral workflow.
    const requestedFacilities = [req.query.facilityId, req.body?.facilityId, req.body?.fromFacilityId]
      .filter(value => value !== undefined && value !== null && value !== '');
    const platformUserProvisioning = req.authUser.role === 'SYSTEM_ADMIN' && req.method === 'POST' && req.path === '/admin/users';
    if (!platformUserProvisioning && requestedFacilities.some(value => !Number.isSafeInteger(Number(value)) || Number(value) !== Number(req.authUser.facility_id))) {
      return res.status(403).json({ error: 'Your account is not assigned to this facility.' });
    }
    const bodyPatientIds = [req.body?.patientId, req.body?.patient_id, req.body?.newbornPatientId]
      .filter(value => value !== undefined && value !== null && value !== '');
    for (const patientId of bodyPatientIds) {
      const [links] = await pool.query('SELECT 1 FROM patient_facilities WHERE patient_id=? AND facility_id=? LIMIT 1', [patientId, req.authUser.facility_id]);
      if (!links.length) return res.status(404).json({ error: 'Patient is not registered at your facility.' });
      if(req.authUser.dataPolicy.patientScope==='ASSIGNED_PATIENTS'&&!req.authUser.assignedPatientIds.has(Number(patientId)))return res.status(404).json({error:'Patient is not available in your assigned caseload.'});
    }
    let linkedPatientId=req.body?.patientId||req.body?.patient_id||null;
    if(req.body?.encounterId){
      const [[encounter]]=await pool.query('SELECT patient_id FROM encounters WHERE id=? AND facility_id=?',[req.body.encounterId,req.authUser.facility_id]);
      if(!encounter)return res.status(404).json({error:'Visit is not available at your facility.'});
      linkedPatientId=encounter.patient_id;
    }
    const patientPath=req.path.match(/^\/(?:patients|patient-safety)\/(\d+)(?:\/|$)/);
    if(patientPath){
      const [[patientLink]]=await pool.query('SELECT patient_id FROM patient_facilities WHERE patient_id=? AND facility_id=?',[patientPath[1],req.authUser.facility_id]);
      if(!patientLink)return res.status(404).json({error:'Patient is not registered at your facility.'});
      linkedPatientId=Number(patientPath[1]);
    }
    // Resolve record ownership for item routes for every role, including facility
    // administrators. This protects mutation handlers that use an ID after the
    // route middleware has authenticated the caller.
    const routeMatch=req.path.match(/^\/(encounters|clinical-notes|appointments|referrals|admissions|lab-orders|prescriptions|maternal|therapy|billing\/invoices)\/(\d+)/);
    if(routeMatch){const [,resource,id]=routeMatch;let query;
      if(['encounters','clinical-notes'].includes(resource))query=['SELECT patient_id FROM encounters WHERE id=? AND facility_id=?',[id,req.authUser.facility_id]];
      else if(resource==='appointments')query=['SELECT patient_id FROM appointments WHERE id=? AND facility_id=?',[id,req.authUser.facility_id]];
      else if(resource==='referrals')query=['SELECT e.patient_id FROM referrals r JOIN encounters e ON e.id=r.encounter_id WHERE r.id=? AND (r.from_facility_id=? OR r.to_facility_id=?)',[id,req.authUser.facility_id,req.authUser.facility_id]];
      else if(resource==='admissions')query=['SELECT e.patient_id FROM admissions a JOIN encounters e ON e.id=a.encounter_id WHERE a.id=? AND a.facility_id=?',[id,req.authUser.facility_id]];
      else if(resource==='lab-orders')query=['SELECT e.patient_id FROM lab_orders l JOIN encounters e ON e.id=l.encounter_id WHERE l.id=? AND e.facility_id=?',[id,req.authUser.facility_id]];
      else if(resource==='prescriptions')query=['SELECT e.patient_id FROM prescriptions p JOIN encounters e ON e.id=p.encounter_id WHERE p.id=? AND e.facility_id=?',[id,req.authUser.facility_id]];
      else if(resource==='maternal')query=['SELECT patient_id FROM maternal_records WHERE id=? AND facility_id=?',[id,req.authUser.facility_id]];
      else if(resource==='therapy')query=['SELECT e.patient_id FROM therapy_plans t JOIN encounters e ON e.id=t.encounter_id WHERE t.id=? AND e.facility_id=?',[id,req.authUser.facility_id]];
      else if(resource==='billing/invoices')query=['SELECT patient_id FROM invoices WHERE id=? AND facility_id=?',[id,req.authUser.facility_id]];
      if(query){const [[record]]=await pool.query(query[0],query[1]);if(!record)return res.status(404).json({error:'Record is not available at your facility.'});linkedPatientId=record.patient_id||linkedPatientId;}
    }
    if(req.authUser.dataPolicy.patientScope==='ASSIGNED_PATIENTS'&&linkedPatientId&&!req.authUser.assignedPatientIds.has(Number(linkedPatientId))){
      const receivingReferralAcceptance=routeMatch?.[1]==='referrals'&&req.method==='PATCH'&&req.body?.status==='ACCEPTED';
      if(!receivingReferralAcceptance)return res.status(404).json({error:'Patient is not available in your assigned caseload.'});
    }
    const originalJson = res.json.bind(res);
    res.json = (payload) => {
      const auditableReads = new Set(['patients','visits','clinical_records','medication_safety','appointments','referrals','admissions','laboratory','procedures','therapy','prescriptions','pharmacy','billing','maternal_child','community_care']);
      const shouldAudit = res.statusCode < 400 && (
        !['GET', 'HEAD', 'OPTIONS'].includes(req.method) ||
        (['GET','HEAD'].includes(req.method) && auditableReads.has(moduleKey))
      );
      if (shouldAudit) {
        const parts = req.path.split('/').filter(Boolean);
        const entity = parts[0] || 'record';
        const entityId = Number(req.params.id || req.params.patientId || req.params.encounterId || payload?.id || parts.find(part => /^\d+$/.test(part))) || null;
        const action = ['GET','HEAD'].includes(req.method) ? 'READ' : req.method;
        pool.query('INSERT INTO audit_events (user_id,facility_id,action,entity_type,entity_id) VALUES (?,?,?,?,?)',
          [req.authUser.id, req.authUser.facility_id, action, entity, entityId]).catch(() => {});
      }
      let output=payload;
      if(['GET','HEAD'].includes(req.method)){
        if(req.authUser.dataPolicy.patientScope==='ASSIGNED_PATIENTS'){
          output=filterAssignedPatientRows(output,req.authUser.assignedPatientIds,req.authUser.assignedPatientNumbers,req.path,req.authUser.facility_id);
        }
      }
      output=applyPatientFieldMask(output,req.authUser.dataPolicy.visibleFields,req.path);
      return originalJson(output);
    };
    next();
  } catch (error) {
    if (['JsonWebTokenError','TokenExpiredError','NotBeforeError'].includes(error.name)) return res.status(401).json({ error: 'Your session has expired. Sign in again.' });
    if(error.code==='ER_NO_SUCH_TABLE'&&/facility_role_permissions|facility_role_data_policies|patient_user_assignments/.test(error.message))return res.status(503).json({error:'The HOSP access-control schema is out of date. Back up the database, then run npm run db:init from the project folder.'});
    next(error);
  }
});

app.get('/api/auth/me', async (req, res, next) => {
  try {
    const [rows] = await pool.query(`SELECT u.id,u.display_name AS displayName,u.email,u.role,u.facility_id AS facilityId,
      f.name AS facilityName,f.facility_type AS facilityType FROM users u JOIN facilities f ON f.id=u.facility_id WHERE u.id=?`, [req.authUser.id]);
    if (!rows.length) return res.status(401).json({ error: 'Account not found.' });
    res.json({ ...rows[0], permissions: req.authUser.permissions, dataPolicy:req.authUser.dataPolicy });
  } catch (error) { next(error); }
});

app.post('/api/auth/logout', (_req, res) => { res.clearCookie('hosp_token', { httpOnly:true, sameSite:'lax', secure:process.env.NODE_ENV === 'production' }); res.json({ status:'ok' }); });

const allowRoles = (...roles) => (req, res, next) => {
  if (roles.includes(req.authUser?.role) || (req.authUser?.role === 'SYSTEM_ADMIN' && roles.includes('FACILITY_ADMIN'))) return next();
  const moduleKey = moduleForApiPath(req.path);
  const action = permissionAction(req.method, req.path);
  if (!req.path.startsWith('/admin/') && moduleKey && action && req.authUser?.permissions?.[moduleKey]?.[action]) return next();
  return res.status(403).json({ error: 'Your staff role does not have permission for this action.' });
};

async function debitMedicineLots(connection, medicineId, amount, movementType, referenceNote, destinationWard = null) {
  const [lots] = await connection.query(`SELECT id,lot_number,expiry_date,quantity_on_hand FROM medicine_lots
    WHERE medicine_id=? AND quantity_on_hand>0 AND (expiry_date IS NULL OR expiry_date>=CURRENT_DATE)
    ORDER BY expiry_date IS NULL,expiry_date,id FOR UPDATE`, [medicineId]);
  const available = lots.reduce((sum, lot) => sum + Number(lot.quantity_on_hand), 0);
  if (available < amount) throw new Error('INSUFFICIENT_LOT_STOCK');
  let remaining = amount;
  for (const lot of lots) {
    if (remaining <= 0) break;
    const take = Math.min(remaining, Number(lot.quantity_on_hand));
    await connection.query('UPDATE medicine_lots SET quantity_on_hand=quantity_on_hand-? WHERE id=?', [take, lot.id]);
    await connection.query(`INSERT INTO stock_movements
      (medicine_id,movement_type,quantity,lot_number,expiry_date,destination_ward,reference_note)
      VALUES (?,?,?,?,?,?,?)`, [medicineId, movementType, take, lot.lot_number, lot.expiry_date, destinationWard, referenceNote]);
    if (movementType === 'TRANSFER') {
      await connection.query(`INSERT INTO ward_stock (medicine_id,lot_number,ward,quantity_on_hand) VALUES (?,?,?,?)
        ON DUPLICATE KEY UPDATE quantity_on_hand=quantity_on_hand+VALUES(quantity_on_hand)`, [medicineId, lot.lot_number, destinationWard, take]);
    }
    remaining -= take;
  }
}

app.get('/api/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    const requiredTables=['facility_role_permissions','facility_role_data_policies','patient_user_assignments','patient_allergies','patient_identity_reviews','schema_migrations'];
    const [present]=await pool.query(`SELECT table_name AS table_name FROM information_schema.tables WHERE table_schema=? AND table_name IN (${requiredTables.map(()=>'?').join(',')})`,[process.env.DB_NAME||'hosp_ghana',...requiredTables]);
    const existing=new Set(present.map(row=>row.table_name));
    const missingTables=requiredTables.filter(name=>!existing.has(name));
    if(missingTables.length)return res.status(503).json({status:'degraded',database:'connected',schema:'outdated',missingTables,action:'Back up the database, then run npm run db:init.'});
    const requiredMigrations=['001_tenant_integrity','002_lab_workflow'];
    const [migrationRows]=await pool.query(`SELECT version FROM schema_migrations WHERE version IN (${requiredMigrations.map(()=>'?').join(',')})`,requiredMigrations);
    const applied=new Set(migrationRows.map(row=>row.version));
    const missingMigrations=requiredMigrations.filter(version=>!applied.has(version));
    const [labColumns]=await pool.query(`SELECT column_name FROM information_schema.columns WHERE table_schema=? AND table_name='lab_orders'
      AND column_name IN ('specimen_barcode','collected_at','verified_at','is_critical','critical_acknowledged_at')`,[process.env.DB_NAME||'hosp_ghana']);
    const presentLabColumns=new Set(labColumns.map(row=>row.column_name));
    const missingLabColumns=['specimen_barcode','collected_at','verified_at','is_critical','critical_acknowledged_at'].filter(name=>!presentLabColumns.has(name));
    if(missingTables.length||missingMigrations.length||missingLabColumns.length)return res.status(503).json({status:'degraded',database:'connected',schema:'outdated',missingTables,missingMigrations,missingColumns:missingLabColumns,action:'Back up the database, then run npm run db:init.'});
    res.json({ status: 'ok', database: 'connected', schema:'ready' });
  } catch {
    res.status(503).json({ status: 'degraded', database: 'unavailable' });
  }
});

app.get('/api/dashboard', async (req, res, next) => {
  try {
    if (req.authUser.role === 'SYSTEM_ADMIN') {
      const [[facilityCounts]] = await pool.query(`SELECT COUNT(*) AS total,COALESCE(SUM(active=1),0) AS active
        FROM facilities`);
      const [[userCounts]] = await pool.query(`SELECT COUNT(*) AS total,COALESCE(SUM(active=1),0) AS active
        FROM users`);
      const [facilities] = await pool.query(`SELECT f.id,f.code,f.name,f.facility_type,f.region,f.district,f.active,
        COUNT(u.id) AS staff_count FROM facilities f LEFT JOIN users u ON u.facility_id=f.id
        GROUP BY f.id,f.code,f.name,f.facility_type,f.region,f.district,f.active ORDER BY f.region,f.district,f.name`);
      const [roles] = await pool.query(`SELECT role,COUNT(*) AS staff_count FROM users
        WHERE role<>'SYSTEM_ADMIN' GROUP BY role ORDER BY role`);
      return res.json({platform:true,facilitiesTotal:facilityCounts.total,facilitiesActive:facilityCounts.active,
        staffTotal:userCounts.total,staffActive:userCounts.active,facilities,roles});
    }
    const facilityId = Number(req.query.facilityId || req.authUser.facility_id);
    const privileged = ['SYSTEM_ADMIN','FACILITY_ADMIN'].includes(req.authUser.role);
    const canSeePatients = privileged || req.authUser.permissions?.patients?.can_view;
    const canSeeVisits = privileged || req.authUser.permissions?.visits?.can_view;
    const canSeePharmacy = privileged || req.authUser.permissions?.pharmacy?.can_view;
    const assignedScope=req.authUser.dataPolicy.patientScope==='ASSIGNED_PATIENTS';
    let patients={total:0}, visits={total:0}, waiting={total:0}, statusRows=[];
    if(canSeePatients)[[patients]]=await pool.query(assignedScope?`SELECT COUNT(DISTINCT p.id) AS total FROM patient_facilities pf JOIN patients p ON p.id=pf.patient_id JOIN patient_user_assignments a ON a.patient_id=p.id AND a.facility_id=pf.facility_id WHERE p.archived_at IS NULL AND pf.facility_id=? AND a.user_id=?`:'SELECT COUNT(*) AS total FROM patient_facilities pf JOIN patients p ON p.id=pf.patient_id WHERE p.archived_at IS NULL AND pf.facility_id=?',assignedScope?[facilityId,req.authUser.id]:[facilityId]);
    if(canSeeVisits){
      const assignedClause=assignedScope?' AND patient_id IN (SELECT patient_id FROM patient_user_assignments WHERE facility_id=? AND user_id=?)':'';
      const scopeParams=assignedScope?[facilityId,req.authUser.id]:[];
      [[visits]]=await pool.query(`SELECT COUNT(*) AS total FROM encounters WHERE facility_id=? AND encounter_type = 'OPD' AND DATE(started_at) = UTC_DATE()${assignedClause}`, [facilityId,...scopeParams]);
      [[waiting]]=await pool.query(`SELECT COUNT(*) AS total FROM encounters WHERE facility_id=? AND encounter_type = 'OPD' AND status IN ('REGISTERED','TRIAGE') AND DATE(started_at) = UTC_DATE()${assignedClause}`, [facilityId,...scopeParams]);
      [statusRows]=await pool.query(`SELECT status, COUNT(*) AS total FROM encounters WHERE facility_id=? AND encounter_type='OPD' AND DATE(started_at)=UTC_DATE()${assignedClause} GROUP BY status`, [facilityId,...scopeParams]);
    }
    let lowStock={total:0};
    if(canSeePharmacy){[[lowStock]]=await pool.query(`SELECT COUNT(*) AS total FROM medicines m WHERE m.facility_id=? AND m.active=1 AND
      (SELECT COALESCE(SUM(l.quantity_on_hand),0) FROM medicine_lots l WHERE l.medicine_id=m.id AND (l.expiry_date IS NULL OR l.expiry_date>=CURRENT_DATE))<=m.reorder_level`,[facilityId]);}
    const statusCounts = Object.fromEntries(statusRows.map(row => [row.status, row.total]));
    let recent=[];
    if(canSeePatients && canSeeVisits){[recent]=await pool.query(`SELECT e.id, e.started_at, e.status, p.patient_number,
      CONCAT_WS(' ', p.given_name, p.family_name) AS patient_name, e.reason
      FROM encounters e JOIN patients p ON p.id = e.patient_id
      WHERE e.facility_id=? AND e.encounter_type = 'OPD' ORDER BY e.started_at DESC LIMIT 7`, [facilityId]);}
    res.json({ patients: patients.total, visitsToday: visits.total, waiting: waiting.total, lowStock: lowStock.total, statusCounts, recent,
      visibility:{patients:canSeePatients,visits:canSeeVisits,pharmacy:canSeePharmacy,patientNames:canSeePatients&&canSeeVisits} });
  } catch (error) { next(error); }
});

app.get('/api/patients', async (req, res, next) => {
  try {
    const q = String(req.query.q || '').trim();
    const like = `%${q}%`;
    const [rows] = await pool.query(`SELECT p.id,p.patient_number,p.given_name,p.family_name,p.other_names,p.sex,p.date_of_birth,
      p.phone,p.community,p.district,p.nhis_number,p.national_id,p.emergency_contact_name,p.emergency_contact_phone,pf.local_record_number
      FROM patients p JOIN patient_facilities pf ON pf.patient_id=p.id WHERE p.archived_at IS NULL AND pf.facility_id=? AND
      (? = '' OR patient_number LIKE ? OR given_name LIKE ? OR family_name LIKE ? OR phone LIKE ?)
      ORDER BY p.created_at DESC LIMIT 100`, [req.authUser.facility_id, q, like, like, like, like]);
    res.json(rows);
  } catch (error) { next(error); }
});

app.post('/api/patients', allowRoles('FACILITY_ADMIN','RECORDS_OFFICER','NURSE_MIDWIFE'), async (req, res, next) => {
  const { givenName, familyName, otherNames, sex, dateOfBirth, phone, community, district, nhisNumber, nationalId, emergencyContactName, emergencyContactPhone } = req.body;
  if (!givenName?.trim() || !familyName?.trim() || !['F', 'M', 'X', 'U'].includes(sex)) {
    return res.status(400).json({ error: 'Given name, family name, and a valid sex value are required.' });
  }
  const connection = await pool.getConnection();
  try {
    await connection.beginTransaction();
    const duplicateTerms=[];const duplicateValues=[];
    if(nationalId?.trim()){duplicateTerms.push('LOWER(TRIM(p.national_id))=LOWER(?)');duplicateValues.push(nationalId.trim());}
    if(nhisNumber?.trim()){duplicateTerms.push('LOWER(TRIM(p.nhis_number))=LOWER(?)');duplicateValues.push(nhisNumber.trim());}
    const normalizedPhone=String(phone||'').replace(/\D/g,'');
    if(normalizedPhone.length>=7){duplicateTerms.push("REGEXP_REPLACE(COALESCE(p.phone,''),'[^0-9]','')=?");duplicateValues.push(normalizedPhone);}
    if(dateOfBirth&&givenName?.trim()&&familyName?.trim()){
      duplicateTerms.push('(LOWER(TRIM(p.given_name))=LOWER(?) AND LOWER(TRIM(p.family_name))=LOWER(?) AND p.date_of_birth=?)');
      duplicateValues.push(givenName.trim(),familyName.trim(),dateOfBirth);
    }
    let duplicateRows=[];let duplicateCount=0;
    if(duplicateTerms.length){
      const [[countRow]]=await connection.query(`SELECT COUNT(*) AS total FROM patients p JOIN patient_facilities pf ON pf.patient_id=p.id
        WHERE pf.facility_id=? AND p.archived_at IS NULL AND (${duplicateTerms.join(' OR ')})`,
        [req.authUser.facility_id,...duplicateValues]);
      duplicateCount=Number(countRow.total);
      [duplicateRows]=await connection.query(`SELECT p.id,p.patient_number,p.given_name,p.family_name,p.date_of_birth,p.phone,p.nhis_number,p.national_id,pf.local_record_number
        FROM patients p JOIN patient_facilities pf ON pf.patient_id=p.id
        WHERE pf.facility_id=? AND p.archived_at IS NULL AND (${duplicateTerms.join(' OR ')}) ORDER BY p.created_at DESC LIMIT 10 FOR UPDATE`,
        [req.authUser.facility_id,...duplicateValues]);
    }
    const canViewPatients=['FACILITY_ADMIN'].includes(req.authUser.role)||Boolean(req.authUser.permissions?.patients?.can_view);
    const canOverrideDuplicate=['FACILITY_ADMIN','RECORDS_OFFICER'].includes(req.authUser.role);
    const visiblePatientFields=new Set(req.authUser.dataPolicy.visibleFields||[]);
    const canReviewCandidate=canViewPatients&&(req.authUser.role==='FACILITY_ADMIN'||(visiblePatientFields.has('patient_name')&&visiblePatientFields.has('patient_number')));
    const assignedDuplicates=req.authUser.dataPolicy.patientScope==='ASSIGNED_PATIENTS'
      ?duplicateRows.filter(row=>req.authUser.assignedPatientIds.has(Number(row.id))):duplicateRows;
    const hasRestrictedDuplicate=duplicateCount!==assignedDuplicates.length;
    const duplicateOverrideReason=String(req.body.duplicateOverrideReason||'').trim();
    if(duplicateOverrideReason.length>500){await connection.rollback();return res.status(400).json({error:'Duplicate review rationale must be 500 characters or fewer.'});}
    const overrideAllowed=canReviewCandidate&&!hasRestrictedDuplicate&&canOverrideDuplicate;
    if(duplicateRows.length&&(!overrideAllowed||duplicateOverrideReason.length<12)){
      await connection.rollback();
      return res.status(409).json({
        error:!overrideAllowed?'Possible duplicates need an authorized records officer to review the identity and access scope.':'Possible duplicate patient records found. Review them before creating a new record.',
        possibleDuplicates:canReviewCandidate?applyPatientFieldMask(assignedDuplicates,req.authUser.dataPolicy.visibleFields,'/patients/duplicate-check'):[],
        reviewRequired:true,overrideAllowed
      });
    }
    const patientNumber = `GH-${new Date().getUTCFullYear()}-${randomUUID().slice(0, 8).toUpperCase()}`;
    const [result] = await connection.query(`INSERT INTO patients
      (patient_number,given_name,family_name,other_names,sex,date_of_birth,phone,community,district,nhis_number,national_id,emergency_contact_name,emergency_contact_phone)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`, [patientNumber,givenName.trim(),familyName.trim(),otherNames?.trim()||null,sex,
      dateOfBirth||null,phone||null,community||null,district||null,nhisNumber||null,nationalId||null,emergencyContactName||null,emergencyContactPhone||null]);
    await connection.query('INSERT INTO patient_facilities (patient_id,facility_id,local_record_number) VALUES (?,?,?)',[result.insertId,req.authUser.facility_id,patientNumber]);
    await connection.query('INSERT IGNORE INTO patient_user_assignments (facility_id,patient_id,user_id,assigned_by) VALUES (?,?,?,?)',[req.authUser.facility_id,result.insertId,req.authUser.id,req.authUser.id]);
    if(duplicateRows.length){
      for(const match of duplicateRows)await connection.query(`INSERT INTO patient_identity_reviews
        (facility_id,matched_patient_id,created_patient_id,reviewed_by,rationale) VALUES (?,?,?,?,?)`,
        [req.authUser.facility_id,match.id,result.insertId,req.authUser.id,duplicateOverrideReason]);
    }
    await connection.commit();
    res.status(201).json({ id: result.insertId, patientNumber, givenName: givenName.trim(), familyName: familyName.trim() });
  } catch (error) { await connection.rollback(); next(error); }
  finally { connection.release(); }
});

app.patch('/api/patients/:id',allowRoles('SYSTEM_ADMIN','FACILITY_ADMIN','RECORDS_OFFICER','NURSE_MIDWIFE'),async(req,res,next)=>{
  const fieldMap={givenName:['given_name','patient_name'],familyName:['family_name','patient_name'],otherNames:['other_names','patient_name'],sex:['sex','sex'],dateOfBirth:['date_of_birth','date_of_birth'],phone:['phone','phone'],community:['community','community'],district:['district','district'],nhisNumber:['nhis_number','nhis_number'],nationalId:['national_id','national_id'],emergencyContactName:['emergency_contact_name','emergency_contact'],emergencyContactPhone:['emergency_contact_phone','emergency_contact']};
  const entries=Object.entries(fieldMap).filter(([key])=>Object.hasOwn(req.body,key));
  if(!entries.length)return res.status(400).json({error:'Provide at least one patient field to update.'});
  const visible=new Set(req.authUser.dataPolicy.visibleFields||[]);
  if(!['SYSTEM_ADMIN','FACILITY_ADMIN'].includes(req.authUser.role)&&entries.some(([,[,field]])=>!visible.has(field)))return res.status(403).json({error:'Your patient field profile does not allow updating one or more submitted fields.'});
  const {givenName,familyName,sex}=req.body;
  if((givenName!==undefined&&!givenName?.trim())||(familyName!==undefined&&!familyName?.trim())||(sex!==undefined&&!['F','M','X','U'].includes(sex)))return res.status(400).json({error:'Names cannot be blank and sex must use a valid value.'});
  try{const sets=entries.map(([, [column]])=>`p.${column}=?`);const values=entries.map(([key])=>{const value=req.body[key];return ['givenName','familyName'].includes(key)?value.trim():(value||null);});
    const [result]=await pool.query(`UPDATE patients p JOIN patient_facilities pf ON pf.patient_id=p.id SET ${sets.join(',')}
    WHERE p.id=? AND pf.facility_id=?`,[...values,req.params.id,req.authUser.facility_id]);
    if(!result.affectedRows)return res.status(404).json({error:'Patient not registered at this facility.'});res.json({id:Number(req.params.id),status:'updated'});}
  catch(error){next(error);}
});

app.get('/api/patients/:id/history',async(req,res,next)=>{
  try{
    const [linked]=await pool.query('SELECT 1 FROM patient_facilities WHERE patient_id=? AND facility_id=?',[req.params.id,req.authUser.facility_id]);
    if(!linked.length)return res.status(404).json({error:'Patient not registered at this facility.'});
    if(req.authUser.dataPolicy.patientScope==='ASSIGNED_PATIENTS'&&!req.authUser.assignedPatientIds.has(Number(req.params.id)))return res.status(404).json({error:'Patient not found in your assigned caseload.'});
    const canSee=moduleKey=>['SYSTEM_ADMIN','FACILITY_ADMIN'].includes(req.authUser.role)||Boolean(req.authUser.permissions?.[moduleKey]?.can_view);
    let visits=[],clinicalNotes=[],allergies=[],labs=[],vaccines=[],diagnoses=[],admissions=[],prescriptions=[],invoices=[];
    if(canSee('visits'))[visits]=await pool.query(`SELECT e.id,e.started_at,e.encounter_type,e.reason,e.status
      FROM encounters e WHERE e.patient_id=? AND e.facility_id=? ORDER BY e.started_at DESC LIMIT 100`,[req.params.id,req.authUser.facility_id]);
    if(canSee('clinical_records'))[clinicalNotes]=await pool.query(`SELECT n.encounter_id,n.assessment,n.plan,n.blood_pressure,n.pulse_bpm,n.temperature_c,n.weight_kg
      FROM clinical_notes n JOIN encounters e ON e.id=n.encounter_id WHERE e.patient_id=? AND e.facility_id=? ORDER BY e.started_at DESC LIMIT 100`,[req.params.id,req.authUser.facility_id]);
    if(canSee('medication_safety'))[allergies]=await pool.query(`SELECT id,allergen,reaction,severity,status,notes,recorded_at,updated_at
      FROM patient_allergies WHERE patient_id=? AND facility_id=? ORDER BY status='ACTIVE' DESC,allergen`,[req.params.id,req.authUser.facility_id]);
    if(canSee('laboratory'))[labs]=await pool.query(`SELECT l.* FROM lab_orders l JOIN encounters e ON e.id=l.encounter_id WHERE e.patient_id=? AND e.facility_id=? ORDER BY l.ordered_at DESC LIMIT 100`,[req.params.id,req.authUser.facility_id]);
    if(canSee('maternal_child'))[vaccines]=await pool.query('SELECT vaccine,dose,administered_on,next_due FROM immunisations WHERE patient_id=? AND facility_id=? ORDER BY administered_on DESC',[req.params.id,req.authUser.facility_id]);
    if(canSee('clinical_records'))[diagnoses]=await pool.query(`SELECT d.code,d.description,d.is_primary,e.started_at FROM encounter_diagnoses d JOIN encounters e ON e.id=d.encounter_id WHERE e.patient_id=? AND e.facility_id=? ORDER BY e.started_at DESC`,[req.params.id,req.authUser.facility_id]);
    if(canSee('admissions'))[admissions]=await pool.query(`SELECT a.ward,a.admitted_at,a.discharged_at,a.status,a.discharge_summary FROM admissions a JOIN encounters e ON e.id=a.encounter_id WHERE e.patient_id=? AND e.facility_id=? ORDER BY a.admitted_at DESC`,[req.params.id,req.authUser.facility_id]);
    if(canSee('prescriptions'))[prescriptions]=await pool.query(`SELECT pr.status,pr.prescribed_at,m.name AS medicine,m.strength,pi.dosage,pi.quantity,pi.dispensed_quantity FROM prescriptions pr JOIN encounters e ON e.id=pr.encounter_id JOIN prescription_items pi ON pi.prescription_id=pr.id JOIN medicines m ON m.id=pi.medicine_id WHERE e.patient_id=? AND e.facility_id=? ORDER BY pr.prescribed_at DESC`,[req.params.id,req.authUser.facility_id]);
    if(canSee('billing'))[invoices]=await pool.query('SELECT invoice_number,description,total_amount,amount_paid,status,created_at FROM invoices WHERE patient_id=? AND facility_id=? ORDER BY created_at DESC',[req.params.id,req.authUser.facility_id]);
    res.json({visits,clinicalNotes,allergies,labs,vaccines,diagnoses,admissions,prescriptions,invoices});
  }catch(error){next(error);}
});

app.post('/api/patient-safety/:patientId/allergies',allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE','PHARMACIST'),async(req,res,next)=>{
  const allergen=String(req.body.allergen||'').trim();
  const reaction=String(req.body.reaction||'').trim();
  const notes=String(req.body.notes||'').trim();
  const severity=String(req.body.severity||'UNKNOWN');
  const status=String(req.body.status||'ACTIVE');
  if(!allergen||allergen.length>180)return res.status(400).json({error:'Allergen is required and must be 180 characters or fewer.'});
  if(reaction.length>500)return res.status(400).json({error:'Reaction must be 500 characters or fewer.'});
  if(!['UNKNOWN','MILD','MODERATE','SEVERE'].includes(severity)||!['ACTIVE','UNCONFIRMED'].includes(status))return res.status(400).json({error:'Choose a valid allergy severity and status.'});
  try{
    const [result]=await pool.query(`INSERT INTO patient_allergies
      (facility_id,patient_id,allergen,reaction,severity,status,notes,recorded_by) VALUES (?,?,?,?,?,?,?,?)`,
      [req.authUser.facility_id,req.params.patientId,allergen,reaction||null,severity,status,notes||null,req.authUser.id]);
    res.status(201).json({id:result.insertId||null,status:'recorded'});
  }catch(error){next(error);}
});

app.patch('/api/patient-safety/:patientId/allergies/:allergyId',allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE','PHARMACIST'),async(req,res,next)=>{
  const status=String(req.body.status||'');
  if(!['ACTIVE','UNCONFIRMED','INACTIVE'].includes(status))return res.status(400).json({error:'Choose a valid allergy status.'});
  try{
    const [result]=await pool.query(`UPDATE patient_allergies SET status=? WHERE id=? AND patient_id=? AND facility_id=?`,
      [status,req.params.allergyId,req.params.patientId,req.authUser.facility_id]);
    const [[row]]=await pool.query(`SELECT id FROM patient_allergies WHERE id=? AND patient_id=? AND facility_id=?`,
      [req.params.allergyId,req.params.patientId,req.authUser.facility_id]);
    if(!row)return res.status(404).json({error:'Allergy record not found for this patient and facility.'});
    res.json({id:row.id,status,changed:result.affectedRows>0});
  }catch(error){next(error);}
});

app.post('/api/encounters', allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE','RECORDS_OFFICER'), async (req, res, next) => {
  const { patientId, reason, encounterType = 'OPD' } = req.body;
  if (!patientId || !reason?.trim()) return res.status(400).json({ error: 'Patient and reason are required.' });
  try {
    const [result] = await pool.query(`INSERT INTO encounters (patient_id, facility_id, encounter_type, reason, status)
      VALUES (?, ?, ?, ?, 'REGISTERED')`, [patientId, req.authUser.facility_id, encounterType, reason.trim()]);
    res.status(201).json({ id: result.insertId, status: 'REGISTERED' });
  } catch (error) { next(error); }
});

app.get('/api/facilities', async (_req, res, next) => {
  try { const [rows] = await pool.query('SELECT id, name, facility_type FROM facilities WHERE active = 1 ORDER BY name'); res.json(rows); }
  catch (error) { next(error); }
});

app.get('/api/encounters', async (req, res, next) => {
  try {
    const facilityId = Number(req.query.facilityId || req.authUser.facility_id);
    const [rows] = await pool.query(`SELECT e.id, e.started_at, e.encounter_type, e.reason, e.status,
      p.id AS patient_id, p.patient_number, CONCAT_WS(' ', p.given_name, p.family_name) AS patient_name
      FROM encounters e JOIN patients p ON p.id = e.patient_id
      WHERE e.facility_id = ? ORDER BY e.started_at DESC LIMIT 200`, [facilityId]);
    res.json(rows);
  } catch (error) { next(error); }
});

app.patch('/api/encounters/:id/status', allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE','RECORDS_OFFICER'), async (req, res, next) => {
  const allowed = ['REGISTERED', 'TRIAGE', 'IN_CARE', 'COMPLETED', 'REFERRED', 'CANCELLED'];
  if (!allowed.includes(req.body.status)) return res.status(400).json({ error: 'Invalid visit status.' });
  try {
    const [result] = await pool.query('UPDATE encounters SET status = ? WHERE id = ? AND facility_id = ?', [req.body.status, req.params.id, req.authUser.facility_id]);
    if (!result.affectedRows) return res.status(404).json({ error: 'Visit not found.' });
    res.json({ id: Number(req.params.id), status: req.body.status });
  } catch (error) { next(error); }
});

app.post('/api/clinical-notes', allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'), async (req, res, next) => {
  const { encounterId, assessment, history, examination, plan, bloodPressure, pulseBpm, temperatureC, weightKg } = req.body;
  if (!encounterId || !assessment?.trim()) return res.status(400).json({ error: 'Visit and assessment are required.' });
  try {
    const [visits] = await pool.query('SELECT id FROM encounters WHERE id=? AND facility_id=?', [encounterId, req.authUser.facility_id]);
    if (!visits.length) return res.status(404).json({ error: 'Visit not found at your facility.' });
    const [result] = await pool.query(`INSERT INTO clinical_notes
      (encounter_id, assessment, history, examination, plan, blood_pressure, pulse_bpm, temperature_c, weight_kg)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE assessment=VALUES(assessment), history=VALUES(history),
      examination=VALUES(examination), plan=VALUES(plan), blood_pressure=VALUES(blood_pressure), pulse_bpm=VALUES(pulse_bpm),
      temperature_c=VALUES(temperature_c), weight_kg=VALUES(weight_kg)`,
      [encounterId, assessment.trim(), history || null, examination || null, plan || null, bloodPressure || null,
        pulseBpm || null, temperatureC || null, weightKg || null]);
    res.status(201).json({ id: result.insertId || encounterId, encounterId });
  } catch (error) { next(error); }
});

app.get('/api/clinical-notes/:encounterId', async (req, res, next) => {
  try {
    const [rows] = await pool.query(`SELECT n.*,e.patient_id,p.patient_number FROM clinical_notes n JOIN encounters e ON e.id=n.encounter_id JOIN patients p ON p.id=e.patient_id
      WHERE n.encounter_id=? AND e.facility_id=?`, [req.params.encounterId, req.authUser.facility_id]);
    res.json(rows[0] || null);
  } catch (error) { next(error); }
});

app.get('/api/diagnoses', async (_req, res) => {
  res.json([
    { code:'R50.9', name:'Fever, unspecified' }, { code:'R51.9', name:'Headache, unspecified' },
    { code:'J06.9', name:'Acute upper respiratory infection' }, { code:'A09', name:'Gastroenteritis, unspecified' },
    { code:'B54', name:'Malaria, unspecified' }, { code:'I10', name:'Essential hypertension' },
    { code:'E11.9', name:'Type 2 diabetes mellitus' }, { code:'Z34.9', name:'Supervision of normal pregnancy' }
  ]);
});

app.post('/api/encounters/:id/diagnoses', allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'), async (req, res, next) => {
  const { code, description, isPrimary = false } = req.body;
  if (!code?.trim() || !description?.trim()) return res.status(400).json({ error:'Diagnosis code and description are required.' });
  try {
    const [visits] = await pool.query('SELECT id FROM encounters WHERE id=? AND facility_id=?', [req.params.id, req.authUser.facility_id]);
    if (!visits.length) return res.status(404).json({ error:'Visit not found.' });
    const [result] = await pool.query('INSERT INTO encounter_diagnoses (encounter_id,code,description,is_primary) VALUES (?,?,?,?)', [req.params.id,code.trim(),description.trim(),Boolean(isPrimary)]);
    res.status(201).json({ id:result.insertId });
  } catch(error) { next(error); }
});

app.get('/api/prescriptions', async (req,res,next)=>{
  try {
    const [rows]=await pool.query(`SELECT pr.id,pr.status,pr.prescribed_at,pr.notes,e.id AS encounter_id,
      p.patient_number,CONCAT_WS(' ',p.given_name,p.family_name) AS patient_name,
      pi.id AS item_id,pi.medicine_id,m.name AS medicine,m.strength,pi.dosage,pi.quantity,
      pi.duration,pi.instructions,pi.dispensed_quantity
      FROM prescriptions pr JOIN encounters e ON e.id=pr.encounter_id JOIN patients p ON p.id=e.patient_id
      LEFT JOIN prescription_items pi ON pi.prescription_id=pr.id LEFT JOIN medicines m ON m.id=pi.medicine_id
      WHERE e.facility_id=? ORDER BY pr.prescribed_at DESC LIMIT 300`,[req.authUser.facility_id]);
    res.json(rows);
  } catch(error) { next(error); }
});

app.post('/api/prescriptions', allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'), async(req,res,next)=>{
  const {encounterId,medicineId,dosage,quantity,duration,instructions,notes}=req.body;
  if(!encounterId||!medicineId||!dosage?.trim()||!(Number(quantity)>0))return res.status(400).json({error:'Visit, medicine, dosage, and positive quantity are required.'});
  const connection=await pool.getConnection();
  try{
    await connection.beginTransaction();
    const [visits]=await connection.query('SELECT id FROM encounters WHERE id=? AND facility_id=?',[encounterId,req.authUser.facility_id]);
    const [medicines]=await connection.query('SELECT id FROM medicines WHERE id=? AND facility_id=? AND active=1',[medicineId,req.authUser.facility_id]);
    if(!visits.length||!medicines.length){await connection.rollback();return res.status(404).json({error:'Visit or medicine not found for this facility.'});}
    const [prescription]=await connection.query('INSERT INTO prescriptions (encounter_id,notes) VALUES (?,?)',[encounterId,notes||null]);
    await connection.query('INSERT INTO prescription_items (prescription_id,medicine_id,dosage,quantity,duration,instructions) VALUES (?,?,?,?,?,?)',[prescription.insertId,medicineId,dosage.trim(),quantity,duration||null,instructions||null]);
    await connection.commit();res.status(201).json({id:prescription.insertId,status:'PRESCRIBED'});
  }catch(error){await connection.rollback();next(error);}finally{connection.release();}
});

app.post('/api/prescriptions/:id/dispense', allowRoles('FACILITY_ADMIN','PHARMACIST'), async(req,res,next)=>{
  const connection=await pool.getConnection();
  try{
    await connection.beginTransaction();
    const [items]=await connection.query(`SELECT pi.id,pi.medicine_id,pi.quantity,pi.dispensed_quantity,m.on_hand
      FROM prescription_items pi JOIN prescriptions pr ON pr.id=pi.prescription_id
      JOIN encounters e ON e.id=pr.encounter_id JOIN medicines m ON m.id=pi.medicine_id
      WHERE pr.id=? AND e.facility_id=? FOR UPDATE`,[req.params.id,req.authUser.facility_id]);
    if(!items.length){await connection.rollback();return res.status(404).json({error:'Prescription not found.'});}
    const item=items[0], remaining=Number(item.quantity)-Number(item.dispensed_quantity);
    const amount=Math.min(Number(req.body.quantity||remaining),remaining);
    if(amount<=0||Number(item.on_hand)<amount){await connection.rollback();return res.status(409).json({error:'Insufficient stock or no quantity remains to dispense.'});}
    try{await debitMedicineLots(connection,item.medicine_id,amount,'DISPENSE',`Prescription ${req.params.id}`);}
    catch(error){if(error.message==='INSUFFICIENT_LOT_STOCK'){await connection.rollback();return res.status(409).json({error:'Insufficient unexpired lot stock to dispense this prescription.'});}throw error;}
    await connection.query('UPDATE medicines SET on_hand=on_hand-? WHERE id=?',[amount,item.medicine_id]);
    await connection.query('UPDATE prescription_items SET dispensed_quantity=dispensed_quantity+? WHERE id=?',[amount,item.id]);
    const [[totals]]=await connection.query('SELECT SUM(quantity) AS prescribed,SUM(dispensed_quantity) AS dispensed FROM prescription_items WHERE prescription_id=?',[req.params.id]);
    const status=Number(totals.dispensed)>=Number(totals.prescribed)?'DISPENSED':'PARTIALLY_DISPENSED';
    await connection.query('UPDATE prescriptions SET status=? WHERE id=?',[status,req.params.id]);
    await connection.commit();res.json({id:Number(req.params.id),status,dispensed:amount});
  }catch(error){await connection.rollback();next(error);}finally{connection.release();}
});

app.get('/api/referrals', async (req, res, next) => {
  try {
    const [rows] = await pool.query(`SELECT r.*, CONCAT_WS(' ', p.given_name, p.family_name) AS patient_name,
      p.patient_number, src.name AS from_facility, dst.name AS to_facility
      FROM referrals r JOIN encounters e ON e.id=r.encounter_id JOIN patients p ON p.id=e.patient_id
      JOIN facilities src ON src.id=r.from_facility_id JOIN facilities dst ON dst.id=r.to_facility_id
      WHERE r.from_facility_id=? OR r.to_facility_id=? ORDER BY r.referred_at DESC LIMIT 200`,
      [Number(req.query.facilityId || req.authUser.facility_id), Number(req.query.facilityId || req.authUser.facility_id)]);
    res.json(rows);
  } catch (error) { next(error); }
});

app.post('/api/referrals', allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'), async (req, res, next) => {
  const { encounterId, fromFacilityId, toFacilityId, urgency = 'ROUTINE', reason, clinicalSummary } = req.body;
  if (!encounterId || !fromFacilityId || !toFacilityId || !reason?.trim() || Number(fromFacilityId) === Number(toFacilityId)) {
    return res.status(400).json({ error: 'Visit, different source and destination facilities, and reason are required.' });
  }
  try {
    const [visits] = await pool.query('SELECT id FROM encounters WHERE id=? AND facility_id=?', [encounterId, fromFacilityId]);
    if (!visits.length) return res.status(404).json({ error: 'Visit not found at the referring facility.' });
    const [result] = await pool.query(`INSERT INTO referrals
      (encounter_id, from_facility_id, to_facility_id, urgency, reason, clinical_summary)
      VALUES (?, ?, ?, ?, ?, ?)`, [encounterId, fromFacilityId, toFacilityId, urgency, reason.trim(), clinicalSummary || null]);
    await pool.query("UPDATE encounters SET status='REFERRED' WHERE id=?", [encounterId]);
    res.status(201).json({ id: result.insertId, status: 'SENT' });
  } catch (error) { next(error); }
});

app.patch('/api/referrals/:id', allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'), async (req, res, next) => {
  const { status, outcome } = req.body;
  if (!['ACCEPTED', 'COMPLETED', 'DECLINED'].includes(status)) return res.status(400).json({ error: 'Invalid referral status.' });
  const connection=await pool.getConnection();
  try {
    await connection.beginTransaction();
    const [refs]=await connection.query(`SELECT r.from_facility_id,r.to_facility_id,e.patient_id,p.patient_number
      FROM referrals r JOIN encounters e ON e.id=r.encounter_id JOIN patients p ON p.id=e.patient_id
      WHERE r.id=? AND (r.from_facility_id=? OR r.to_facility_id=?) FOR UPDATE`,[req.params.id,req.authUser.facility_id,req.authUser.facility_id]);
    if(!refs.length){await connection.rollback();return res.status(404).json({error:'Referral not found.'});}
    const referral=refs[0];
    if(status==='ACCEPTED'&&Number(referral.to_facility_id)!==Number(req.authUser.facility_id)){await connection.rollback();return res.status(403).json({error:'Only the receiving facility can accept this referral.'});}
    await connection.query('UPDATE referrals SET status=?, outcome=COALESCE(?, outcome) WHERE id=?',[status,outcome||null,req.params.id]);
    if(status==='ACCEPTED'&&Number(referral.to_facility_id)===Number(req.authUser.facility_id)){
      await connection.query('INSERT IGNORE INTO patient_facilities (patient_id,facility_id,local_record_number) VALUES (?,?,?)',[referral.patient_id,req.authUser.facility_id,referral.patient_number]);
      await connection.query('INSERT IGNORE INTO patient_user_assignments (facility_id,patient_id,user_id,assigned_by) VALUES (?,?,?,?)',[req.authUser.facility_id,referral.patient_id,req.authUser.id,req.authUser.id]);
    }
    await connection.commit();res.json({id:Number(req.params.id),status,patientLinked:status==='ACCEPTED'&&Number(referral.to_facility_id)===Number(req.authUser.facility_id)});
  } catch (error) { await connection.rollback();next(error); }
  finally { connection.release(); }
});

app.get('/api/admissions', async (req, res, next) => {
  try {
    const [rows] = await pool.query(`SELECT a.*, e.reason, p.patient_number,
      CONCAT_WS(' ',p.given_name,p.family_name) AS patient_name FROM admissions a
      JOIN encounters e ON e.id=a.encounter_id JOIN patients p ON p.id=e.patient_id
      WHERE a.facility_id=? ORDER BY a.admitted_at DESC LIMIT 200`, [Number(req.query.facilityId || req.authUser.facility_id)]);
    res.json(rows);
  } catch (error) { next(error); }
});

app.post('/api/admissions', allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'), async (req, res, next) => {
  const { encounterId, ward } = req.body;
  if (!encounterId || !ward?.trim()) return res.status(400).json({ error: 'Visit and ward are required.' });
  const connection = await pool.getConnection();
  try {
    await connection.beginTransaction();
    const [visits] = await connection.query('SELECT id FROM encounters WHERE id=? AND facility_id=?', [encounterId, req.authUser.facility_id]);
    if (!visits.length) { await connection.rollback(); return res.status(404).json({ error: 'Visit not found at your facility.' }); }
    const [result] = await connection.query('INSERT INTO admissions (encounter_id, facility_id, ward) VALUES (?, ?, ?)', [encounterId, req.authUser.facility_id, ward.trim()]);
    await connection.query("UPDATE encounters SET status='IN_CARE', encounter_type='IPD' WHERE id=?", [encounterId]);
    await connection.commit(); res.status(201).json({ id: result.insertId, status: 'ADMITTED' });
  } catch (error) { await connection.rollback(); next(error); }
  finally { connection.release(); }
});

app.patch('/api/admissions/:id/discharge', allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'), async (req, res, next) => {
  const connection = await pool.getConnection();
  try {
    await connection.beginTransaction();
    const [result] = await connection.query("UPDATE admissions SET status='DISCHARGED', discharged_at=CURRENT_TIMESTAMP, discharge_summary=? WHERE id=? AND facility_id=? AND status='ADMITTED'", [req.body.dischargeSummary || null, req.params.id, req.authUser.facility_id]);
    if (!result.affectedRows) { await connection.rollback(); return res.status(404).json({ error: 'Active admission not found.' }); }
    const [[admission]] = await connection.query('SELECT encounter_id FROM admissions WHERE id=?', [req.params.id]);
    await connection.query("UPDATE encounters SET status='COMPLETED' WHERE id=?", [admission.encounter_id]);
    await connection.commit(); res.json({ id: Number(req.params.id), status: 'DISCHARGED' });
  } catch (error) { await connection.rollback(); next(error); }
  finally { connection.release(); }
});

app.get('/api/lab-orders', async (req, res, next) => {
  try {
    const [rows] = await pool.query(`SELECT l.*,e.facility_id,e.patient_id,p.patient_number,
      TIMESTAMPDIFF(MINUTE,l.ordered_at,COALESCE(l.verified_at,UTC_TIMESTAMP())) AS turnaround_minutes,
      CONCAT_WS(' ',p.given_name,p.family_name) AS patient_name FROM lab_orders l
      JOIN encounters e ON e.id=l.encounter_id JOIN patients p ON p.id=e.patient_id
      WHERE e.facility_id=? ORDER BY l.ordered_at DESC LIMIT 200`, [Number(req.query.facilityId || req.authUser.facility_id)]);
    res.json(rows);
  } catch (error) { next(error); }
});

app.post('/api/lab-orders', allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'), async (req, res, next) => {
  const { encounterId, testName, specimen, priority = 'ROUTINE' } = req.body;
  if (!encounterId || !testName?.trim() || testName.trim().length>160 || !['ROUTINE','URGENT','STAT'].includes(priority)) return res.status(400).json({ error: 'Visit, test name (160 characters or fewer), and a valid priority are required.' });
  try {
    const [visits] = await pool.query('SELECT id FROM encounters WHERE id=? AND facility_id=?', [encounterId, req.authUser.facility_id]);
    if (!visits.length) return res.status(404).json({ error: 'Visit not found at your facility.' });
    const [result] = await pool.query('INSERT INTO lab_orders (encounter_id, test_name, specimen, priority) VALUES (?, ?, ?, ?)', [encounterId, testName.trim(), specimen || null, priority]);
    res.status(201).json({ id: result.insertId, status: 'ORDERED' });
  } catch (error) { next(error); }
});

app.patch('/api/lab-orders/:id/collect',allowRoles('FACILITY_ADMIN','LAB_TECH'),async(req,res,next)=>{
  const connection=await pool.getConnection();
  try{
    await connection.beginTransaction();
    const [[order]]=await connection.query(`SELECT l.id,l.status FROM lab_orders l JOIN encounters e ON e.id=l.encounter_id
      WHERE l.id=? AND e.facility_id=? FOR UPDATE`,[req.params.id,req.authUser.facility_id]);
    if(!order){await connection.rollback();return res.status(404).json({error:'Lab order not found at this facility.'});}
    if(order.status!=='ORDERED'){await connection.rollback();return res.status(409).json({error:'Only an ordered test can be collected.'});}
    const barcode=`GH-LAB-${new Date().getUTCFullYear()}-${randomUUID().slice(0,10).toUpperCase()}`;
    await connection.query(`UPDATE lab_orders SET status='COLLECTED',specimen_barcode=?,collected_at=CURRENT_TIMESTAMP,collected_by=? WHERE id=?`,[barcode,req.authUser.id,req.params.id]);
    await connection.commit();res.json({id:Number(req.params.id),status:'COLLECTED',specimenBarcode:barcode});
  }catch(error){await connection.rollback();next(error);}finally{connection.release();}
});

app.patch('/api/lab-orders/:id/start',allowRoles('FACILITY_ADMIN','LAB_TECH'),async(req,res,next)=>{
  try{
    const [result]=await pool.query(`UPDATE lab_orders l JOIN encounters e ON e.id=l.encounter_id
      SET l.status='IN_PROGRESS' WHERE l.id=? AND e.facility_id=? AND l.status='COLLECTED'`,[req.params.id,req.authUser.facility_id]);
    if(!result.affectedRows)return res.status(409).json({error:'Collect the specimen before starting analysis, or check whether the order is already closed.'});
    res.json({id:Number(req.params.id),status:'IN_PROGRESS'});
  }catch(error){next(error);}
});

app.patch('/api/lab-orders/:id/result', allowRoles('FACILITY_ADMIN','LAB_TECH'), async (req, res, next) => {
  const resultText=String(req.body.result||'').trim();
  if (!resultText||resultText.length>10000) return res.status(400).json({ error: 'A result of 10,000 characters or fewer is required.' });
  const isCritical=req.body.isCritical===true||req.body.isCritical==='true';
  try {
    const [result] = await pool.query(`UPDATE lab_orders l JOIN encounters e ON e.id=l.encounter_id
      SET l.result=?, l.is_critical=?,l.status='PENDING_VERIFICATION', l.resulted_at=CURRENT_TIMESTAMP,l.resulted_by=?
      WHERE l.id=? AND e.facility_id=? AND l.status='IN_PROGRESS'`, [resultText,isCritical,req.authUser.id,req.params.id,req.authUser.facility_id]);
    if (!result.affectedRows) return res.status(409).json({ error: 'The specimen must be collected and analysis started before a result is entered.' });
    res.json({ id: Number(req.params.id), status: 'PENDING_VERIFICATION' });
  } catch (error) { next(error); }
});

app.patch('/api/lab-orders/:id/verify',allowRoles('FACILITY_ADMIN','LAB_TECH'),async(req,res,next)=>{
  const connection=await pool.getConnection();
  try{
    await connection.beginTransaction();
    const [[order]]=await connection.query(`SELECT l.id,l.status,l.is_critical,l.test_name,p.patient_number FROM lab_orders l
      JOIN encounters e ON e.id=l.encounter_id JOIN patients p ON p.id=e.patient_id
      WHERE l.id=? AND e.facility_id=? FOR UPDATE`,[req.params.id,req.authUser.facility_id]);
    if(!order){await connection.rollback();return res.status(404).json({error:'Lab order not found at this facility.'});}
    if(order.status!=='PENDING_VERIFICATION'){await connection.rollback();return res.status(409).json({error:'Only a pending result can be verified.'});}
    await connection.query(`UPDATE lab_orders SET status='RESULTED',verified_at=CURRENT_TIMESTAMP,verified_by=?,
      critical_notified_at=IF(is_critical=1,CURRENT_TIMESTAMP,NULL) WHERE id=?`,[req.authUser.id,req.params.id]);
    if(order.is_critical){
      const [recipients]=await connection.query(`SELECT id FROM users WHERE facility_id=? AND active=1 AND role IN ('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE')`,[req.authUser.facility_id]);
      for(const recipient of recipients)await connection.query(`INSERT INTO internal_messages
        (facility_id,sender_id,recipient_id,subject,body) VALUES (?,?,?,?,?)`,
        [req.authUser.facility_id,req.authUser.id,recipient.id,`Critical lab result: order ${order.id}`,
          `A critical ${order.test_name} result for patient ${order.patient_number} has been verified and requires clinical acknowledgement. Open Laboratory and review order ${order.id}.`]);
    }
    await connection.commit();res.json({id:Number(req.params.id),status:'RESULTED',critical:Boolean(order.is_critical),notificationSent:Boolean(order.is_critical)});
  }catch(error){await connection.rollback();next(error);}finally{connection.release();}
});

app.patch('/api/lab-orders/:id/reject',allowRoles('FACILITY_ADMIN','LAB_TECH'),async(req,res,next)=>{
  const reason=String(req.body.reason||'').trim();
  if(reason.length<5||reason.length>500)return res.status(400).json({error:'Enter a specimen rejection reason (5 to 500 characters).'});
  try{
    const [result]=await pool.query(`UPDATE lab_orders l JOIN encounters e ON e.id=l.encounter_id
      SET l.status='REJECTED',l.rejection_reason=?,l.rejected_at=CURRENT_TIMESTAMP,l.rejected_by=?
      WHERE l.id=? AND e.facility_id=? AND l.status IN ('ORDERED','COLLECTED','IN_PROGRESS')`,[reason,req.authUser.id,req.params.id,req.authUser.facility_id]);
    if(!result.affectedRows)return res.status(409).json({error:'This order is not open for specimen rejection.'});
    res.json({id:Number(req.params.id),status:'REJECTED'});
  }catch(error){next(error);}
});

app.patch('/api/lab-orders/:id/critical-ack',allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'),async(req,res,next)=>{
  try{
    const [result]=await pool.query(`UPDATE lab_orders l JOIN encounters e ON e.id=l.encounter_id
      SET l.critical_acknowledged_at=CURRENT_TIMESTAMP,l.critical_acknowledged_by=?
      WHERE l.id=? AND e.facility_id=? AND l.status='RESULTED' AND l.is_critical=1 AND l.critical_acknowledged_at IS NULL`,
      [req.authUser.id,req.params.id,req.authUser.facility_id]);
    if(!result.affectedRows)return res.status(409).json({error:'No unacknowledged critical result exists for this order.'});
    res.json({id:Number(req.params.id),acknowledged:true});
  }catch(error){next(error);}
});

app.get('/api/medicines', async (req, res, next) => {
  try { const [rows] = await pool.query(`SELECT m.*,
    (SELECT COALESCE(SUM(l.quantity_on_hand),0) FROM medicine_lots l WHERE l.medicine_id=m.id AND (l.expiry_date IS NULL OR l.expiry_date>=CURRENT_DATE)) AS available_stock,
    (SELECT COALESCE(SUM(l.quantity_on_hand),0) FROM medicine_lots l WHERE l.medicine_id=m.id AND l.expiry_date<CURRENT_DATE) AS expired_stock
    FROM medicines m WHERE m.facility_id=? AND m.active=1 ORDER BY m.name`, [req.authUser.facility_id]); res.json(rows); }
  catch (error) { next(error); }
});
app.get('/api/medicines/:id/lots',async(req,res,next)=>{
  try{const [meds]=await pool.query('SELECT id FROM medicines WHERE id=? AND facility_id=?',[req.params.id,req.authUser.facility_id]);if(!meds.length)return res.status(404).json({error:'Medicine not found.'});const [rows]=await pool.query('SELECT id,lot_number,expiry_date,quantity_on_hand FROM medicine_lots WHERE medicine_id=? ORDER BY expiry_date IS NULL,expiry_date,lot_number',[req.params.id]);res.json(rows);}
  catch(error){next(error);}
});
app.get('/api/wards',async(req,res,next)=>{
  try{const [rows]=await pool.query(`SELECT DISTINCT destination_ward AS name FROM stock_movements WHERE destination_ward IS NOT NULL AND medicine_id IN (SELECT id FROM medicines WHERE facility_id=?) ORDER BY name`,[req.authUser.facility_id]);res.json(rows);}
  catch(error){next(error);}
});

app.post('/api/medicines', allowRoles('FACILITY_ADMIN','PHARMACIST'), async (req, res, next) => {
  const { code, name, strength, dosageForm, reorderLevel = 0 } = req.body;
  if (!code?.trim() || !name?.trim()) return res.status(400).json({ error: 'Medicine code and name are required.' });
  try {
    const [result] = await pool.query('INSERT INTO medicines (facility_id,code,name,strength,dosage_form,reorder_level) VALUES (?,?,?,?,?,?)', [req.authUser.facility_id, code.trim(), name.trim(), strength || null, dosageForm || null, reorderLevel]);
    res.status(201).json({ id: result.insertId });
  } catch (error) { next(error); }
});

app.post('/api/stock-movements', allowRoles('FACILITY_ADMIN','PHARMACIST'), async (req, res, next) => {
  const { medicineId, movementType, quantity, lotNumber, expiryDate, referenceNote, destinationWard } = req.body;
  const amount = Number(quantity);
  if (!medicineId || !['RECEIPT', 'DISPENSE', 'ADJUSTMENT', 'TRANSFER'].includes(movementType) || !Number.isFinite(amount) || amount <= 0) {
    return res.status(400).json({ error: 'Medicine, movement type, and positive quantity are required.' });
  }
  const delta = movementType === 'RECEIPT' ? amount : -amount;
  if(movementType==='RECEIPT'&&(!lotNumber?.trim()||!expiryDate))return res.status(400).json({error:'Receipt requires a batch/lot number and expiry date.'});
  if(movementType==='TRANSFER'&&!destinationWard?.trim())return res.status(400).json({error:'Choose a destination ward for stock transfer.'});
  const connection = await pool.getConnection();
  try {
    await connection.beginTransaction();
    const [medicineRows] = await connection.query('SELECT on_hand FROM medicines WHERE id=? AND facility_id=? FOR UPDATE', [medicineId, req.authUser.facility_id]);
    if (!medicineRows.length) { await connection.rollback(); return res.status(404).json({ error: 'Medicine not found.' }); }
    if (Number(medicineRows[0].on_hand) + delta < 0) { await connection.rollback(); return res.status(409).json({ error: 'Stock movement would make the balance negative.' }); }
    let movementId;
    if(movementType==='RECEIPT'){
      const [lotResult]=await connection.query(`INSERT INTO medicine_lots (medicine_id,lot_number,expiry_date,quantity_on_hand) VALUES (?,?,?,?)
        ON DUPLICATE KEY UPDATE expiry_date=VALUES(expiry_date),quantity_on_hand=quantity_on_hand+VALUES(quantity_on_hand)`,[medicineId,lotNumber.trim(),expiryDate,amount]);movementId=lotResult.insertId;
      const [movement]=await connection.query(`INSERT INTO stock_movements (medicine_id,movement_type,quantity,lot_number,expiry_date,reference_note) VALUES (?,'RECEIPT',?,?,?,?)`,[medicineId,amount,lotNumber.trim(),expiryDate,referenceNote||null]);movementId=movement.insertId;
    }else{
      try{await debitMedicineLots(connection,medicineId,amount,movementType,referenceNote||null,destinationWard||null);}
      catch(error){if(error.message==='INSUFFICIENT_LOT_STOCK'){await connection.rollback();return res.status(409).json({error:'Not enough unexpired batch stock for this movement.'});}throw error;}
    }
    await connection.query('UPDATE medicines SET on_hand=on_hand+? WHERE id=?', [delta, medicineId]);
    await connection.commit(); res.status(201).json({ id: movementId, balance: Number(medicineRows[0].on_hand) + delta });
  } catch (error) { await connection.rollback(); next(error); }
  finally { connection.release(); }
});

app.get('/api/billing/invoices',async(req,res,next)=>{
  try{
    const [rows]=await pool.query(`SELECT i.*,p.patient_number,CONCAT_WS(' ',p.given_name,p.family_name) AS patient_name
      FROM invoices i JOIN patients p ON p.id=i.patient_id WHERE i.facility_id=? ORDER BY i.created_at DESC LIMIT 300`,[req.authUser.facility_id]);
    res.json(rows);
  }catch(error){next(error);}
});
app.post('/api/billing/invoices',allowRoles('FACILITY_ADMIN','CASHIER'),async(req,res,next)=>{
  const {patientId,encounterId,description,totalAmount}=req.body,amount=Number(totalAmount);
  if(!patientId||!description?.trim()||!Number.isFinite(amount)||amount<=0)return res.status(400).json({error:'Patient, description, and a positive amount in GHS are required.'});
  try{
    if(encounterId){const [visits]=await pool.query('SELECT id FROM encounters WHERE id=? AND patient_id=? AND facility_id=?',[encounterId,patientId,req.authUser.facility_id]);if(!visits.length)return res.status(400).json({error:'Visit does not belong to this patient and facility.'});}
    const number=`GH-${new Date().getUTCFullYear()}-${randomUUID().slice(0,8).toUpperCase()}`;
    const [result]=await pool.query('INSERT INTO invoices (facility_id,patient_id,encounter_id,invoice_number,description,total_amount) VALUES (?,?,?,?,?,?)',[req.authUser.facility_id,patientId,encounterId||null,number,description.trim(),amount]);
    res.status(201).json({id:result.insertId,invoiceNumber:number,status:'OPEN'});
  }catch(error){next(error);}
});
app.post('/api/billing/invoices/:id/payments',allowRoles('FACILITY_ADMIN','CASHIER'),async(req,res,next)=>{
  const amount=Number(req.body.amount),method=req.body.method;
  if(!Number.isFinite(amount)||amount<=0||!['CASH','MOBILE_MONEY','NHIS','BANK','OTHER'].includes(method))return res.status(400).json({error:'Enter a positive payment amount and valid payment method.'});
  const connection=await pool.getConnection();
  try{
    await connection.beginTransaction();
    const [invoices]=await connection.query('SELECT id,total_amount,amount_paid,status FROM invoices WHERE id=? AND facility_id=? FOR UPDATE',[req.params.id,req.authUser.facility_id]);
    if(!invoices.length){await connection.rollback();return res.status(404).json({error:'Invoice not found.'});}
    const inv=invoices[0],balance=Number(inv.total_amount)-Number(inv.amount_paid);
    if(inv.status==='VOID'||amount>balance){await connection.rollback();return res.status(409).json({error:'Payment exceeds the open balance or invoice is void.'});}
    await connection.query('INSERT INTO payments (invoice_id,amount,method,reference) VALUES (?,?,?,?)',[req.params.id,amount,method,req.body.reference||null]);
    const paid=Number(inv.amount_paid)+amount,status=paid>=Number(inv.total_amount)?'PAID':'PARTIALLY_PAID';
    await connection.query('UPDATE invoices SET amount_paid=?,status=? WHERE id=?',[paid,status,req.params.id]);
    await connection.commit();res.status(201).json({invoiceId:Number(req.params.id),amountPaid:paid,balance:Number(inv.total_amount)-paid,status});
  }catch(error){await connection.rollback();next(error);}finally{connection.release();}
});
app.get('/api/billing/invoices/:id/payments',async(req,res,next)=>{
  try{const [rows]=await pool.query('SELECT py.* FROM payments py JOIN invoices i ON i.id=py.invoice_id WHERE i.id=? AND i.facility_id=? ORDER BY py.received_at',[req.params.id,req.authUser.facility_id]);res.json(rows);}
  catch(error){next(error);}
});

app.get('/api/maternal',async(req,res,next)=>{
  try{const [rows]=await pool.query(`SELECT m.*,p.patient_number,CONCAT_WS(' ',p.given_name,p.family_name) AS patient_name,p.phone
    FROM maternal_records m JOIN patients p ON p.id=m.patient_id WHERE m.facility_id=? ORDER BY m.registered_at DESC`,[req.authUser.facility_id]);res.json(rows);}
  catch(error){next(error);}
});
app.post('/api/maternal',allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'),async(req,res,next)=>{
  const {patientId,lmp,estimatedDelivery,gravida,parity,notes}=req.body;
  if(!patientId)return res.status(400).json({error:'Select a patient to register antenatal care.'});
  try{const [result]=await pool.query('INSERT INTO maternal_records (patient_id,facility_id,lmp,estimated_delivery,gravida,parity,notes) VALUES (?,?,?,?,?,?,?)',[patientId,req.authUser.facility_id,lmp||null,estimatedDelivery||null,gravida||null,parity||null,notes||null]);res.status(201).json({id:result.insertId});}
  catch(error){next(error);}
});
app.patch('/api/maternal/:id/status',allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'),async(req,res,next)=>{
  if(!['ANTENATAL','DELIVERED','POSTNATAL','CLOSED'].includes(req.body.status))return res.status(400).json({error:'Invalid maternal record status.'});
  try{const [result]=await pool.query('UPDATE maternal_records SET status=? WHERE id=? AND facility_id=?',[req.body.status,req.params.id,req.authUser.facility_id]);if(!result.affectedRows)return res.status(404).json({error:'Maternal record not found.'});res.json({id:Number(req.params.id),status:req.body.status});}
  catch(error){next(error);}
});
app.get('/api/deliveries',async(req,res,next)=>{
  try{const [rows]=await pool.query(`SELECT d.*,m.patient_id,CONCAT_WS(' ',p.given_name,p.family_name) AS mother_name,p.patient_number AS mother_number
    FROM deliveries d JOIN maternal_records m ON m.id=d.maternal_record_id JOIN patients p ON p.id=m.patient_id
    WHERE d.facility_id=? ORDER BY d.delivered_at DESC`,[req.authUser.facility_id]);res.json(rows);}
  catch(error){next(error);}
});
app.post('/api/deliveries',allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'),async(req,res,next)=>{
  const {maternalRecordId,deliveredAt,mode,outcome='LIVE_BIRTH',newbornSex='U',birthWeightKg,gestationalWeeks,newbornPatientId,notes}=req.body;
  if(!maternalRecordId||!deliveredAt||!['VAGINAL','ASSISTED','CAESAREAN','OTHER'].includes(mode))return res.status(400).json({error:'Maternal record, delivery date, and delivery mode are required.'});
  const connection=await pool.getConnection();
  try{await connection.beginTransaction();const [mothers]=await connection.query('SELECT id FROM maternal_records WHERE id=? AND facility_id=?',[maternalRecordId,req.authUser.facility_id]);if(!mothers.length){await connection.rollback();return res.status(404).json({error:'Antenatal record not found.'});}
    const [result]=await connection.query('INSERT INTO deliveries (maternal_record_id,facility_id,delivered_at,mode,outcome,newborn_sex,birth_weight_kg,gestational_weeks,newborn_patient_id,notes) VALUES (?,?,?,?,?,?,?,?,?,?)',[maternalRecordId,req.authUser.facility_id,deliveredAt,mode,outcome,newbornSex,birthWeightKg||null,gestationalWeeks||null,newbornPatientId||null,notes||null]);
    await connection.query("UPDATE maternal_records SET status='DELIVERED' WHERE id=?",[maternalRecordId]);await connection.commit();res.status(201).json({id:result.insertId});}
  catch(error){await connection.rollback();next(error);}finally{connection.release();}
});
app.get('/api/immunisations',async(req,res,next)=>{
  try{const [rows]=await pool.query(`SELECT v.*,p.patient_number,CONCAT_WS(' ',p.given_name,p.family_name) AS patient_name FROM immunisations v JOIN patients p ON p.id=v.patient_id WHERE v.facility_id=? ORDER BY v.administered_on DESC`,[req.authUser.facility_id]);res.json(rows);}
  catch(error){next(error);}
});
app.post('/api/immunisations',allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'),async(req,res,next)=>{
  const {patientId,vaccine,dose,administeredOn,nextDue,batchNumber}=req.body;
  if(!patientId||!vaccine?.trim()||!administeredOn)return res.status(400).json({error:'Patient, vaccine, and administration date are required.'});
  try{const [result]=await pool.query('INSERT INTO immunisations (patient_id,facility_id,vaccine,dose,administered_on,next_due,batch_number) VALUES (?,?,?,?,?,?,?)',[patientId,req.authUser.facility_id,vaccine.trim(),dose||null,administeredOn,nextDue||null,batchNumber||null]);res.status(201).json({id:result.insertId});}
  catch(error){next(error);}
});
app.get('/api/child-growth',async(req,res,next)=>{
  try{const [rows]=await pool.query(`SELECT g.*,p.patient_number,CONCAT_WS(' ',p.given_name,p.family_name) AS patient_name FROM child_growth g JOIN patients p ON p.id=g.patient_id WHERE g.facility_id=? ORDER BY g.measured_on DESC`,[req.authUser.facility_id]);res.json(rows);}
  catch(error){next(error);}
});
app.post('/api/child-growth',allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'),async(req,res,next)=>{
  const {patientId,measuredOn,weightKg,heightCm,muacCm,notes}=req.body;
  if(!patientId||!measuredOn||!(Number(weightKg)>0))return res.status(400).json({error:'Patient, date, and positive weight are required.'});
  try{const [result]=await pool.query('INSERT INTO child_growth (patient_id,facility_id,measured_on,weight_kg,height_cm,muac_cm,notes) VALUES (?,?,?,?,?,?,?)',[patientId,req.authUser.facility_id,measuredOn,weightKg,heightCm||null,muacCm||null,notes||null]);res.status(201).json({id:result.insertId});}
  catch(error){next(error);}
});
app.get('/api/nutrition',async(req,res,next)=>{
  try{const [rows]=await pool.query(`SELECT n.*,p.patient_number,CONCAT_WS(' ',p.given_name,p.family_name) AS patient_name FROM malnutrition_screenings n JOIN patients p ON p.id=n.patient_id WHERE n.facility_id=? ORDER BY n.screened_on DESC`,[req.authUser.facility_id]);res.json(rows);}
  catch(error){next(error);}
});
app.post('/api/nutrition',allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'),async(req,res,next)=>{
  const {patientId,screenedOn,weightKg,heightCm,muacCm,oedema=false,classification,actionTaken,referred=false}=req.body;
  if(!patientId||!screenedOn||!(Number(weightKg)>0)||!['NORMAL','MODERATE','SEVERE','AT_RISK'].includes(classification))return res.status(400).json({error:'Patient, date, positive weight, and screening classification are required.'});
  try{const [result]=await pool.query('INSERT INTO malnutrition_screenings (patient_id,facility_id,screened_on,weight_kg,height_cm,muac_cm,oedema,classification,action_taken,referred) VALUES (?,?,?,?,?,?,?,?,?,?)',[patientId,req.authUser.facility_id,screenedOn,weightKg,heightCm||null,muacCm||null,Boolean(oedema),classification,actionTaken||null,Boolean(referred)]);res.status(201).json({id:result.insertId});}
  catch(error){next(error);}
});

app.get('/api/procedures',async(req,res,next)=>{
  try{const [rows]=await pool.query(`SELECT pr.*,e.facility_id,p.patient_number,CONCAT_WS(' ',p.given_name,p.family_name) AS patient_name FROM procedures pr JOIN encounters e ON e.id=pr.encounter_id JOIN patients p ON p.id=e.patient_id WHERE e.facility_id=? ORDER BY pr.performed_at DESC`,[req.authUser.facility_id]);res.json(rows);}
  catch(error){next(error);}
});
app.post('/api/procedures',allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'),async(req,res,next)=>{
  const {encounterId,procedureName,performedAt,performedBy,outcome,notes}=req.body;
  if(!encounterId||!procedureName?.trim()||!performedAt)return res.status(400).json({error:'Visit, procedure, and date/time are required.'});
  try{const [visits]=await pool.query('SELECT id FROM encounters WHERE id=? AND facility_id=?',[encounterId,req.authUser.facility_id]);if(!visits.length)return res.status(404).json({error:'Visit not found.'});const [result]=await pool.query('INSERT INTO procedures (encounter_id,procedure_name,performed_at,performed_by,outcome,notes) VALUES (?,?,?,?,?,?)',[encounterId,procedureName.trim(),performedAt,performedBy||req.authUser.display_name,outcome||null,notes||null]);res.status(201).json({id:result.insertId});}
  catch(error){next(error);}
});
app.get('/api/therapy',async(req,res,next)=>{
  try{const [rows]=await pool.query(`SELECT t.*,e.facility_id,p.patient_number,CONCAT_WS(' ',p.given_name,p.family_name) AS patient_name FROM therapy_plans t JOIN encounters e ON e.id=t.encounter_id JOIN patients p ON p.id=e.patient_id WHERE e.facility_id=? ORDER BY t.review_date,t.created_at DESC`,[req.authUser.facility_id]);res.json(rows);}
  catch(error){next(error);}
});
app.post('/api/therapy',allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'),async(req,res,next)=>{
  const {encounterId,therapy,startDate,reviewDate,notes}=req.body;
  if(!encounterId||!therapy?.trim())return res.status(400).json({error:'Visit and therapy plan are required.'});
  try{const [visits]=await pool.query('SELECT id FROM encounters WHERE id=? AND facility_id=?',[encounterId,req.authUser.facility_id]);if(!visits.length)return res.status(404).json({error:'Visit not found.'});const [result]=await pool.query('INSERT INTO therapy_plans (encounter_id,therapy,start_date,review_date,notes) VALUES (?,?,?,?,?)',[encounterId,therapy.trim(),startDate||null,reviewDate||null,notes||null]);res.status(201).json({id:result.insertId});}
  catch(error){next(error);}
});
app.patch('/api/therapy/:id/status',allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE'),async(req,res,next)=>{
  if(!['ACTIVE','COMPLETED','STOPPED'].includes(req.body.status))return res.status(400).json({error:'Invalid therapy status.'});
  try{const [result]=await pool.query(`UPDATE therapy_plans t JOIN encounters e ON e.id=t.encounter_id SET t.status=? WHERE t.id=? AND e.facility_id=?`,[req.body.status,req.params.id,req.authUser.facility_id]);if(!result.affectedRows)return res.status(404).json({error:'Therapy plan not found.'});res.json({id:Number(req.params.id),status:req.body.status});}
  catch(error){next(error);}
});
app.get('/api/staff/colleagues',async(req,res,next)=>{
  try{const [rows]=await pool.query('SELECT id,display_name,role FROM users WHERE facility_id=? AND active=1 AND id<>? ORDER BY display_name',[req.authUser.facility_id,req.authUser.id]);res.json(rows);}
  catch(error){next(error);}
});
app.get('/api/messages',async(req,res,next)=>{
  try{const [rows]=await pool.query(`SELECT m.*,s.display_name AS sender_name,r.display_name AS recipient_name
    FROM internal_messages m JOIN users s ON s.id=m.sender_id JOIN users r ON r.id=m.recipient_id
    WHERE m.facility_id=? AND (m.sender_id=? OR m.recipient_id=?) ORDER BY m.sent_at DESC LIMIT 200`,[req.authUser.facility_id,req.authUser.id,req.authUser.id]);res.json(rows);}
  catch(error){next(error);}
});
app.post('/api/messages',allowRoles('SYSTEM_ADMIN','FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE','LAB_TECH','PHARMACIST','RECORDS_OFFICER','CASHIER','REPORTING_OFFICER'),async(req,res,next)=>{
  const {recipientId,subject,body}=req.body;
  if(!recipientId||!subject?.trim()||!body?.trim())return res.status(400).json({error:'Recipient, subject, and message body are required.'});
  try{const [staff]=await pool.query('SELECT id FROM users WHERE id=? AND facility_id=? AND active=1',[recipientId,req.authUser.facility_id]);if(!staff.length)return res.status(404).json({error:'Active recipient not found in this facility.'});const [result]=await pool.query('INSERT INTO internal_messages (facility_id,sender_id,recipient_id,subject,body) VALUES (?,?,?,?,?)',[req.authUser.facility_id,req.authUser.id,recipientId,subject.trim(),body.trim()]);res.status(201).json({id:result.insertId});}
  catch(error){next(error);}
});
app.patch('/api/messages/:id/read',async(req,res,next)=>{
  try{const [result]=await pool.query('UPDATE internal_messages SET read_at=COALESCE(read_at,CURRENT_TIMESTAMP) WHERE id=? AND recipient_id=? AND facility_id=?',[req.params.id,req.authUser.id,req.authUser.facility_id]);if(!result.affectedRows)return res.status(404).json({error:'Message not found.'});res.json({id:Number(req.params.id),read:true});}
  catch(error){next(error);}
});

app.get('/api/households',async(req,res,next)=>{
  try{const [rows]=await pool.query('SELECT * FROM households WHERE facility_id=? ORDER BY community,household_code',[req.authUser.facility_id]);res.json(rows);}
  catch(error){next(error);}
});
app.post('/api/households',allowRoles('FACILITY_ADMIN','NURSE_MIDWIFE','CLINICIAN'),async(req,res,next)=>{
  const {householdCode,community,headName,phone,landmark,latitude,longitude}=req.body;
  if(!householdCode?.trim()||!community?.trim())return res.status(400).json({error:'Household code and community are required.'});
  try{const [result]=await pool.query('INSERT INTO households (facility_id,household_code,community,head_name,phone,landmark,latitude,longitude) VALUES (?,?,?,?,?,?,?,?)',[req.authUser.facility_id,householdCode.trim(),community.trim(),headName||null,phone||null,landmark||null,latitude||null,longitude||null]);res.status(201).json({id:result.insertId});}
  catch(error){next(error);}
});
app.get('/api/outreach',async(req,res,next)=>{
  try{const [rows]=await pool.query(`SELECT o.*,h.household_code,h.community,h.head_name,p.patient_number,CONCAT_WS(' ',p.given_name,p.family_name) AS patient_name
    FROM outreach_visits o JOIN households h ON h.id=o.household_id LEFT JOIN patients p ON p.id=o.patient_id
    WHERE o.facility_id=? ORDER BY o.visited_on DESC LIMIT 300`,[req.authUser.facility_id]);res.json(rows);}
  catch(error){next(error);}
});

app.get('/api/facility-settings',async(req,res,next)=>{
  try{const [rows]=await pool.query('SELECT id,code,name,facility_type,region,district,sub_district,active FROM facilities WHERE id=?',[req.authUser.facility_id]);res.json(rows[0]||null);}
  catch(error){next(error);}
});
app.patch('/api/facility-settings',allowRoles('FACILITY_ADMIN'),async(req,res,next)=>{
  const {name,region,district,subDistrict}=req.body;
  if(!name?.trim()||!district?.trim())return res.status(400).json({error:'Facility name and district are required.'});
  try{await pool.query('UPDATE facilities SET name=?,region=?,district=?,sub_district=? WHERE id=?',[name.trim(),region||'',district.trim(),subDistrict||null,req.authUser.facility_id]);res.json({status:'updated'});}
  catch(error){next(error);}
});
app.get('/api/admin/users',allowRoles('FACILITY_ADMIN'),async(req,res,next)=>{
  try{const facilityId=Number(req.query.facilityId||req.authUser.facility_id);const [rows]=await pool.query('SELECT id,display_name,email,role,active,created_at FROM users WHERE facility_id=? ORDER BY display_name',[facilityId]);res.json(rows);}
  catch(error){next(error);}
});
app.post('/api/admin/users',allowRoles('FACILITY_ADMIN'),async(req,res,next)=>{
  const {displayName,email,password,role}=req.body;
  const facilityId=Number(req.body.facilityId||req.authUser.facility_id);
  const roles=['FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE','LAB_TECH','PHARMACIST','RECORDS_OFFICER','CASHIER','REPORTING_OFFICER'];
  if(!displayName?.trim()||!email?.trim()||!password||password.length<12||!roles.includes(role))return res.status(400).json({error:'Name, valid email, role, and a password of at least 12 characters are required.'});
  try{const hash=await bcrypt.hash(password,12);const [result]=await pool.query('INSERT INTO users (facility_id,display_name,email,password_hash,role) VALUES (?,?,?,?,?)',[facilityId,displayName.trim(),email.trim().toLowerCase(),hash,role]);res.status(201).json({id:result.insertId});}
  catch(error){next(error);}
});
app.patch('/api/admin/users/:id/active',allowRoles('FACILITY_ADMIN'),async(req,res,next)=>{
  if(typeof req.body.active!=='boolean')return res.status(400).json({error:'Active must be true or false.'});
  if(Number(req.params.id)===Number(req.authUser.id)&&!req.body.active)return res.status(400).json({error:'You cannot disable your own active session.'});
  try{const [result]=await pool.query('UPDATE users SET active=? WHERE id=? AND facility_id=?',[req.body.active,req.params.id,req.authUser.facility_id]);if(!result.affectedRows)return res.status(404).json({error:'Staff account not found.'});res.json({id:Number(req.params.id),active:req.body.active});}
  catch(error){next(error);}
});
app.get('/api/admin/permissions',allowRoles('FACILITY_ADMIN'),async(req,res,next)=>{
  try{const facilityId=Number(req.query.facilityId||req.authUser.facility_id);const [permissions]=await pool.query('SELECT role,module_key,can_view,can_create,can_update,can_delete FROM facility_role_permissions WHERE facility_id=? ORDER BY role,module_key',[facilityId]);const [dataPolicies]=await pool.query('SELECT role,patient_scope,visible_fields FROM facility_role_data_policies WHERE facility_id=? ORDER BY role',[facilityId]);res.json({roles:ACCESS_ROLES,roleProfiles:ACCESS_ROLE_PROFILES,modules:ACCESS_MODULES,permissions,patientFields:PATIENT_DATA_FIELDS,dataPolicies:dataPolicies.map(row=>({...row,visible_fields:parseJsonArray(row.visible_fields)}))});}
  catch(error){next(error);}
});
app.get('/api/admin/patient-access',allowRoles('FACILITY_ADMIN'),async(req,res,next)=>{
  try{const facilityId=Number(req.query.facilityId||req.authUser.facility_id);const [[facility]]=await pool.query('SELECT id FROM facilities WHERE id=?',[facilityId]);if(!facility)return res.status(404).json({error:'Facility not found.'});
    const [patients]=await pool.query(`SELECT p.id,p.patient_number,CONCAT_WS(' ',p.given_name,p.family_name) AS patient_name FROM patients p JOIN patient_facilities pf ON pf.patient_id=p.id WHERE pf.facility_id=? AND p.archived_at IS NULL ORDER BY p.family_name,p.given_name LIMIT 500`,[facilityId]);
    const [users]=await pool.query('SELECT id,display_name,role FROM users WHERE facility_id=? AND active=1 ORDER BY display_name',[facilityId]);
    const [assignments]=await pool.query(`SELECT a.patient_id,a.user_id,p.patient_number,CONCAT_WS(' ',p.given_name,p.family_name) AS patient_name,u.display_name,u.role FROM patient_user_assignments a JOIN patients p ON p.id=a.patient_id JOIN users u ON u.id=a.user_id WHERE a.facility_id=? ORDER BY p.family_name,u.display_name`,[facilityId]);
    res.json({patients,users,assignments});}
  catch(error){next(error);}
});
app.post('/api/admin/patient-access',allowRoles('FACILITY_ADMIN'),async(req,res,next)=>{
  const patientId=Number(req.body.patientId),userId=Number(req.body.userId),facilityId=Number(req.body.facilityId||req.authUser.facility_id);
  if(!patientId||!userId)return res.status(400).json({error:'Choose a patient and staff member.'});
  try{const [[patient]]=await pool.query('SELECT 1 FROM patient_facilities WHERE patient_id=? AND facility_id=?',[patientId,facilityId]);const [[staff]]=await pool.query('SELECT 1 FROM users WHERE id=? AND facility_id=? AND active=1',[userId,facilityId]);if(!patient||!staff)return res.status(404).json({error:'Patient or active staff member was not found in this facility.'});
    await pool.query('INSERT IGNORE INTO patient_user_assignments (facility_id,patient_id,user_id,assigned_by) VALUES (?,?,?,?)',[facilityId,patientId,userId,req.authUser.id]);res.status(201).json({status:'assigned',patientId,userId});}
  catch(error){next(error);}
});
app.delete('/api/admin/patient-access/:patientId/:userId',allowRoles('FACILITY_ADMIN'),async(req,res,next)=>{
  try{await pool.query('DELETE FROM patient_user_assignments WHERE facility_id=? AND patient_id=? AND user_id=?',[req.authUser.facility_id,req.params.patientId,req.params.userId]);res.json({status:'unassigned'});}
  catch(error){next(error);}
});
app.put('/api/admin/permissions',allowRoles('FACILITY_ADMIN'),async(req,res,next)=>{
  const facilityId=Number(req.body.facilityId||req.authUser.facility_id);const {role,permissions,dataPolicy}=req.body;
  if(!ACCESS_ROLES.includes(role)||!Array.isArray(permissions)||permissions.length!==ACCESS_MODULES.length)return res.status(400).json({error:'Select a supported staff role and provide the complete module permission matrix.'});
  if(role==='FACILITY_ADMIN'&&req.authUser.role!=='SYSTEM_ADMIN')return res.status(403).json({error:'Only a system administrator can change facility administrator profiles.'});
  const validModules=new Set(ACCESS_MODULES.map(module=>module.key));
  if(permissions.some(item=>!validModules.has(item.module_key)||['can_view','can_create','can_update','can_delete'].some(key=>typeof item[key]!=='boolean')||(!item.can_view&&(item.can_create||item.can_update||item.can_delete)))||new Set(permissions.map(item=>item.module_key)).size!==ACCESS_MODULES.length)return res.status(400).json({error:'Each module needs explicit permissions. Create, update, and delete require view access.'});
  const validFields=new Set(PATIENT_DATA_FIELDS.map(field=>field.key));
  if(!dataPolicy||!['FACILITY','ASSIGNED_PATIENTS'].includes(dataPolicy.patient_scope)||!Array.isArray(dataPolicy.visible_fields)||dataPolicy.visible_fields.some(field=>!validFields.has(field))||new Set(dataPolicy.visible_fields).size!==dataPolicy.visible_fields.length)return res.status(400).json({error:'Choose a valid patient record scope and patient field visibility list.'});
  let connection;
  try{connection=await pool.getConnection();await connection.beginTransaction();for(const item of permissions)await connection.query(`INSERT INTO facility_role_permissions (facility_id,role,module_key,can_view,can_create,can_update,can_delete) VALUES (?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE can_view=VALUES(can_view),can_create=VALUES(can_create),can_update=VALUES(can_update),can_delete=VALUES(can_delete)`,[facilityId,role,item.module_key,item.can_view,item.can_create,item.can_update,item.can_delete]);await connection.query(`INSERT INTO facility_role_data_policies (facility_id,role,patient_scope,visible_fields) VALUES (?,?,?,?) ON DUPLICATE KEY UPDATE patient_scope=VALUES(patient_scope),visible_fields=VALUES(visible_fields)`,[facilityId,role,dataPolicy.patient_scope,JSON.stringify(dataPolicy.visible_fields)]);await connection.commit();res.json({status:'updated',facilityId,role});}
  catch(error){if(connection)await connection.rollback();next(error);}
  finally{connection?.release();}
});
app.post('/api/admin/facilities',allowRoles('SYSTEM_ADMIN'),async(req,res,next)=>{
  const {code,name,facilityType,region,district,subDistrict}=req.body;
  const types=['CHPS','CLINIC','MATERNITY_HOME','HEALTH_CENTRE','POLYCLINIC','DISTRICT_HOSPITAL','REGIONAL_HOSPITAL','TEACHING_HOSPITAL','SPECIALIST','OTHER'];
  if(!code?.trim()||!name?.trim()||!types.includes(facilityType)||!district?.trim())return res.status(400).json({error:'Facility code, name, type, and district are required.'});
  try{const [result]=await pool.query('INSERT INTO facilities (code,name,facility_type,region,district,sub_district) VALUES (?,?,?,?,?,?)',[code.trim().toUpperCase(),name.trim(),facilityType,region||'',district.trim(),subDistrict||null]);await seedFacilityRolePermissions(pool,result.insertId);res.status(201).json({id:result.insertId});}
  catch(error){next(error);}
});
app.post('/api/outreach',allowRoles('FACILITY_ADMIN','NURSE_MIDWIFE','CLINICIAN'),async(req,res,next)=>{
  const {householdId,patientId,workerName,activity,outcome,visitedOn,followUpOn,status='COMPLETED'}=req.body;
  if(!householdId||!activity?.trim()||!visitedOn)return res.status(400).json({error:'Household, activity, and visit date are required.'});
  try{const [homes]=await pool.query('SELECT id FROM households WHERE id=? AND facility_id=?',[householdId,req.authUser.facility_id]);if(!homes.length)return res.status(404).json({error:'Household not found.'});
    const [result]=await pool.query('INSERT INTO outreach_visits (facility_id,household_id,patient_id,worker_name,activity,outcome,visited_on,follow_up_on,status) VALUES (?,?,?,?,?,?,?,?,?)',[req.authUser.facility_id,householdId,patientId||null,workerName||req.authUser.display_name,activity.trim(),outcome||null,visitedOn,followUpOn||null,status]);res.status(201).json({id:result.insertId});}
  catch(error){next(error);}
});

app.get('/api/appointments',async(req,res,next)=>{
  try{const [rows]=await pool.query(`SELECT a.*,p.patient_number,CONCAT_WS(' ',p.given_name,p.family_name) AS patient_name FROM appointments a JOIN patients p ON p.id=a.patient_id WHERE a.facility_id=? AND a.scheduled_at>=DATE_SUB(CURRENT_DATE,INTERVAL 30 DAY) ORDER BY a.scheduled_at LIMIT 300`,[req.authUser.facility_id]);res.json(rows);}
  catch(error){next(error);}
});
app.post('/api/appointments',allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE','RECORDS_OFFICER'),async(req,res,next)=>{
  const {patientId,encounterId,scheduledAt,service,notes}=req.body;
  if(!patientId||!scheduledAt||!service?.trim())return res.status(400).json({error:'Patient, date/time, and service are required.'});
  try{const [result]=await pool.query('INSERT INTO appointments (facility_id,patient_id,encounter_id,scheduled_at,service,notes) VALUES (?,?,?,?,?,?)',[req.authUser.facility_id,patientId,encounterId||null,scheduledAt,service.trim(),notes||null]);res.status(201).json({id:result.insertId,status:'SCHEDULED'});}
  catch(error){next(error);}
});
app.patch('/api/appointments/:id/status',allowRoles('FACILITY_ADMIN','CLINICIAN','NURSE_MIDWIFE','RECORDS_OFFICER'),async(req,res,next)=>{
  if(!['SCHEDULED','ARRIVED','COMPLETED','CANCELLED','MISSED'].includes(req.body.status))return res.status(400).json({error:'Invalid appointment status.'});
  try{const [result]=await pool.query('UPDATE appointments SET status=? WHERE id=? AND facility_id=?',[req.body.status,req.params.id,req.authUser.facility_id]);if(!result.affectedRows)return res.status(404).json({error:'Appointment not found.'});res.json({id:Number(req.params.id),status:req.body.status});}
  catch(error){next(error);}
});

app.get('/api/reports/summary', async (req, res, next) => {
  try {
    const facilityId = Number(req.query.facilityId || req.authUser.facility_id);
    const assignedClause=req.authUser.dataPolicy.patientScope==='ASSIGNED_PATIENTS'?' AND e.patient_id IN (SELECT patient_id FROM patient_user_assignments WHERE facility_id=? AND user_id=?)':'';
    const assignedParams=req.authUser.dataPolicy.patientScope==='ASSIGNED_PATIENTS'?[facilityId,req.authUser.id]:[];
    const [rows] = await pool.query(`SELECT DATE(e.started_at) AS service_date, e.encounter_type,
      e.status, COUNT(*) AS total FROM encounters e WHERE e.facility_id=?
      AND e.started_at >= DATE_SUB(CURRENT_DATE, INTERVAL 30 DAY)${assignedClause}
      GROUP BY DATE(e.started_at), e.encounter_type, e.status ORDER BY service_date DESC`, [facilityId,...assignedParams]);
    res.json(rows);
  } catch (error) { next(error); }
});

app.get('/api/reports/dhims-export.csv',allowRoles('FACILITY_ADMIN','REPORTING_OFFICER'),async(req,res,next)=>{
  try{
    const from=String(req.query.from||new Date(Date.now()-29*86400000).toISOString().slice(0,10));
    const to=String(req.query.to||new Date().toISOString().slice(0,10));
    if(!/^\d{4}-\d{2}-\d{2}$/.test(from)||!/^\d{4}-\d{2}-\d{2}$/.test(to))return res.status(400).json({error:'Dates must use YYYY-MM-DD.'});
    const [[facility]]=await pool.query('SELECT code,name,facility_type,region,district FROM facilities WHERE id=?',[req.authUser.facility_id]);
    const assignedClause=req.authUser.dataPolicy.patientScope==='ASSIGNED_PATIENTS'?' AND patient_id IN (SELECT patient_id FROM patient_user_assignments WHERE facility_id=? AND user_id=?)':'';
    const assignedParams=req.authUser.dataPolicy.patientScope==='ASSIGNED_PATIENTS'?[req.authUser.facility_id,req.authUser.id]:[];
    const [rows]=await pool.query(`SELECT DATE(started_at) AS service_date,encounter_type,status,COUNT(*) AS total
      FROM encounters WHERE facility_id=? AND DATE(started_at) BETWEEN ? AND ?${assignedClause}
      GROUP BY DATE(started_at),encounter_type,status ORDER BY service_date,encounter_type,status`,[req.authUser.facility_id,from,to,...assignedParams]);
    const quote=value=>`"${String(value??'').replaceAll('"','""')}"`;
    const csv=[['facility_code','facility_name','facility_type','region','district','service_date','encounter_type','workflow_status','count'].join(','),...rows.map(row=>[facility.code,facility.name,facility.facility_type,facility.region,facility.district,row.service_date.toISOString?.().slice(0,10)||row.service_date,row.encounter_type,row.status,row.total].map(quote).join(','))].join('\r\n');
    await pool.query('INSERT INTO audit_events (user_id,facility_id,action,entity_type,entity_id) VALUES (?,?,?,?,NULL)',
      [req.authUser.id,req.authUser.facility_id,'EXPORT','dhims_report']);
    res.setHeader('Content-Type','text/csv; charset=utf-8');res.setHeader('Content-Disposition',`attachment; filename="hosp-routine-export-${from}-${to}.csv"`);res.send(csv);
  }catch(error){next(error);}
});

app.use((error, req, res, next) => {
  console.error(`[API ${req.method} ${req.originalUrl}]`, error);
  if (res.headersSent) return next(error);
  if(['ER_NO_SUCH_TABLE','ER_BAD_FIELD_ERROR'].includes(error.code)&&/facility_role_permissions|facility_role_data_policies|patient_user_assignments|patient_allergies|patient_identity_reviews|schema_migrations|lab_orders/.test(error.message||''))return res.status(503).json({error:'The HOSP database schema is out of date. Back up the database, then run npm run db:init from the project folder.'});
  if (error.code === 'ER_DUP_ENTRY') return res.status(409).json({ error: 'A record with that identifier already exists.' });
  const message = process.env.NODE_ENV === 'production' ? 'The request could not be completed.' : (error.message || 'The request could not be completed.');
  res.status(500).json({ error: message });
});

const port = Number(process.env.PORT || 4000);
app.listen(port, () => console.log(`HOSP API listening on http://localhost:${port}`));
