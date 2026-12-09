export const GHANA_REPORTING_METRICS = [
  { key: 'OPD_VISITS', label: 'OPD visits' },
  { key: 'IPD_ADMISSIONS', label: 'Inpatient admissions' },
  { key: 'IPD_DISCHARGES', label: 'Inpatient discharges' },
  { key: 'MATERNAL_DELIVERIES', label: 'Deliveries' },
  { key: 'LAB_ORDERS', label: 'Laboratory orders' },
  { key: 'IMMUNISATIONS', label: 'Immunisations' },
  { key: 'COMMUNITY_OUTREACH', label: 'Community outreach visits' }
];

export function isValidReportingId(value) {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(value);
}

function csvCell(value) {
  return `"${String(value ?? '').replaceAll('"', '""')}"`;
}

export function toDhis2Csv(rows) {
  return [
    'dataElement,period,orgUnit,categoryOptionCombo,value',
    ...rows.map(row => [
      row.dataElement,
      row.period,
      row.orgUnit,
      row.categoryOptionCombo,
      Number(row.value)
    ].map(csvCell).join(','))
  ].join('\r\n');
}
