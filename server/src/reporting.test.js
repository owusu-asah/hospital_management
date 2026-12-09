import test from 'node:test';
import assert from 'node:assert/strict';
import { isValidReportingId, toDhis2Csv } from './reporting.js';

test('DHIS2 reporting IDs accept safe identifiers and reject delimiters', () => {
  assert.equal(isValidReportingId('aB3_x-9'), true);
  assert.equal(isValidReportingId('identifier,with,commas'), false);
  assert.equal(isValidReportingId(''), false);
});

test('DHIS2 CSV uses the import columns and escapes quoted identifiers', () => {
  const csv = toDhis2Csv([{
    dataElement: 'data"element',
    period: '202612',
    orgUnit: 'facility-1',
    categoryOptionCombo: 'coc-123',
    value: 3
  }]);

  assert.equal(csv, 'dataElement,period,orgUnit,categoryOptionCombo,value\r\n"data""element","202612","facility-1","coc-123","3"');
});
