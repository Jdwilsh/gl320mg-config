const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

// Pull named top-level functions out of index.html's inline script so the real
// builder code runs against a fake form.
const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
function extract(name) {
  const start = html.indexOf(`function ${name}(`);
  assert.notEqual(start, -1, `${name} not found in index.html`);
  const lineEnd = html.indexOf('\n', start);
  if (html.slice(start, lineEnd).trimEnd().endsWith('}')) return html.slice(start, lineEnd); // one-liner
  const end = html.indexOf('\n}\n', start);
  return html.slice(start, end + 2);
}

function builders(fields) {
  const document = {
    getElementById: id => {
      if (!(id in fields)) return null;
      const value = fields[id];
      return typeof value === 'boolean'
        ? { type: 'checkbox', checked: value, value: 'on' }
        : { type: 'text', value: String(value) };
    },
  };
  const constants = ['RIM_MAPPED_BITS', 'EM_MAPPED_BITS', 'PDS_MAPPED_BITS'].map(name => {
    const match = html.match(new RegExp(`const ${name}\\s*=\\s*(0x[0-9A-F]+);`, 'i'));
    assert.ok(match, `${name} not found`);
    return `const ${name} = ${match[1]};`;
  }).join('\n');
  const source = constants + '\n' + ['v', 'chk', 'isChecked', 'extraBits', 'unmappedHex', 'buildGTCFG', 'buildGTPDS'].map(extract).join('\n');
  const context = { document, SN: 'FFFF' };
  vm.runInNewContext(`${source}\nthis.buildGTCFG = buildGTCFG; this.buildGTPDS = buildGTPDS;`, context);
  return context;
}

const RIM = ['rim_speed', 'rim_azimuth', 'rim_altitude', 'rim_cell', 'rim_sendtime', 'rim_devname'];
const EM = ['em_gtpna', 'em_gtpfa', 'em_gtepn', 'em_gtepf', 'em_gtbpl', 'em_gtbtc', 'em_gtstc',
  'em_gtstt', 'em_gtpdp', 'em_gtpnl', 'em_gtign', 'em_gtigl', 'em_gtpfl'];
const PDS = ['pds_geo', 'pds_reset', 'pds_lastpos', 'pds_devstate', 'pds_extpwr', 'pds_charging', 'pds_digin'];

function form(checked, extra = {}) {
  const fields = { pds_mode: '0', rim_extra_bits: '0', em_extra_bits: '0', pds_extra_bits: '0' };
  [...RIM, ...EM, ...PDS].forEach(id => { fields[id] = checked.includes(id); });
  return { ...fields, ...extra };
}

test('unticked bitmask boxes produce zero bits (chk() returns a truthy "0")', () => {
  const b = builders(form([]));
  const cfg = b.buildGTCFG('gl320m').split(',');
  assert.equal(cfg[7], '0000');
  assert.equal(cfg[10], '0000');
  assert.equal(b.buildGTPDS('gl320m'), 'AT+GTPDS=gl320m,0,000000,,,,,,,FFFF$');
});

test('bitmasks round-trip the official GL320M export values', () => {
  // Official 1.GL320M: GTCFG report items 001B, event mask 4A13 (bits 0x10 and
  // 0x200 have no checkbox), GTPDS mask 000048.
  const b = builders(form([
    'rim_speed', 'rim_azimuth', 'rim_cell', 'rim_sendtime',
    'em_gtpna', 'em_gtpfa', 'em_gtpnl', 'em_gtpfl',
    'pds_lastpos', 'pds_charging',
  ], { em_extra_bits: '210' }));
  const cfg = b.buildGTCFG('gl320m').split(',');
  assert.equal(cfg[7], '001B');
  assert.equal(b.buildGTPDS('gl320m'), 'AT+GTPDS=gl320m,0,000048,,,,,,,FFFF$');
  assert.equal(cfg[10], '4A13');
});

test('hidden extra-bit fields cannot switch on bits that have a checkbox', () => {
  const b = builders(form([], { rim_extra_bits: 'FFFF', em_extra_bits: 'FFFF', pds_extra_bits: 'FF' }));
  const cfg = b.buildGTCFG('gl320m').split(',');
  assert.equal(cfg[7], 'FFC0');
  assert.equal(cfg[10], '8210');
  assert.equal(b.buildGTPDS('gl320m'), 'AT+GTPDS=gl320m,0,000004,,,,,,,FFFF$');
});
