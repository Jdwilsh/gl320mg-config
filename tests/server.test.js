const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const testRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gl320mg-api-'));
process.env.TRACKER_DB_PATH = path.join(testRoot, 'tracker.db');
process.env.TRACKER_CONFIGS_DIR = path.join(testRoot, 'configs');
process.env.TRACKER_LOG_FILE = path.join(testRoot, 'missing-access.log');
process.env.TRACKER_AUTH_FILE = path.join(testRoot, 'missing-auth.json');
process.env.ONE_NCE_MGMT_AUTH_FILE = path.join(testRoot, 'missing-one-nce-mgmt-auth.json');
process.env.TRACKER_DEVICES_FILE = path.join(testRoot, 'missing-devices.json');
process.env.TRACKER_DEPLOYED_DIR = path.join(testRoot, 'missing-deployed');
process.env.TRACKER_TEMPLATES_DIR = path.join(testRoot, 'missing-templates');
process.env.DISABLE_LOG_WATCHER = '1';
process.env.ONE_NCE_BASIC_AUTH = Buffer.from('streamer:very-secret').toString('base64');

const { app } = require('../api/server');
const {
  normalizeRecord,
  canonicalImei,
  basicAuthMatches,
  basicAuthToken,
} = require('../api/oneNce');

function startServer() {
  return new Promise(resolve => {
    const server = app.listen(0, '127.0.0.1', () => resolve(server));
  });
}

test('login honeypot rejects a populated username without exposing the reason', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const address = server.address();
  const base = `http://127.0.0.1:${address.port}`;

  const trapped = await fetch(`${base}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': 'test-bot' },
    body: JSON.stringify({ username: 'admin', password: 'guess' }),
  });
  assert.equal(trapped.status, 401);
  assert.deepEqual(await trapped.json(), { error: 'Sign in failed' });

  const emptyHoneypot = await fetch(`${base}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: '', password: '' }),
  });
  assert.equal(emptyHoneypot.status, 200);
});

test('IMEI-SV values are converted back to the canonical 15-digit IMEI', () => {
  // FMM920 examples: the portal replaces the check digit with software version 03.
  assert.equal(canonicalImei('8682060840143703'), '868206084014376');
  assert.equal(canonicalImei('8608130709248503'), '860813070924852');
  assert.equal(canonicalImei('8682060840021703'), '868206084002173');

  // GL320MG examples: the same base IMEI is followed by software version 33.
  assert.equal(canonicalImei('8602010679010633'), '860201067901069');
  assert.equal(canonicalImei('8602010678962233'), '860201067896228');
  assert.equal(canonicalImei('8602010678951533'), '860201067895154');

  assert.equal(canonicalImei('860201067899156'), '860201067899156');
});

test('1NCE Basic Auth accepts the portal value with or without an accidental prefix', () => {
  const token = Buffer.from('streamer:very-secret').toString('base64');
  const expected = `Basic ${token}`;

  assert.equal(basicAuthToken(token), token);
  assert.equal(basicAuthToken(`Basic ${token}`), token);
  assert.equal(basicAuthToken(`Basic Basic ${token}`), token);
  assert.equal(basicAuthMatches(token, expected), true);
  assert.equal(basicAuthMatches(`Basic ${token}`, expected), true);
  assert.equal(basicAuthMatches(`Basic Basic ${token}`, expected), true);
  assert.equal(basicAuthMatches('Basic wrong-token', expected), false);
});

test('1NCE normalizer understands Platform 2.0 flat usage and event fields', () => {
  const usage = normalizeRecord({
    id: 9001,
    ingestion_timestamp: '2026-07-23T17:00:00Z',
    start_timestamp: '2026-07-23T16:45:00Z',
    end_timestamp: '2026-07-23T17:00:00Z',
    endpoint_imei: '860201067896228',
    endpoint_ip_address: '10.2.3.4',
    operator_id: 81,
    operator_country_id: 44,
    operator_mnc: '20',
    traffic_type_id: 5,
    rat_type: 9,
    volume_total: 2.5,
    volume_tx: 0.5,
    volume_rx: 2,
    cost: 0,
  });
  assert.equal(usage.recordKind, 'usage');
  assert.equal(usage.trafficType, 'Data');
  assert.equal(usage.ratType, 'LTE-M');
  assert.equal(usage.operatorName, 'Operator #81');
  assert.equal(usage.countryName, 'Country #44');
  assert.equal(usage.volumeTotal, 2.5);
  assert.equal(usage.currencyCode, 'EUR');

  const event = normalizeRecord({
    id: 9002,
    timestamp: '2026-07-23T17:01:00Z',
    endpoint_imei: '860201067896228',
    event_type_id: 3,
    event_severity_id: 2,
    detail_pdp_context_apn: 'iot.1nce.net',
    detail_pdp_context_rat_type: 8,
    detail_volume_total: 1.25,
  });
  assert.equal(event.recordKind, 'event');
  assert.equal(event.eventType, 'Create PDP Context');
  assert.equal(event.eventSeverity, 'Critical');
  assert.equal(event.apn, 'iot.1nce.net');
  assert.equal(event.ratType, 'NB-IoT');
  assert.equal(event.volumeTotal, 1.25);
});

test('1NCE normalizer understands nested Data Streamer event records', () => {
  const event = normalizeRecord({
    alert: false,
    description: 'New PDP Context successfully activated with SGSN CP=149.254.208.113, DP=149.254.208.116.',
    detail: {
      country: {
        country_code: '44',
        id: 205,
        iso_code: 'gb',
        mcc: '234',
        name: 'United Kingdom',
      },
      id: 10,
      name: 'EE',
      pdp_context: {
        apn: 'sensor.net',
        ci: 7342,
        imeisv: '8602010679010633',
        imsi: '901405180005433',
        ipcan_session_id: '8ec7b8d0-bf49-4d56-ad59-3b4e0fa59795',
        lac: 2639,
        mcc: '234',
        mnc: '30',
        rac: 255,
        rat_type: 2,
        ue_ip_address: '10.0.0.1',
      },
    },
    endpoint: {
      id: 100033927,
      imei: '8602010679010633',
      ip_address: '10.0.0.1',
      name: '8988228066680005433',
    },
    event_severity: { description: 'INFO', id: 0 },
    event_source: { description: 'Network', id: 0 },
    event_type: { description: 'Create PDP Context', id: 3 },
    id: 357945502,
    imsi: { id: 100034892, imsi: '901405180005433' },
    sim: {
      iccid: '8988228066680005433',
      id: 10034892,
      msisdn: '882285110127502',
    },
    timestamp: '2026-07-23T21:25:40.301Z',
  });

  assert.equal(event.recordKind, 'event');
  assert.equal(event.sourceRecordId, '357945502');
  assert.equal(event.imei, '860201067901069');
  assert.equal(event.imsi, '901405180005433');
  assert.equal(event.iccid, '8988228066680005433');
  assert.equal(event.eventType, 'Create PDP Context');
  assert.equal(event.eventSeverity, 'INFO');
  assert.equal(event.operatorName, 'EE');
  assert.equal(event.operatorMnc, '30');
  assert.equal(event.countryName, 'United Kingdom');
  assert.equal(event.countryMcc, '234');
  assert.equal(event.endpointIp, '10.0.0.1');
  assert.equal(event.apn, 'sensor.net');
  assert.equal(event.ratType, '2G');
});

test('SIM activity returns numeric zero totals before the first delivery', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const address = server.address();
  const response = await fetch(`http://127.0.0.1:${address.port}/sim-activity`);
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.receiver.callbackUrl, 'https://1nce.jdwilsh.com/api/1nce/data-streamer');
  assert.deepEqual(body.summary, {
    totalRecords: 0,
    simsSeen: 0,
    records24h: 0,
    volume24h: 0,
    alerts24h: 0,
    lastReceivedAt: null,
  });
});

test('queueing keeps pending state separate and writes a full IMEI config', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const address = server.address();
  const base = `http://127.0.0.1:${address.port}`;
  const imei = '860201067896228';
  const content = 'AT+GTSRI=gl320m,3,,1,example.test,5004,,,,,0001$\n';
  const state = { 'AT+GTSRI[0]': content.trim() };

  const registered = await fetch(`${base}/devices`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ imei, name: 'GL320MG test', deviceType: 'GL320MG' }),
  });
  assert.equal(registered.status, 200);

  const queued = await fetch(`${base}/deployment/${imei}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ content, state }),
  });
  assert.equal(queued.status, 200);
  assert.deepEqual(await queued.json(), {
    ok: true,
    filename: `${imei}.ini`,
    status: 'queued',
  });

  const lifecycle = await fetch(`${base}/deployment/${imei}`);
  assert.equal(lifecycle.status, 200);
  const lifecycleBody = await lifecycle.json();
  assert.equal(lifecycleBody.confirmed, null);
  assert.equal(lifecycleBody.pending.filename, `${imei}.ini`);
  assert.deepEqual(lifecycleBody.pending.state, state);
  assert.equal(lifecycleBody.pending.status, 'queued');
  assert.match(lifecycleBody.pending.queuedAt, /^\d{4}-\d{2}-\d{2}T/);
  assert.equal(lifecycleBody.pending.downloadedAt, null);

  assert.equal(
    fs.readFileSync(path.join(testRoot, 'configs', `${imei}.ini`), 'utf8'),
    content.replace(/\n/g, '\r\n')
  );
});

test('config listing exposes queued files to the workspace', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const address = server.address();
  const response = await fetch(`http://127.0.0.1:${address.port}/configs`);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), ['860201067896228.ini']);
});

test('deleting a queued config also cancels its pending deployment', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const address = server.address();
  const base = `http://127.0.0.1:${address.port}`;
  const imei = '860201067896228';

  const removed = await fetch(`${base}/config/${imei}.ini`, { method: 'DELETE' });
  assert.equal(removed.status, 200);
  assert.deepEqual(await removed.json(), { ok: true, filename: `${imei}.ini` });
  assert.equal(fs.existsSync(path.join(testRoot, 'configs', `${imei}.ini`)), false);

  const lifecycle = await fetch(`${base}/deployment/${imei}`);
  assert.equal(lifecycle.status, 200);
  assert.equal((await lifecycle.json()).pending, null);
});

test('monitoring-only devices keep names but cannot receive GL320MG configs', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const address = server.address();
  const base = `http://127.0.0.1:${address.port}`;
  const imei = '350612345678901';

  const registered = await fetch(`${base}/devices`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ imei, name: 'FMM920 Van 4', deviceType: 'FMM920' }),
  });
  assert.equal(registered.status, 200);

  const names = await (await fetch(`${base}/devices`)).json();
  assert.equal(names[imei], 'FMM920 Van 4');

  const details = await (await fetch(`${base}/device-details`)).json();
  const fmm = details.find(device => device.imei === imei);
  assert.deepEqual(fmm, {
    imei,
    name: 'FMM920 Van 4',
    deviceType: 'FMM920',
    configEnabled: false,
  });

  const deployment = await fetch(`${base}/deployment/${imei}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ content: 'AT+GTCFG=gl320m,1$', state: { GTCFG: 'test' } }),
  });
  assert.equal(deployment.status, 409);
  assert.match((await deployment.json()).error, /not enabled/);
  assert.equal(fs.existsSync(path.join(testRoot, 'configs', `${imei}.ini`)), false);

  const draft = await fetch(`${base}/config/${imei}.ini`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ content: 'AT+GTCFG=gl320m,1$' }),
  });
  assert.equal(draft.status, 409);
});

test('tracker activity includes registered GL320MG devices before their first request', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const address = server.address();
  const base = `http://127.0.0.1:${address.port}`;
  const imei = '860201067895410';

  const registered = await fetch(`${base}/devices`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ imei, name: 'TRK06', deviceType: 'GL320MG' }),
  });
  assert.equal(registered.status, 200);

  const trackers = await (await fetch(`${base}/trackers`)).json();
  const tracker = trackers.find(item => item.imei === imei);
  assert.ok(tracker);
  assert.equal(tracker.name, 'TRK06');
  assert.equal(tracker.lastSeen, null);
  assert.equal(tracker.lastConfig, null);
  assert.equal(tracker.lastStatus, null);
  assert.deepEqual(tracker.history, []);
});

test('1NCE receiver authenticates bulk records, deduplicates retries, and joins device names', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const address = server.address();
  const base = `http://127.0.0.1:${address.port}`;
  const receiver = `${base}/1nce/data-streamer`;
  const authorization = `Basic ${process.env.ONE_NCE_BASIC_AUTH}`;

  const unauthorized = await fetch(receiver, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '[]',
  });
  assert.equal(unauthorized.status, 401);

  const invalidShape = await fetch(receiver, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization },
    body: JSON.stringify([42]),
  });
  assert.equal(invalidShape.status, 400);

  const usage = {
    id: 'usage-1001',
    start_timestamp: '2026-07-23T10:00:00Z',
    end_timestamp: '2026-07-23T10:15:00Z',
    cost: 0.0042,
    currency: { code: 'EUR', symbol: '€' },
    volume: { total: 1536, tx: 512, rx: 1024 },
    imsi: '901405101234567',
    sim: {
      iccid: '8988280666000000001',
      msisdn: '882350123456789',
    },
    traffic_type: { id: 5, description: 'Data' },
    operator: {
      id: 42,
      mnc: '10',
      name: 'Example Mobile',
      country: { mcc: '234', name: 'United Kingdom' },
    },
    endpoint: {
      id: 99,
      imei: '8602010678962233',
      ip_address: '10.1.2.3',
      name: 'Tracker endpoint',
      tags: ['gl320mg'],
    },
  };
  const event = {
    id: 'event-2001',
    timestamp: '2026-07-23T10:16:00Z',
    description: 'Create PDP Context',
    alert: true,
    event_source: { id: 1, description: 'Network' },
    event_severity: { id: 1, description: 'Info' },
    event_type: { id: 77, description: 'Create PDP Context' },
    imsi: { id: 5, imsi: '901405101234567' },
    sim: { id: 10, iccid: '8988280666000000001', msisdn: '882350123456789' },
    endpoint: { id: 99, imei: '8602010678962233', ip_address: '10.1.2.3' },
    detail: {
      pdp_context: {
        apn: 'iot.1nce.net',
        rat_type: 'LTE-M',
        ue_ip_address: '10.1.2.3',
        mcc: '234',
        mnc: '10',
      },
    },
  };

  const accepted = await fetch(receiver, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization },
    body: JSON.stringify([usage, event]),
  });
  assert.equal(accepted.status, 200);
  assert.deepEqual(await accepted.json(), {
    ok: true,
    received: 2,
    inserted: 2,
    duplicates: 0,
  });

  const retried = await fetch(receiver, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization },
    body: JSON.stringify([usage, event]),
  });
  assert.equal(retried.status, 200);
  assert.deepEqual(await retried.json(), {
    ok: true,
    received: 2,
    inserted: 0,
    duplicates: 2,
  });

  const named = await fetch(`${base}/devices`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ imei: '860201067896228', name: 'Medical Bag 12' }),
  });
  assert.equal(named.status, 200);

  const activity = await fetch(`${base}/sim-activity`);
  assert.equal(activity.status, 200);
  const body = await activity.json();
  assert.equal(body.summary.totalRecords, 2);
  assert.equal(body.summary.simsSeen, 1);
  assert.equal(body.summary.alerts24h, 1);
  assert.equal(body.receiver.configured, true);
  assert.equal(body.records.length, 2);
  assert.equal(body.records[0].recordKind, 'event');
  assert.equal(body.records[0].deviceName, 'Medical Bag 12');
  assert.equal(body.records[0].deviceType, 'GL320MG');
  assert.equal(body.records[0].apn, 'iot.1nce.net');
  assert.equal(body.records[0].ratType, 'LTE-M');
  assert.equal(body.records[0].volumeTotal, null);
  assert.equal(body.records[0].cost, null);
  assert.equal(body.records[1].recordKind, 'usage');
  assert.equal(body.records[1].volumeTotal, 1536);
  assert.equal(body.records[1].operatorName, 'Example Mobile');

  const detail = await fetch(`${base}/sim-activity/${body.records[1].id}`);
  assert.equal(detail.status, 200);
  const detailBody = await detail.json();
  assert.deepEqual(detailBody.raw.endpoint.tags, ['gl320mg']);
});

test('1NCE receiver stores MO SMS and MT delivery reports and resolves ICCID to IMEI', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const address = server.address();
  const base = `http://127.0.0.1:${address.port}`;
  const receiver = `${base}/1nce/data-streamer`;
  const authorization = `Basic ${process.env.ONE_NCE_BASIC_AUTH}`;
  const imei = '860201067896228';
  const iccid = '8988280666000000001';

  await fetch(`${base}/devices`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ imei, name: 'Medical Bag 12' }),
  });
  const mobileOriginated = {
    id: 6202,
    payload: 'Tracker status OK',
    submit_date: '2026-07-23 16:31:51',
    destination_address: '12345',
    source_address: '882350123456789',
    dcs: 0,
    endpoint: { id: 1234567, name: iccid },
    organisation: { id: 1234 },
    multi_part_info: { partno: 1, total: 1, identifier: 6202 },
    pid: 0,
  };
  const moResponse = await fetch(receiver, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization },
    body: JSON.stringify(mobileOriginated),
  });
  assert.equal(moResponse.status, 200);
  assert.equal((await moResponse.json()).inserted, 1);

  const deliveryReport = {
    id: 2819195,
    final_date: '2026-07-23 16:32:38',
    submit_date: '2026-07-23 16:32:34',
    organisation: { id: 1234 },
    endpoint: { name: iccid, id: 1234567 },
    status: { id: 4, status: 'DELIVERED' },
  };
  const mtResponse = await fetch(receiver, {
    method: 'PATCH',
    headers: { 'content-type': 'application/json', authorization },
    body: JSON.stringify(deliveryReport),
  });
  assert.equal(mtResponse.status, 200);
  assert.equal((await mtResponse.json()).inserted, 1);

  // The SMS forwarder only identifies endpoint.name as the ICCID. A later
  // usage/event record carrying both ICCID and IMEI must backfill the join.
  await fetch(receiver, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization },
    body: JSON.stringify([{
      id: 'sms-link-record',
      end_timestamp: '2026-07-23T16:33:00Z',
      volume: { total: 1, tx: 1, rx: 0 },
      traffic_type: { id: 5, description: 'Data' },
      sim: { iccid },
      endpoint: { imei },
    }]),
  });

  const activity = await fetch(`${base}/sim-activity?kind=sms_mt`);
  assert.equal(activity.status, 200);
  const body = await activity.json();
  assert.equal(body.records.length, 1);
  assert.equal(body.records[0].recordKind, 'sms_mt');
  assert.equal(body.records[0].smsStatus, 'DELIVERED');
  assert.equal(body.records[0].iccid, iccid);
  assert.equal(body.records[0].imei, imei);
  assert.equal(body.records[0].deviceName, 'Medical Bag 12');

  const moActivity = await fetch(`${base}/sim-activity?kind=sms_mo`);
  const moBody = await moActivity.json();
  assert.equal(moBody.records[0].smsPayload, 'Tracker status OK');
  assert.equal(moBody.records[0].smsPartNumber, 1);
  assert.equal(moBody.records[0].smsTotalParts, 1);
});

test('send-command returns 503 when the 1NCE Management API is not configured', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const res = await fetch(`${base}/send-command`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ iccids: ['8988000000000000001'], payload: 'AT+GTRTO=gl320m,1,,,,,,0001$' }),
  });
  assert.equal(res.status, 503);
});

test('command presets: only valid @Track commands are stored, and CRUD works', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;

  // reject a non-AT payload
  const bad = await fetch(`${base}/command-presets`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ name: 'evil', payload: 'rm -rf /' }),
  });
  assert.equal(bad.status, 400);

  // accept a valid one
  const good = await fetch(`${base}/command-presets`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ name: 'Report now', payload: 'AT+GTRTO=gl320m,1,,,,,,0001$' }),
  });
  assert.equal(good.status, 200);

  const list = await (await fetch(`${base}/command-presets`)).json();
  assert.equal(list.length, 1);
  assert.equal(list[0].name, 'Report now');
  assert.equal(list[0].payload, 'AT+GTRTO=gl320m,1,,,,,,0001$');

  const del = await fetch(`${base}/command-presets/Report%20now`, { method: 'DELETE' });
  assert.equal(del.status, 200);
  const empty = await (await fetch(`${base}/command-presets`)).json();
  assert.equal(empty.length, 0);
});

test('command-log reports configured=false and an empty list initially', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const body = await (await fetch(`${base}/command-log`)).json();
  assert.equal(body.configured, false);
  assert.ok(Array.isArray(body.commands));
});

test('config-sets: assigning members immediately queues per-imei .ini files', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (p, body) => fetch(`${base}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

  // two GL320MG devices
  const a = '860201067000001', b = '860201067000002';
  await post('/devices', { imei: a, name: 'TRK-A', deviceType: 'GL320MG' });
  await post('/devices', { imei: b, name: 'TRK-B', deviceType: 'GL320MG' });

  // create a named config
  const created = await (await post('/config-sets', { name: 'Config A', state: { foo: 1 } })).json();
  assert.ok(created.id);

  // duplicate-name rejected
  assert.equal((await post('/config-sets', { name: 'Config A' })).status, 409);

  // Assignment cannot create a dangerous defaults-only or incomplete deployment.
  assert.equal((await post(`/config-sets/${created.id}/members`, { imeis: [a, b] })).status, 400);

  // Assignment and OTA queueing are one atomic user action.
  const assigned = await (await post(`/config-sets/${created.id}/members`, {
    imeis: [a, b], content: 'AT+GTQSS=gl320m,,,,1,,,,,,,,,,,,FFFF$', state: { foo: 1 },
  })).json();
  assert.equal(assigned.assigned, 2);
  assert.equal(assigned.queued, 2);
  assert.equal(fs.existsSync(path.join(testRoot, 'configs', `${a}.ini`)), true);
  assert.equal(fs.existsSync(path.join(testRoot, 'configs', `${b}.ini`)), true);

  const pend = await (await fetch(`${base}/deployment/${a}`)).json();
  assert.equal(pend.pending.status, 'queued');
  assert.equal(pend.pending.filename, `${a}.ini`);

  // config detail shows 2 members
  const detailResponse = await fetch(`${base}/config-sets/${created.id}`);
  assert.equal(detailResponse.headers.get('cache-control'), 'no-store');
  const detail = await detailResponse.json();
  assert.equal(detail.members.length, 2);

  // The explicit update action still replaces the waiting files for all members.
  const deployed = await (await post(`/config-sets/${created.id}/deploy`, {
    content: 'AT+GTQSS=gl320m,,,,0,,,,,,,,,,,,FFFF$', state: { foo: 2 },
  })).json();
  assert.equal(deployed.queued, 2);
  assert.match(fs.readFileSync(path.join(testRoot, 'configs', `${a}.ini`), 'utf8'), /,0,/);

  // Removing an assignment also removes a still-waiting OTA file.
  assert.equal((await fetch(`${base}/config-sets/${created.id}/members/${a}`, { method: 'DELETE' })).status, 200);
  assert.equal(fs.existsSync(path.join(testRoot, 'configs', `${a}.ini`)), false);
  assert.equal((await (await fetch(`${base}/deployment/${a}`)).json()).pending, null);
});

test('config-sets: a tracker belongs to at most one config, and delete unassigns', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (p, body) => fetch(`${base}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

  const imei = '860201067000003';
  await post('/devices', { imei, name: 'TRK-C', deviceType: 'GL320MG' });
  const c1 = await (await post('/config-sets', { name: 'One' })).json();
  const c2 = await (await post('/config-sets', { name: 'Two' })).json();

  const deployable = { imeis: [imei], content: 'AT+GTQSS=gl320m,,,,1,,,,,,,,,,,,FFFF$', state: {} };
  await post(`/config-sets/${c1.id}/members`, deployable);
  await post(`/config-sets/${c2.id}/members`, deployable); // reassign and replace waiting config

  // now only c2 has it
  assert.equal((await (await fetch(`${base}/config-sets/${c1.id}`)).json()).members.length, 0);
  assert.equal((await (await fetch(`${base}/config-sets/${c2.id}`)).json()).members.length, 1);

  // deleting c2 cascades the membership away (device itself untouched)
  await fetch(`${base}/config-sets/${c2.id}`, { method: 'DELETE' });
  const unassigned = await (await fetch(`${base}/config-sets-unassigned`)).json();
  assert.ok(unassigned.some(d => d.imei === imei));
});

test('config-sets: deploy refuses a config with no eligible trackers', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (p, body) => fetch(`${base}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const empty = await (await post('/config-sets', { name: 'Empty' })).json();
  const res = await post(`/config-sets/${empty.id}/deploy`, { content: 'AT+GTX=1$', state: {} });
  assert.equal(res.status, 409);
});

test('trackers report their assigned config and sync state', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (p, body) => fetch(`${base}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

  const imei = '860201067000010';
  await post('/devices', { imei, name: 'Drift Test', deviceType: 'GL320MG' });

  // Unassigned tracker → assignedConfig null, configSync null
  let list = await (await fetch(`${base}/trackers`)).json();
  let row = list.find(t => t.imei === imei);
  assert.equal(row.assignedConfig, null);
  assert.equal(row.configSync, null);

  // Assignment itself queues the complete file → "pending" immediately.
  const cfg = await (await post('/config-sets', { name: 'Drift Cfg' })).json();
  await post(`/config-sets/${cfg.id}/members`, {
    imeis: [imei], content: 'AT+GTQSS=gl320m,,,,1,,,,,,,,,,,,FFFF$', state: {},
  });
  list = await (await fetch(`${base}/trackers`)).json();
  row = list.find(t => t.imei === imei);
  assert.equal(row.assignedConfig, 'Drift Cfg');
  assert.equal(row.configSync, 'pending');
});

// ── Network-field and ownership safeguards ───────────────────────────────────
const bsiLine = (net, lte) => `AT+GTBSI=gl320m,sensor.net,,,,,,${net},${lte},0,0,0,0,0,,FFFF$`;
const qssLine = 'AT+GTQSS=gl320m,,,,1,,,,,,,,,,,,FFFF$';

test('config-sets: the GTBSI line written must match the saved Network Mode and LTE Mode', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (p, body) => fetch(`${base}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

  const imei = '860201067000020';
  await post('/devices', { imei, name: 'BSI Guard', deviceType: 'GL320MG' });
  const cfg = await (await post('/config-sets', { name: 'BSI Guard Cfg' })).json();
  const file = path.join(testRoot, 'configs', `${imei}.ini`);

  // Saved state says Auto (0) but the file says GSM first (3): refused, nothing written.
  const mismatch = await post(`/config-sets/${cfg.id}/members`, {
    imeis: [imei], content: `${bsiLine(3, 2)}\n${qssLine}\n`,
    state: { bsi_net_mode: '0', bsi_lte_mode: '2' },
  });
  assert.equal(mismatch.status, 400);
  assert.match((await mismatch.json()).error, /Network Mode mismatch/);
  assert.equal(fs.existsSync(file), false);
  assert.equal((await (await fetch(`${base}/config-sets/${cfg.id}`)).json()).members.length, 0);

  // LTE Mode is checked separately from Network Mode.
  const lteMismatch = await post(`/config-sets/${cfg.id}/members`, {
    imeis: [imei], content: `${bsiLine(0, 1)}\n${qssLine}\n`,
    state: { bsi_net_mode: '0', bsi_lte_mode: '2' },
  });
  assert.equal(lteMismatch.status, 400);
  assert.match((await lteMismatch.json()).error, /LTE Mode mismatch/);

  // Two GTBSI lines are ambiguous and refused.
  const duplicate = await post(`/config-sets/${cfg.id}/members`, {
    imeis: [imei], content: `${bsiLine(0, 2)}\n${bsiLine(3, 2)}\n`,
    state: { bsi_net_mode: '0', bsi_lte_mode: '2' },
  });
  assert.equal(duplicate.status, 400);

  // Network fields in the state but no GTBSI line: refused.
  const missing = await post(`/config-sets/${cfg.id}/members`, {
    imeis: [imei], content: `${qssLine}\n`, state: { bsi_net_mode: '0' },
  });
  assert.equal(missing.status, 400);

  // Matching state and file: assigned, queued, CRLF, and the file says Auto.
  const ok = await post(`/config-sets/${cfg.id}/members`, {
    imeis: [imei], content: `${bsiLine(0, 2)}\n${qssLine}\n`,
    state: { bsi_net_mode: '0', bsi_lte_mode: '2' },
  });
  assert.equal(ok.status, 200);
  const written = fs.readFileSync(file, 'utf8');
  assert.equal(written, `${bsiLine(0, 2)}\r\n${qssLine}\r\n`);

  // "Queue update for all" is held to the same rule and leaves the waiting file alone.
  const badDeploy = await post(`/config-sets/${cfg.id}/deploy`, {
    content: `${bsiLine(3, 2)}\n${qssLine}\n`, state: { bsi_net_mode: '0', bsi_lte_mode: '2' },
  });
  assert.equal(badDeploy.status, 400);
  assert.equal(fs.readFileSync(file, 'utf8'), written);
  const savedState = (await (await fetch(`${base}/config-sets/${cfg.id}`)).json()).state;
  assert.equal(savedState.bsi_net_mode, '0');

  const goodDeploy = await post(`/config-sets/${cfg.id}/deploy`, {
    content: `${bsiLine(3, 2)}\n${qssLine}\n`, state: { bsi_net_mode: '3', bsi_lte_mode: '2' },
  });
  assert.equal(goodDeploy.status, 200);
  assert.match(fs.readFileSync(file, 'utf8'), /^AT\+GTBSI=gl320m,sensor\.net,,,,,,3,2,/);
  const pending = (await (await fetch(`${base}/deployment/${imei}`)).json()).pending;
  assert.equal(pending.state.bsi_net_mode, '3');
});

test('legacy per-tracker routes cannot queue over a named-config tracker', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (p, body) => fetch(`${base}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

  const member = '860201067000021';
  const loose = '860201067000022';
  await post('/devices', { imei: member, name: 'Member', deviceType: 'GL320MG' });
  await post('/devices', { imei: loose, name: 'Loose', deviceType: 'GL320MG' });
  const cfg = await (await post('/config-sets', { name: 'Owner Cfg' })).json();
  const groupFile = `${bsiLine(3, 2)}\n${qssLine}\n`;
  await post(`/config-sets/${cfg.id}/members`, {
    imeis: [member], content: groupFile, state: { bsi_net_mode: '3', bsi_lte_mode: '2' },
  });
  const memberFile = path.join(testRoot, 'configs', `${member}.ini`);
  const before = fs.readFileSync(memberFile, 'utf8');

  const legacyQueue = await post(`/deployment/${member}`, { content: `${bsiLine(0, 2)}\n`, state: {} });
  assert.equal(legacyQueue.status, 409);
  assert.match((await legacyQueue.json()).error, /Owner Cfg/);
  const rawWrite = await post(`/config/${member}.ini`, { content: `${bsiLine(0, 2)}\n` });
  assert.equal(rawWrite.status, 409);
  assert.equal(fs.readFileSync(memberFile, 'utf8'), before);
  assert.equal((await (await fetch(`${base}/deployment/${member}`)).json()).pending.state.bsi_net_mode, '3');

  // Unassigned trackers keep the legacy route.
  assert.equal((await post(`/deployment/${loose}`, { content: `${bsiLine(0, 2)}\n`, state: {} })).status, 200);
});

test('saving a named config without a state object is refused', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (p, body) => fetch(`${base}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const cfg = await (await post('/config-sets', { name: 'Keep State', state: { bsi_net_mode: '3' } })).json();
  const put = body => fetch(`${base}/config-sets/${cfg.id}`, { method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  assert.equal((await put({ sourceText: 'x' })).status, 400);
  assert.equal((await put({ state: [] })).status, 400);
  assert.equal((await (await fetch(`${base}/config-sets/${cfg.id}`)).json()).state.bsi_net_mode, '3');
});

test('viewing tracker activity never deletes a queued file (only complete logged downloads do)', async t => {
  const server = await startServer();
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (p, body) => fetch(`${base}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const { db } = require('../api/db');

  const imei = '860201067000023';
  await post('/devices', { imei, name: 'Partial', deviceType: 'GL320MG' });
  assert.equal((await post(`/deployment/${imei}`, { content: `${bsiLine(3, 2)}\n${qssLine}\n`, state: {} })).status, 200);
  const file = path.join(testRoot, 'configs', `${imei}.ini`);

  // A 206 for this file after it was queued: could be a dropped partial transfer.
  db.prepare('INSERT INTO tracker_events (imei, timestamp, ip, config, status) VALUES (?, ?, ?, ?, ?)')
    .run(imei, new Date(Date.now() + 60_000).toISOString().replace(/\.\d+Z$/, 'Z'), '203.0.113.9', `${imei}.ini`, 206);

  const list = await (await fetch(`${base}/trackers`)).json();
  const row = list.find(item => item.imei === imei);
  assert.equal(row.lastStatus, 206);
  assert.equal(row.configPending, true);
  assert.equal(row.deploymentStatus, 'queued');
  assert.equal(fs.existsSync(file), true);
});
