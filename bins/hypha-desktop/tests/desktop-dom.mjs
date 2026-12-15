import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

const dependencies = process.env.HYPHA_DOM_DEPENDENCIES;
const require = createRequire(`${dependencies}/package.json`);
const { Window } = await import(pathToFileURL(require.resolve('happy-dom')));
const ui = new URL('../ui/', import.meta.url);
const pause = (ms = 80) => new Promise(resolve => setTimeout(resolve, ms));

function load(page, handle) {
  const win = new Window({ url: `https://desktop.invalid/${page}`, settings: { disableJavaScriptFileLoading: true, disableCSSFileLoading: true } });
  win.document.write(fs.readFileSync(new URL(`${page}.html`, ui), 'utf8').replace(/<script[^>]+><\/script>/g, ''));
  win.ipc = { postMessage(body) {
    const { id, action, ...fields } = JSON.parse(body);
    queueMicrotask(async () => {
      try { win.hyphaReceive('result', { id, value: await handle(action, fields, win) }); }
      catch (error) { win.hyphaReceive('result', { id, error: error.message }); }
    });
  } };
  win.eval(fs.readFileSync(new URL('bridge.js', ui), 'utf8') + '\n' + fs.readFileSync(new URL(`${page}.js`, ui), 'utf8'));
  return [win, id => win.document.getElementById(id)];
}

const saved = { self_name: 'qa', self_ip: '100.64.0.2', dns_domain: 'example', readiness: { tunnel_ready: true, dns_addr: '127.0.0.1:15353' } };
let attempts = 0;
let [win, get] = load('setup', async (action, fields, win) => {
  if (action === 'ready') return { switching: true, has_config: true, has_pending: false, recovery_needed: false };
  if (action === 'preview') return { network: 'new', name: 'qa', ip: '100.64.0.2' };
  assert.equal(action, 'setup');
  if (++attempts === 1) {
    assert.equal(fields.input, 'mock-signed-token');
    win.hyphaReceive('progress', 1);
    win.hyphaReceive('activation', { has_pending: true, recovery_needed: false });
    throw new Error('用户取消授权');
  }
  assert.equal(fields.use_saved, true);
  assert.equal(fields.input, null);
  assert.equal(fields.config_toml, null);
  return saved;
});
await pause();
get('token').value = 'mock-signed-token';
get('token').dispatchEvent(new win.Event('input'));
await pause(220);
get('join-form').dispatchEvent(new win.Event('submit', { cancelable: true }));
await pause();
assert.match(get('setup-error').textContent, /取消授权/);
assert.equal(get('token').value, '');
get('retry').click();
await pause();
assert.equal(get('done-title').textContent, '连接就绪');
assert.equal(attempts, 2);
await win.happyDOM.close();

let recoveries = 0;
[win, get] = load('setup', async (action, fields, win) => {
  if (action === 'ready') return { switching: false, has_config: true, has_pending: true, recovery_needed: true };
  if (action === 'recover') {
    recoveries++;
    win.hyphaReceive('activation', { has_pending: true, recovery_needed: false });
    throw new Error('已恢复中断前的状态，新身份仍待启用');
  }
  assert.equal(action, 'setup');
  assert.equal(fields.use_saved, true);
  assert.equal(fields.input, null);
  return saved;
});
await pause();
assert.equal(get('use-saved').textContent, '恢复上次切换');
get('use-saved').click();
await pause();
assert.match(get('setup-error').textContent, /新身份仍待启用/);
get('retry').click();
await pause();
assert.equal(recoveries, 1);
assert.equal(get('done-title').textContent, '连接就绪');
await win.happyDOM.close();
console.log('Setup DOM passed: cancelled authorization, saved identity retry, restart recovery, repeated enable without token');

for (const source of ['invite', 'offline']) {
  let setups = 0;
  [win, get] = load('setup', (action, fields) => {
    if (action === 'ready') return { switching: false, has_config: true, has_pending: true, pending_error: '证书已过期', recovery_needed: true };
    if (action === 'preview') return { network: 'new', name: 'qa', ip: '100.64.0.2' };
    assert.equal(action, 'setup');
    assert.equal(fields.use_saved, false);
    assert.equal(fields.input, source === 'invite' ? 'replacement-token' : null);
    assert.equal(fields.config_toml, source === 'offline' ? 'offline-identity' : null);
    setups++;
    return saved;
  });
  await pause();
  assert.equal(get('discard-pending').hidden, true);
  if (source === 'invite') {
    get('token').value = 'replacement-token';
    get('token').dispatchEvent(new win.Event('input'));
    await pause(220);
  } else {
    Object.defineProperty(get('import-config'), 'files', { value: [new win.File(['offline-identity'], 'node.toml')] });
    get('import-config').dispatchEvent(new win.Event('change'));
    await pause();
  }
  assert.equal(get('join').disabled, true);
  win.hyphaReceive('activation', { has_pending: true, pending_error: '证书已过期', recovery_needed: false });
  assert.equal(get('use-saved').hidden, true);
  assert.equal(get('discard-pending').hidden, false);
  assert.match(get('pending-status').textContent, /证书已过期/);
  assert.equal(get('join').disabled, false);
  assert.match(get('join').textContent, /替换身份/);
  get('join-form').dispatchEvent(new win.Event('submit', { cancelable: true }));
  await pause();
  assert.equal(get('done-title').textContent, '连接就绪');
  assert.equal(setups, 1);
  await win.happyDOM.close();
}

[win, get] = load('setup', action => {
  if (action === 'ready') return { switching: true, has_config: true, has_pending: true, recovery_needed: false };
  assert.equal(action, 'discard_pending');
  return { has_pending: false, recovery_needed: false };
});
await pause();
get('discard-pending').click();
await pause();
assert.equal(get('discard-pending').hidden, true);
assert.equal(get('pending-status').hidden, true);
await win.happyDOM.close();
console.log('Setup DOM passed: expired identity replacement via invitation or offline identity, discard, recovery guard');

const tunnelOnly = 'Accept Routes: 仅处理已进入 TUN 的流量，平台未自动安装系统路由';
let changes = 0;
const state = { has_config: true, status: { network_name: 'mesh', self_name: 'qa', self_ip: '100.64.0.2', dns_domain: 'example', advertised_routes: [], peers: [] } };
const publish = (win, detail = null) => win.hyphaReceive('state', { state, preferences: {}, busy: false, autostart: false, accept_routes_description: detail });
[win, get] = load('main', (action, fields, win) => {
  if (action === 'ready') { publish(win); return null; }
  assert.equal(action, 'accept_routes');
  assert.equal(fields.enabled, true);
  state.status.accept_routes = true;
  publish(win, ++changes === 1 ? null : tunnelOnly);
  return tunnelOnly;
});
await pause();
get('accept').checked = true;
get('accept').dispatchEvent(new win.Event('change'));
await pause();
assert.equal(get('accept-mode').hidden, true);
assert.equal(get('notice').textContent, tunnelOnly);
get('accept').dispatchEvent(new win.Event('change'));
await pause();
assert.equal(get('accept-mode').textContent, tunnelOnly);
await pause(3100);
assert.equal(get('notice').hidden, true);
assert.equal(get('accept-mode').textContent, tunnelOnly);
await win.happyDOM.close();
console.log('Main DOM passed: legacy Accept Routes receipt and persistent platform scope on newer daemon');

const peer = { name: 'mac', virtual_ip: '100.64.0.3', direct_addr: null, path: [], rtt_ms: null };
state.status.peers = [peer];
[win, get] = load('main', (action, fields, win) => {
  assert.equal(action, 'ready');
  publish(win);
});
await pause();
assert.match(get('device-list').textContent, /IPv4 NAT · 未知/);
assert.doesNotMatch(get('device-list').textContent, /本机接收/);

const remoteNode = { ...peer, online: true, direct: false, advertised_routes: [], nat_type: 'translated', rx_bytes: 210 * 1024 ** 2, tx_bytes: 1024 };
state.mesh = { nodes: [{ virtual_ip: state.status.self_ip, nat_type: 'untranslated' }, remoteNode] };
publish(win);
assert.match(get('local-nat').textContent, /未观测到 NAT/);
assert.match(get('device-list').textContent, /类型待确认/);
assert.match(get('device-list').textContent, /本机接收 210\.0 MiB · 本机发送 1\.0 KiB/);
assert.match(get('traffic-scope').textContent, /启动起累计/);
remoteNode.nat_type = 'endpoint_dependent';
publish(win);
assert.match(get('device-list').textContent, /端点相关映射/);
await win.happyDOM.close();
console.log('Main DOM passed: NAT labels and updates, local traffic direction, legacy fallback');
