'use strict';
let state = {};
let updateInfo = null;
let preferences = {};
let autostart = false;
let busy = false;
let exitDescription = null;
let requestedExit = null;
let exitOff = false;
let canCloseExit = false;
let acceptRoutesDescription;
let page = 'devices';
let peerView = null;
let viewpoint;
let viewChange = 0;
let advertisedDirty = false;
let lastNetwork;
let noticeTimer;
let invite;
let temporaryBusy = false;
let matrixLoading = false;
const rendered = new Map();

function renderChanged(name, data, render) {
  const key = JSON.stringify(data);
  if (rendered.get(name) === key) return;
  rendered.set(name, key);
  render();
}

function notice(text, error = false) {
  clearTimeout(noticeTimer);
  $('notice').classList.toggle('error', error);
  showText($('notice'), text);
  if (!error) noticeTimer = setTimeout(() => showText($('notice'), ''), 3000);
}

async function run(action, fields, success) {
  try {
    const value = await rpc(action, fields);
    if (success) notice(success ?? value);
    return value;
  } catch (error) { notice(error.message, true); }
}

async function change(action, fields, success) {
  if (busy || temporaryBusy) return;
  temporaryBusy = true;
  render();
  try {
    const value = await rpc(action, fields);
    notice(success ?? value);
    return value;
  } catch (error) { notice(error.message, true); }
  finally { temporaryBusy = false; render(); }
}

function copy(text) { return run('copy', { text }, '已复制到剪贴板'); }
const domain = name => `${name}.${state.status.dns_domain}`;
const rank = node => node.online ? node.direct ? 0 : 1 : 2;
const compareNodes = (a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name) || a.virtual_ip.localeCompare(b.virtual_ip);
const link = node => node.online ? `${node.direct ? '直连' : '中继'}${node.rtt_ms == null ? '' : ` · ${node.rtt_ms} ms`}` : '离线';
const natLabels = new Map([
  ['untranslated', '未观测到 NAT'],
  ['translated', '已检测到 NAT，类型待确认'],
  ['endpoint_independent', '端点无关映射'],
  ['endpoint_dependent', '端点相关映射'],
]);
const natLabel = type => `IPv4 NAT · ${natLabels.get(type) ?? '未知'}`;
const setDisabled = (id, disabled) => { $(id).disabled = disabled; };

function nodes() {
  const status = state.status;
  if (state.mesh) return state.mesh.nodes.filter(node => node.virtual_ip !== status.self_ip);
  return status?.peers.map(peer => ({
    name: peer.name, virtual_ip: peer.virtual_ip, is_exit_node: peer.is_exit_node, is_relay: peer.is_relay,
    advertised_routes: [], online: !!peer.direct_addr || !!peer.path.length, direct: !!peer.direct_addr,
    rtt_ms: peer.rtt_ms, nat_type: peer.nat_type,
  })) || [];
}

function render() {
  const status = state.status;
  const disabled = busy || temporaryBusy || !status;
  const warning = state.warning;
  const activation = state.recovery_needed ? '上次切换待恢复' : state.has_pending ? '新网络身份待启用' : null;
  $('network').textContent = status?.network_name ?? 'Mesh VPN';
  $('connection-label').textContent = status?.paused ? '连接已暂停' : !status && (busy || state.initial) ? '连接中' : warning ? '连接异常' : status ? '已连接' : state.has_config ? '后台服务离线' : '尚未连接';
  $('connection-dot').className = `dot ${warning ? 'warning' : status && !status.paused ? 'good' : ''}`;
  $('connection-host').textContent = status ? `${status.self_name} · ${status.self_ip}` : '';
  $('connection-rate').textContent = status && state.mesh ? `↓ ${bytes(state.mesh.total_rx_bps, true)}  ↑ ${bytes(state.mesh.total_tx_bps, true)}` : '';
  $('pause').textContent = status?.paused ? '恢复连接' : '暂停连接';
  setDisabled('pause', disabled);
  $('exit-banner').hidden = !exitDescription;
  $('exit-banner-text').textContent = exitDescription ?? '';
  $('exit-off').hidden = !canCloseExit;
  setDisabled('exit-off', disabled);
  showText($('warning'), [activation, warning && `${warning}。可在「设置与安全」查看后台日志。`, !warning && state.mesh_error].filter(Boolean).join(' · '));
  $('offline').hidden = !!status;
  $('offline-label').textContent = state.has_config ? '后台服务尚未连接' : '加入网络后可查看设备和路由';
  $('device-setup').textContent = activation ?? (state.has_config ? '连接后台服务' : '加入网络');
  $('device-content').hidden = !status;
  $('device-count').textContent = status ? `${nodes().filter(node => node.online).length} 台在线 / ${nodes().length} 台设备` : '通过本机后台服务访问 Mesh';
  setDisabled('invite-open', disabled || !state.mesh?.can_invite);
  $('invite-open').title = state.mesh?.can_invite ? '' : '请在持有 CA 密钥的节点签发，或使用 hypha-ca 离线签发配置';
  if (status) {
    $('copy-domain').textContent = domain(status.self_name);
    $('copy-ip').textContent = status.self_ip;
    $('local-nat').textContent = natLabel(state.mesh?.nodes.find(node => node.virtual_ip === status.self_ip)?.nat_type ?? status.nat_type);
    $('ca').textContent = state.mesh ? state.mesh.can_invite ? 'CA 就绪' : '零特权' : 'CA 状态未知';
    $('ca').classList.toggle('neutral', !state.mesh?.can_invite);
    $('ca').title = $('invite-open').title;
  }
  setDisabled('accept', disabled);
  $('accept').checked = !!status?.accept_routes;
  showText($('accept-mode'), acceptRoutesDescription);
  setDisabled('advertised', disabled);
  setDisabled('advertise-save', disabled);
  if (!advertisedDirty) $('advertised').value = status?.advertised_routes.join(', ') ?? '';
  setDisabled('switch', busy || temporaryBusy);
  setDisabled('upgrade-open', !state.has_config || busy || temporaryBusy);
  setDisabled('acl-file', disabled);
  $('autostart').checked = autostart;
  $('auto-check-updates').checked = preferences.auto_check_updates ?? true;
  $('copy-preference').value = preferences.copy ?? 'ip';
  $('external').textContent = status?.external_addr ?? '未发现';
  $('device-setup').disabled = busy || temporaryBusy;
  renderUpdate();
  if (page === 'devices' && status) renderDevices();
  if (page === 'routes') renderRoutes(disabled);
  if (page === 'topology') renderTopology(disabled);
  if (page === 'settings') renderAcl();
}

function selectPage(name) {
  page = name;
  document.querySelectorAll('.page').forEach(section => { section.hidden = section.id !== page; });
  document.querySelectorAll('.nav').forEach(tab => {
    const current = tab.dataset.page === page;
    tab.classList.toggle('active', current);
    if (current) tab.setAttribute('aria-current', 'page');
    else tab.removeAttribute('aria-current');
  });
  window.scrollTo(0, 0);
  render();
}

document.querySelectorAll('.nav').forEach(tab => tab.addEventListener('click', () => selectPage(tab.dataset.page)));
onNative('settings', () => selectPage('settings'));
onNative('state', update => {
  ({ state, update: updateInfo = null, preferences, autostart, busy, exit_description: exitDescription, requested_exit: requestedExit, exit_off: exitOff, can_close_exit: canCloseExit, accept_routes_description: acceptRoutesDescription } = update);
  const network = state.status && `${state.status.network_name}/${state.status.self_ip}`;
  if (network !== lastNetwork) {
    lastNetwork = network;
    advertisedDirty = false;
    peerView = viewpoint = null;
    viewChange++;
    $('matrix-table').replaceChildren();
    pingRequests.delete($('matrix-ping'));
    pingRequests.delete($('device-ping'));
    $('matrix-ping').hidden = $('device-ping').hidden = true;
    $('matrix-load').textContent = '加载矩阵';
  }
  render();
});

function renderDevices() {
  const search = $('search').value.trim().toLowerCase();
  const list = nodes().filter(node => `${node.name} ${node.virtual_ip} ${domain(node.name)}`.toLowerCase().includes(search)).sort(compareNodes);
  $('traffic-scope').hidden = !state.mesh || !list.length;
  renderChanged('devices', list.map(node => [node.name, node.virtual_ip, node.is_relay, node.is_exit_node, node.advertised_routes, node.online, node.direct, node.rtt_ms, node.nat_type, node.rx_bytes, node.tx_bytes]), () => {
    const rows = list.map(node => {
      const row = element('div', null, 'device');
      const identity = element('div');
      const tags = element('div', null, 'tags');
      const labels = [node.is_relay && 'Relay', node.is_exit_node && 'Exit Node', ...node.advertised_routes].filter(Boolean);
      tags.append(...labels.map(label => element('span', label, 'tag')));
      identity.append(element('strong', node.name), element('div', node.virtual_ip, 'mono small muted'), tags);
      const connection = element('div');
      connection.append(element('strong', link(node)), element('div', natLabel(node.nat_type), 'small muted'));
      if (node.rx_bytes != null && node.tx_bytes != null) {
        connection.append(element('div', `本机接收 ${bytes(node.rx_bytes)} · 本机发送 ${bytes(node.tx_bytes)}`, 'small muted'));
      }
      const actions = element('div', null, 'actions');
      const ping = button('Ping', () => showPing($('device-ping'), 'ping', { target: node.virtual_ip }, node.name));
      ping.disabled = !node.online;
      actions.append(button('复制 IP', () => copy(node.virtual_ip)), button('复制域名', () => copy(domain(node.name))), ping);
      row.append(identity, connection, actions);
      return row;
    });
    $('device-list').replaceChildren(...(rows.length ? rows : [element('p', search ? '没有符合搜索条件的设备。' : '设备入网后会显示在此处。', 'empty')]));
  });
}

function renderRoutes(disabled) {
  const status = state.status;
  const exits = nodes().filter(node => node.is_exit_node || status.exit_nodes.includes(node.name)).sort(compareNodes);
  renderChanged('routes', [disabled, requestedExit, exitOff, canCloseExit, exits.map(n => [n.name,n.virtual_ip,n.online,n.direct,n.rtt_ms]), status?.subnet_routes], () => {
    const requested = requestedExit;
    const options = [[null, exitOff ? '直接上网' : '关闭出口', exitOff ? '使用本机网络' : '请求撤销出口路由', !canCloseExit], ...exits.map(node => [node.virtual_ip, node.name, `${node.virtual_ip} · ${link(node)}`, !node.online])];
    $('exit-list').replaceChildren(...options.map(([target, name, detail, offline]) => {
      const row = element('label', null, 'route-option');
      const label = element('span');
      label.append(element('strong', name), element('small', detail, 'muted'));
      const radio = element('input');
      radio.type = 'radio';
      radio.name = 'exit-node';
      radio.setAttribute('aria-label', name);
      radio.checked = target ? requested === target || requested?.toLowerCase() === name.toLowerCase() : exitOff;
      radio.disabled = disabled || offline;
      radio.addEventListener('change', () => change('exit_node', { target }, target ? `已请求切换至出口 ${name}` : '已请求关闭出口'));
      row.append(label, radio);
      return row;
    }));
    const routes = status?.subnet_routes ?? [];
    $('subnet-list').replaceChildren(...(routes.length ? routes.map(route => {
      const row = element('div', null, 'route-option');
      row.append(button(route.cidr, () => copy(route.cidr), 'copy-token mono'), element('span', `${route.gateway_name} · ${route.direct ? '直连' : '中继'} · ${route.rtt_ms} ms`, 'small muted'));
      return row;
    }) : [element('p', '当前没有可用的远端子网。', 'empty')]));
  });
}

function renderTopology(disabled) {
  const local = state.mesh;
  const options = local?.nodes ?? [];
  if (peerView && !options.some(node => node.virtual_ip === peerView)) { peerView = viewpoint = null; }
  renderChanged('perspectives', [peerView, disabled, options.map(n => [n.name,n.virtual_ip])], () => {
    $('view').replaceChildren(...options.map(node => {
      const option = element('option', `${node.name}${node.virtual_ip === local.local_ip ? '（本机）' : ''}`);
      option.value = node.virtual_ip;
      return option;
    }));
    $('view').value = peerView || local?.local_ip || '';
    $('view').disabled = disabled || !options.length;
  });
  $('matrix-load').disabled = matrixLoading || disabled || !local;
  const snapshot = viewpoint || local;
  renderChanged('graph', snapshot && [snapshot.view_id, snapshot.nodes.map(n => [n.id,n.name,n.virtual_ip,n.is_relay,n.nat_type]), snapshot.edges], () => renderGraph(snapshot));
  renderChanged('dijkstra', snapshot?.routes || [], () => renderRoutesTable(snapshot?.routes || []));
}

async function chooseView(ip) {
  const id = ++viewChange;
  try {
    const snapshot = ip === state.mesh?.local_ip ? null : await rpc('view', { from: ip });
    if (id !== viewChange) return;
    peerView = snapshot ? ip : null;
    viewpoint = snapshot;
    render();
  } catch (error) { notice(error.message, true); renderTopology(busy || !state.status); }
  if (id === viewChange) $('view').value = peerView || state.mesh?.local_ip || '';
}

function svg(tag, attributes = {}, text) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  if (text != null) node.textContent = text;
  return node;
}

function renderGraph(snapshot) {
  const graph = $('graph');
  if (!snapshot?.nodes.length) { graph.replaceChildren(element('p', '等待本机后台服务提供拓扑。', 'empty')); return; }
  const lanes = [snapshot.nodes.filter(node => node.is_relay), snapshot.nodes.filter(node => !node.is_relay)];
  const max = Math.max(...lanes.map(lane => lane.length));
  const columns = Math.min(5, max);
  const width = Math.max(480, columns * 119 + 28);
  let top = 14;
  const positions = new Map();
  for (const lane of lanes) {
    if (!lane.length) continue;
    lane.forEach((node, index) => {
      const length = Math.min(columns, lane.length - Math.floor(index / columns) * columns);
      const x = (width / (length + 1)) * (index % columns + 1);
      positions.set(node.id, { x, y: top + 46 + Math.floor(index / columns) * 53, node });
    });
    top += Math.ceil(lane.length / columns) * 53 + 20;
  }
  const height = Math.max(158, top + 8);
  const canvas = svg('svg', { width, height, viewBox: `0 0 ${width} ${height}`, 'aria-label': 'Relay 层与设备层' });
  for (const edge of snapshot.edges) {
    const from = positions.get(edge.from_id), to = positions.get(edge.to_id);
    if (!from || !to) continue;
    const related = [edge.from_id, edge.to_id].includes(snapshot.view_id);
    canvas.append(svg('line', { x1: from.x, y1: from.y, x2: to.x, y2: to.y, class: `graph-line${related ? ' related' : ''}${edge.direct ? '' : ' relayed'}` }));
    if (related) canvas.append(svg('text', { x: (from.x + to.x) / 2, y: (from.y + to.y) / 2 - 5, 'text-anchor': 'middle', class: 'graph-label' }, `${edge.rtt_ms} ms`));
  }
  canvas.append(svg('text', { x: 10, y: 19, class: 'graph-label' }, lanes[0].length ? 'Relay' : '设备'));
  if (lanes.every(lane => lane.length)) canvas.append(svg('text', { x: 10, y: 39 + Math.ceil(lanes[0].length / columns) * 53, class: 'graph-label' }, '设备'));
  for (const [id, { x, y, node }] of positions) {
    const group = svg('g', { class: `graph-node${id === snapshot.view_id ? ' selected' : ''}`, tabindex: 0, role: 'button', 'aria-label': node.name });
    group.append(svg('title', {}, `${node.name} · ${node.virtual_ip}\n${natLabel(node.nat_type)}`), svg('rect', { x: x - 40, y: y - 13, width: 80, height: 26, rx: 7 }), svg('text', { x, y: y + 4, 'text-anchor': 'middle' }, node.name.length > 11 ? `${node.name.slice(0, 10)}…` : node.name));
    group.addEventListener('click', () => chooseView(node.virtual_ip));
    group.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); chooseView(node.virtual_ip); } });
    canvas.append(group);
  }
  graph.replaceChildren(canvas);
}

function table(headers) {
  const body = element('tbody');
  const head = element('thead');
  const header = element('tr');
  headers.forEach(label => { const cell = element('th', label); cell.scope = 'col'; header.append(cell); });
  head.append(header);
  const node = element('table');
  node.append(head, body);
  return [node, body];
}

function renderRoutesTable(routes) {
  const [node, body] = table(['目标设备', '下一跳', '类型', '延迟', '完整路径']);
  for (const route of routes) {
    const row = element('tr');
    row.append(...[`${route.dst_name} · ${route.dst_ip}`, route.next_hop_name, route.direct ? '直连' : '中继', `${route.rtt_ms} ms`, route.path.join(' → ')].map(value => element('td', value)));
    body.append(row);
  }
  $('dijkstra').replaceChildren(routes.length ? node : element('p', '该视角暂无可用路由。', 'empty'));
}

function renderMatrix(result) {
  const [node, body] = table(['源 → 目标', ...result.nodes.map(node => node.name)]);
  const cells = new Map(result.matrix.map(cell => [`${cell.from_id}/${cell.to_id}`, cell]));
  for (const from of result.nodes) {
    const row = element('tr');
    const label = element('th', from.name);
    label.scope = 'row';
    row.append(label);
    for (const to of result.nodes) {
      const cell = cells.get(`${from.id}/${to.id}`);
      const entry = element('td', null, 'matrix-cell');
      if (from.id === to.id) entry.textContent = '本机';
      else if (!cell?.online) entry.textContent = '不可达';
      else {
        const label = `${cell.direct ? '直连' : '中继'} · ${cell.rtt_ms ?? '—'} ms`;
        const probe = button(label, () => showPing($('matrix-ping'), 'remote_ping', { from: from.virtual_ip, to: to.virtual_ip }, `${from.name} → ${to.name}`), cell.direct ? '' : 'relay');
        probe.title = cell.reason;
        entry.append(probe);
      }
      row.append(entry);
    }
    body.append(row);
  }
  $('matrix-table').replaceChildren(node);
}

const pingRequests = new WeakMap();
async function showPing(target, action, args, title) {
  const request = Symbol();
  pingRequests.set(target, request);
  target.hidden = false;
  target.replaceChildren(element('strong', `Ping · ${title}`), element('p', '正在探测…'));
  target.scrollIntoView({ block: 'nearest' });
  try {
    const results = await rpc(action, args);
    if (pingRequests.get(target) !== request) return;
    target.replaceChildren(element('strong', `Ping · ${title}`));
    for (const result of results) {
      const delay = result.rtt_ms == null ? '超时或无路由' : `${result.rtt_ms.toFixed(1)} ms · ${result.via_relay ? '中继' : '直连'}`;
      const path = result.path.length ? ` · ${result.path.join(' → ')}` : '';
      target.append(element('p', `#${result.seq}  ${delay}${path}`, 'small'));
    }
    target.scrollIntoView({ block: 'nearest' });
  } catch (error) {
    if (pingRequests.get(target) === request) target.replaceChildren(element('strong', `Ping · ${title}`), element('p', error.message, 'error'));
  }
}

function renderUpdate() {
  const info = updateInfo;
  const available = info?.available;
  const hasNew = !!(available?.update_available && available?.asset);
  const ignored = preferences.ignored_update_version && available?.latest_version === preferences.ignored_update_version;
  const banner = $('update-banner');
  banner.hidden = !hasNew || ignored;
  if (hasNew) {
    $('update-banner-text').textContent = `发现 Hypha 新版本 v${available.latest_version}${available.notes ? ` · ${available.notes}` : ''}`;
    $('update-banner-notes').hidden = !available.notes_url;
  }
  const updateBusy = busy || temporaryBusy || !!(info?.checking || info?.updating);
  setDisabled('update-banner-apply', updateBusy);
  setDisabled('update-banner-ignore', updateBusy);
  $('update-current').textContent = info?.current_version ? `v${info.current_version}` : '—';
  let statusText = '尚未检查';
  if (info?.updating) statusText = '正在下载校验并安装更新…';
  else if (info?.checking) statusText = '正在检查签名清单…';
  else if (info?.error) statusText = `检查/更新失败：${info.error}`;
  else if (available?.update_available) statusText = `可更新至 v${available.latest_version}${available.asset ? '' : '（当前平台暂无预编译包）'}`;
  else if (available) statusText = `已是最新版本 v${available.latest_version}`;
  $('update-status').textContent = statusText;
  setDisabled('update-check', updateBusy);
  $('update-apply').hidden = !hasNew;
  setDisabled('update-apply', updateBusy);
  $('update-notes').hidden = !available?.notes_url;
}

function renderAcl() {
  const acl = state.mesh?.acl;
  const items = acl ? [`版本 ${acl.seq ?? '未部署'}`, `模式 ${acl.mode ?? '—'}`, `拦截 ${acl.denied_packets}`, `防伪造 ${acl.spoof_dropped}`, `Conntrack ${acl.conntrack_entries}`] : ['等待后台服务提供 ACL 状态'];
  $('acl').replaceChildren(...items.map(text => element('span', text, 'tag neutral')));
}

$('search').addEventListener('input', renderDevices);
$('copy-domain').addEventListener('click', () => copy($('copy-domain').textContent));
$('copy-ip').addEventListener('click', () => copy($('copy-ip').textContent));
$('pause').addEventListener('click', () => { const paused = !state.status.paused; change('pause', { paused }, paused ? '连接已暂停' : '连接已恢复'); });
$('exit-off').addEventListener('click', () => change('exit_node', { target: null }, '已请求关闭出口'));
$('accept').addEventListener('change', () => { const enabled = $('accept').checked; $('accept').checked = !!state.status?.accept_routes; change('accept_routes', { enabled }); });
$('advertised').addEventListener('input', () => { advertisedDirty = true; });
$('advertise-form').addEventListener('submit', async event => {
  event.preventDefault();
  const routes = $('advertised').value.split(/[\s,，]+/).filter(Boolean);
  if (await change('advertise_routes', { routes }, '已保存本机子网通告')) { advertisedDirty = false; render(); }
});
$('view').addEventListener('change', () => chooseView($('view').value));
document.querySelectorAll('[data-tab]').forEach(tab => tab.addEventListener('click', () => {
  document.querySelectorAll('[data-tab]').forEach(item => {
    const active = item === tab;
    item.classList.toggle('active', active);
    item.setAttribute('aria-pressed', String(active));
    $(item.dataset.tab).hidden = !active;
  });
}));
$('matrix-load').addEventListener('click', async () => {
  const button = $('matrix-load');
  const network = lastNetwork;
  matrixLoading = true;
  button.disabled = true;
  button.textContent = '正在加载…';
  try {
    const result = await rpc('matrix');
    if (network !== lastNetwork) return;
    renderMatrix(result);
    button.textContent = '刷新矩阵';
  } catch (error) {
    notice(error.message, true);
    button.textContent = '重试加载矩阵';
  } finally { matrixLoading = false; button.disabled = busy || !state.status; }
});
for (const id of ['switch', 'device-setup']) $(id).addEventListener('click', () => run('open_setup', { switching: id === 'switch' && !!(state.has_config || state.status) }));
$('folder').addEventListener('click', () => run('folder'));
$('autostart').addEventListener('change', () => {
  const enabled = $('autostart').checked;
  $('autostart').checked = autostart;
  run('autostart', { enabled }, '已更新自动启动偏好');
});
$('auto-check-updates').addEventListener('change', () => {
  const enabled = $('auto-check-updates').checked;
  $('auto-check-updates').checked = preferences.auto_check_updates ?? true;
  run('auto_check_updates', { enabled }, enabled ? '已开启自动检查更新' : '已关闭自动检查更新');
});
$('update-check').addEventListener('click', () => run('check_update', {}));
for (const id of ['update-apply', 'update-banner-apply']) {
  $(id).addEventListener('click', async () => {
    if (busy || temporaryBusy) return;
    temporaryBusy = true;
    render();
    try {
      const msg = await rpc('apply_update', {}, 15 * 60 * 1000);
      notice(msg || '更新完成');
    } catch (error) {
      notice(error.message, true);
    } finally {
      temporaryBusy = false;
      render();
    }
  });
}
for (const id of ['update-notes', 'update-banner-notes']) {
  $(id).addEventListener('click', () => {
    const url = updateInfo?.available?.notes_url;
    if (url) run('open_url', { url });
  });
}
$('update-banner-ignore').addEventListener('click', () => {
  const version = updateInfo?.available?.latest_version;
  if (version) run('ignore_update', { version }, `已忽略 v${version}`);
});
$('copy-preference').addEventListener('change', () => {
  const preference = $('copy-preference').value;
  $('copy-preference').value = preferences.copy;
  run('copy_preference', { preference }, '已更新托盘复制偏好');
});
$('acl-file').addEventListener('change', async event => {
  const file = event.target.files[0];
  event.target.value = '';
  if (!file) return;
  if (file.size > 1024 * 1024) { notice('ACL 文件须小于 1 MiB。', true); return; }
  try {
    const raw = new Uint8Array(await file.arrayBuffer());
    let policy = new TextDecoder().decode(raw).trim();
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(policy)) {
      let binary = '';
      for (let index = 0; index < raw.length; index += 8192) binary += String.fromCharCode(...raw.subarray(index, index + 8192));
      policy = btoa(binary);
    }
    const message = await change('acl', { policy_b64: policy }, '已处理 ACL 导入');
    if (message) notice(message);
  } catch (error) { notice(error.message, true); }
});
async function logs() {
  try { $('logs').textContent = await rpc('logs', { copy: false }); }
  catch (error) { $('logs').textContent = error.message; }
}
$('logs-panel').addEventListener('toggle', () => { if ($('logs-panel').open) logs(); });
$('logs-refresh').addEventListener('click', logs);
$('diagnostics-copy').addEventListener('click', () => run('logs', { copy: true }, '已复制诊断包'));
$('invite-open').addEventListener('click', () => {
  invite = undefined;
  $('invite-form').reset();
  $('invite-result').hidden = true;
  showText($('invite-status'), '');
  $('invite-dialog').showModal();
});
$('invite-form').addEventListener('submit', async event => {
  event.preventDefault();
  const submit = $('invite-submit');
  submit.disabled = true;
  showText($('invite-status'), '正在签发…');
  $('invite-status').classList.remove('error');
  $('invite-result').hidden = true;
  try {
    invite = await rpc('invite', { name: $('invite-name').value, ip: $('invite-ip').value.trim() || null, hours: Number($('invite-hours').value), replace: $('invite-replace').checked, relay: $('invite-relay').checked });
    $('invite-result').hidden = false;
    $('invite-data').textContent = `${invite.assigned_ip} · ${new Date(invite.expires_at * 1000).toLocaleString()} 到期`;
    showText($('invite-status'), '邀请码已生成。');
  } catch (error) { $('invite-status').classList.add('error'); showText($('invite-status'), error.message); }
  finally { submit.disabled = false; }
});
async function copyInvite(command) {
  if (!invite) return;
  try { await rpc('copy', { text: command ? `hyphactl join ${invite.token}` : invite.token }); showText($('invite-status'), '已复制到剪贴板'); }
  catch (error) { showText($('invite-status'), error.message); }
}
$('invite-copy').addEventListener('click', () => copyInvite(false));
$('invite-cli').addEventListener('click', () => copyInvite(true));
$('upgrade-open').addEventListener('click', () => { showText($('upgrade-status'), ''); $('upgrade-dialog').showModal(); });
$('upgrade-form').addEventListener('submit', async event => {
  event.preventDefault();
  $('upgrade').disabled = true;
  showText($('upgrade-status'), '请完成系统授权，正在等待后台服务就绪…');
  try {
    const status = await rpc('upgrade', {}, 15 * 60 * 1000);
    const error = status.readiness?.dns_error || (!status.readiness?.dns_addr && 'MagicDNS 未启用');
    showText($('upgrade-status'), error ? `隧道已通。${error}` : '后台服务已就绪。');
  } catch (error) { showText($('upgrade-status'), error.message); }
  finally { $('upgrade').disabled = false; }
});
document.querySelectorAll('[data-close]').forEach(button => button.addEventListener('click', () => $(button.dataset.close).close()));
rpc('ready').catch(error => notice(error.message, true));
