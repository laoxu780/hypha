'use strict';
let preview;
let previewTimer;
let previewId = 0;
let imported;
let stage = 0;
let joining = false;
let lastInput;
let pendingActivation = false;
let pendingError = null;
let recovery = false;
let hasConfig = false;
let isSwitching = false;

function activation(update) {
  ({ has_pending: pendingActivation, pending_error: pendingError, recovery_needed: recovery } = update);
  $('use-saved').hidden = !(recovery || (pendingActivation ? !pendingError : hasConfig && !isSwitching));
  $('use-saved').textContent = recovery ? '恢复上次切换' : pendingActivation ? '启用已保存的新身份' : '使用已保存配置';
  $('discard-pending').hidden = !pendingActivation || recovery;
  $('join').textContent = pendingActivation ? '替换身份并请求授权' : '入网并请求授权';
  showText($('pending-status'), recovery ? '请先恢复上次切换。' : pendingError || (pendingActivation ? '可启用已保存的身份，或用新邀请码或离线配置替换。' : ''));
  readyToJoin();
}
onNative('activation', activation);

function readyToJoin() {
  $('join').disabled = joining || recovery || (hasConfig && !isSwitching && !pendingActivation) || !(imported || (preview && !preview.expired && (!preview.expires_at || preview.expires_at * 1000 > Date.now())));
  $('discard-pending').disabled = joining;
}

function updatePreview() {
  const target = $('preview');
  if (!preview || imported) return;
  target.hidden = false;
  const seconds = preview.expires_at ? Math.max(0, Math.ceil((preview.expires_at * 1000 - Date.now()) / 1000)) : 0;
  const expired = preview.expires_at && seconds === 0;
  const time = !preview.expires_at ? '无截止时间' : expired ? '已过期' : seconds >= 3600 ? `${Math.floor(seconds / 3600)} 小时 ${Math.floor(seconds % 3600 / 60)} 分` : `${Math.floor(seconds / 60)} 分 ${seconds % 60} 秒`;
  const entries = [['目标网络', preview.network], ['虚拟 IP', preview.ip], ['剩余有效期', time], ['TCP 回退', preview.tcp ? '支持' : '未提供']];
  target.replaceChildren(...entries.flatMap(([label, value]) => [element('span', label, 'label'), element('strong', value, label === '剩余有效期' && expired ? 'error' : 'compact')]));
  readyToJoin();
}

$('token').addEventListener('input', () => {
  clearTimeout(previewTimer);
  preview = null;
  readyToJoin();
  $('preview').hidden = true;
  const id = ++previewId;
  const input = $('token').value.trim();
  if (!input) return;
  previewTimer = setTimeout(async () => {
    try {
      const result = await rpc('preview', { input });
      if (id !== previewId) return;
      preview = result;
      $('device-name').placeholder = result.name;
      updatePreview();
    } catch (error) {
      if (id !== previewId) return;
      $('preview').hidden = false;
      $('preview').replaceChildren(element('span', error.message, 'error full'));
    }
  }, 120);
});
setInterval(updatePreview, 1000);

$('import-config').addEventListener('change', async event => {
  const file = event.target.files[0];
  if (!file) return;
  if (file.size > 1024 * 1024) {
    showText($('import-name'), '配置文件须小于 1 MiB。');
    return;
  }
  try {
    imported = await file.text();
    showText($('import-name'), `已选择 ${file.name}`);
    $('clear-config').hidden = false;
    $('device-name').disabled = $('token').disabled = true;
    $('preview').hidden = true;
    readyToJoin();
  } catch (error) { showText($('import-name'), error.message); }
});
$('clear-config').addEventListener('click', () => {
  imported = undefined;
  $('import-config').value = '';
  $('import-name').hidden = $('clear-config').hidden = true;
  $('device-name').disabled = $('token').disabled = false;
  updatePreview();
  readyToJoin();
});

function setStage(current) {
  stage = current;
  document.querySelectorAll('.steps li').forEach((step, index) => {
    step.classList.toggle('current', index === stage);
    step.classList.toggle('complete', index < stage);
    if (index === stage) step.setAttribute('aria-current', 'step');
    else step.removeAttribute('aria-current');
  });
}
onNative('progress', setStage);

async function setup(input) {
  if (joining) return;
  joining = true;
  lastInput = input;
  $('setup-start').hidden = $('setup-error').hidden = $('retry').hidden = $('back').hidden = true;
  $('setup-progress').hidden = false;
  setStage(input.use_saved ? 1 : 0);
  try {
    const status = await rpc(recovery ? 'recover' : 'setup', recovery ? {} : input, 15 * 60 * 1000);
    setStage(3);
    $('setup-progress').hidden = true;
    $('setup-done').hidden = false;
    $('token').value = '';
    $('import-config').value = '';
    imported = lastInput = preview = null;
    const dns = `${status.self_name}.${status.dns_domain}`;
    const warning = status.readiness?.dns_error || (!status.readiness?.dns_addr && 'MagicDNS 未启用');
    $('done-title').textContent = status.paused ? '已恢复原网络 · 连接已暂停' : warning ? '隧道已通 · MagicDNS 不可用' : '连接就绪';
    showText($('done-warning'), status.paused ? '' : warning);
    $('done-ip').textContent = status.self_ip;
    $('done-domain').textContent = dns;
    for (const [id, text] of [['done-ip', status.self_ip], ['done-domain', dns]]) {
      $(id).onclick = async () => {
        try { await rpc('copy', { text }); showText($('done-feedback'), '已复制'); }
        catch (error) { showText($('done-feedback'), error.message); }
      };
    }
  } catch (error) {
    showText($('setup-error'), error.message);
    $('retry').hidden = !!pendingError && !recovery;
    $('back').hidden = false;
    $('retry').textContent = stage >= 1 ? '重新请求授权 / 重试' : '重试';
    if (pendingActivation || recovery) {
      $('token').value = '';
      $('import-config').value = '';
      imported = lastInput = preview = null;
      $('import-name').hidden = $('clear-config').hidden = $('preview').hidden = true;
      $('device-name').disabled = $('token').disabled = false;
    }
  } finally { joining = false; readyToJoin(); }
}

const useSaved = () => setup({ input: null, name: null, config_toml: null, use_saved: true });
$('join-form').addEventListener('submit', event => {
  event.preventDefault();
  if ($('join').disabled) return;
  setup({ input: imported ? null : $('token').value.trim(), config_toml: imported ?? null, name: $('device-name').value.trim() || null, use_saved: false });
});
$('use-saved').addEventListener('click', useSaved);
$('discard-pending').addEventListener('click', async () => {
  if (joining || recovery || !pendingActivation) return;
  joining = true;
  readyToJoin();
  try { activation(await rpc('discard_pending')); }
  catch (error) { showText($('pending-status'), error.message); }
  finally { joining = false; readyToJoin(); }
});
$('retry').addEventListener('click', () => pendingActivation || recovery || stage >= 1 ? useSaved() : setup(lastInput));
$('back').addEventListener('click', () => { $('setup-progress').hidden = true; $('setup-start').hidden = false; });
$('open-main').addEventListener('click', () => rpc('open_main').catch(error => showText($('done-feedback'), error.message)));
$('hide-setup').addEventListener('click', () => rpc('hide').catch(error => showText($('done-feedback'), error.message)));
rpc('ready').then(update => {
  ({ switching: isSwitching, has_config: hasConfig } = update);
  if (isSwitching) {
    $('setup-title').textContent = '切换 Hypha 网络';
    $('setup-intro').textContent = '新身份先保存，授权后再启用。切换失败时可恢复原网络。';
  }
  activation(update);
}).catch(error => showText($('setup-intro'), error.message));
