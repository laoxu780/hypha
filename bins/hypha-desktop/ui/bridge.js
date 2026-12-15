'use strict';
const $ = id => document.getElementById(id);
const pending = new Map();
const listeners = new Map();
let nextRequest = 1;

window.hyphaReceive = (event, data) => {
  if (event === 'result') {
    const request = pending.get(data.id);
    if (!request) return;
    pending.delete(data.id);
    clearTimeout(request.timer);
    if (data.error) request.reject(new Error(data.error));
    else request.resolve(data.value);
    return;
  }
  listeners.get(event)?.(data);
};

function rpc(action, fields = {}, timeout = 35000) {
  return new Promise((resolve, reject) => {
    const id = nextRequest++;
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error('桌面程序未响应，请重试。'));
    }, timeout);
    pending.set(id, { resolve, reject, timer });
    window.ipc.postMessage(JSON.stringify({ id, action, ...fields }));
  });
}

function onNative(event, handler) { listeners.set(event, handler); }

function element(tag, text, cls) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}

function button(label, click, cls) {
  const node = element('button', label, cls);
  node.type = 'button';
  node.addEventListener('click', click);
  return node;
}

function showText(target, text) {
  target.textContent = text || '';
  target.hidden = !text;
}

function bytes(value, rate = false) {
  let size = Number(value || 0);
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit++; }
  return `${size.toFixed(unit ? 1 : 0)} ${units[unit]}${rate ? '/s' : ''}`;
}
