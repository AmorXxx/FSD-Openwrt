'use strict';
'require view';
'require rpc';
'require poll';
'require ui';

var getStatus = rpc.declare({ object: 'packet_capture', method: 'status', expect: {} });
var saveSettings = rpc.declare({ object: 'packet_capture', method: 'save', params: ['settings'], expect: {} });
var saveUpload = rpc.declare({ object: 'packet_capture', method: 'save_upload', params: ['settings'], expect: {} });
var control = rpc.declare({ object: 'packet_capture', method: 'control', params: ['action'], expect: {} });
function bytes(n) { n = Number(n || 0); var u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'], i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0) + ' ' + u[i]; }
function split(value) { return String(value || '').split(/[\s,，]+/).filter(Boolean); }
function text(value) { return document.createTextNode(String(value == null ? '' : value)); }
function select(options, value) { return E('select', { 'class': 'cbi-input-select' }, options.map(function(o) { return E('option', { value: o[0], selected: String(value) === String(o[0]) ? '' : null }, text(o[1])); })); }
function field(title, node, help) { return E('label', { 'class': 'pc-field' }, [E('strong', {}, text(title)), node, E('span', { 'class': 'pc-muted' }, text(help || ''))]); }
return view.extend({
 handleSave: null, handleSaveApply: null, handleReset: null,
 load: function() { return getStatus(); },
 render: function(initial) {
  var writable = L.hasViewPermission(), settings = initial.settings || {}, latest = initial;
  var refreshed = E('div', { 'class': 'pc-muted', 'role': 'status' });
  var feedback = E('div', { 'role': 'status' }), error = E('div', { 'class': 'pc-error' });
  var nodes = {}, actions = [];
  function card(key, label, detail) { nodes[key] = E('div', { 'class': 'pc-number' }, '—'); nodes[key + '_detail'] = E('div', { 'class': 'pc-detail' }, detail || ''); return E('div', { 'class': 'pc-card' }, [E('div', { 'class': 'pc-label' }, text(label)), nodes[key], nodes[key + '_detail']]); }
  async function perform(fn) { actions.forEach(function(b) { b.disabled = true; }); try { var result = await fn(); if (result.error) throw new Error(result.error); feedback.textContent = result.message || '操作已完成'; update(await getStatus()); } catch (e) { feedback.textContent = e.message; } finally { actions.forEach(function(b) { b.disabled = !writable; }); } }
  function button(label, fn) { var b = E('button', { 'class': 'cbi-button cbi-button-action', disabled: !writable || null, click: ui.createHandlerFn(this, function() { return perform(fn); }) }, text(label)); actions.push(b); return b; }
  var uploadNow = button('立即上传', function() { return control('upload_now'); });
  var start = button('开始抓包', function() { return control('start'); });
  var stop = button('停止抓包', function() { return control('stop'); });
  var boot = button('开启自启', function() { return control(latest.autostart ? 'disable_boot' : 'enable_boot'); });
  var bar = E('span', { style: 'width:0%' }), cache = E('div'), queue = E('div', { 'class': 'pc-muted' }), upload = E('div'), destination = E('div', { 'class': 'pc-muted' }), expression = E('div', { 'class': 'pc-code' });
  var summary = E('section', {}, [
   E('div', { 'class': 'pc-grid' }, [card('state','抓包状态'), card('captured','累计抓取','PCAP 文件字节数'), card('uploaded','累计上传','仅计已确认并删除本地副本的文件'), card('drops','已知内核丢包','不包含暂停、停机或未覆盖流量')]),
   E('div', { 'class': 'pc-two' }, [E('div', { 'class': 'pc-panel' }, [E('h3', {}, '缓存空间'), cache, E('div', { 'class': 'pc-bar' }, bar), queue]), E('div', { 'class': 'pc-panel' }, [E('h3', {}, 'SFTP 上传'), upload, destination, error])]),
   E('div', { 'class': 'pc-note' }, '达到配置的单文件大小或最长等待时间、目标全部离线或抓包接口断开时封存上传。最长等待时间为 0 时关闭时间条件。缓存满时暂停抓取；暂停期间的漏包数量无法统计。缓存位于内存，设备重启后未上传文件会丢失。停止抓包会封存当前不足设定大小的分段，已缓存文件继续上传。立即上传会封存当前分段并立即处理上传队列；仅切换输出文件，抓包进程持续运行，原抓包开关状态保持不变。'),
   E('h3', {}, '当前生效过滤器'), expression, E('div', { 'class': 'pc-muted', id: 'pc-since' })
  ]);
  var iface = select((initial.interfaces || [settings.interface || 'br-lan']).map(function(s) { return [s,s]; }), settings.interface || 'br-lan');
  var deviceType = select([['ip','按 IP 地址'],['mac','按 MAC 地址']], settings.device_type || 'ip');
  var devices = E('textarea', { 'class': 'cbi-input-textarea', spellcheck: 'false' }, (settings.devices || []).join('\n'));
  var remote = E('textarea', { 'class': 'cbi-input-textarea', spellcheck: 'false', placeholder: '例如 203.0.113.10 或 203.0.113.0/24' }, (settings.remote || []).join('\n'));
  var ports = E('input', { 'class': 'cbi-input-text', value: (settings.ports || []).join(', '), placeholder: '例如 443, 53, 8000-8100' });
  var protocol = select([['all','全部协议'],['tcp','TCP'],['udp','UDP'],['icmp','ICMP / ICMPv6']], settings.protocol || 'all');
  var age = E('input', { 'class': 'cbi-input-text', type: 'number', min: '0', max: '3600', step: '1', value: settings.segment_seconds == null ? 60 : settings.segment_seconds });
  var segment = E('input', { 'class': 'cbi-input-text', type: 'number', min: '1', max: '64', step: '1', value: settings.segment_mb || 20 });
  var snap = select([['0','完整数据包'],['128','每包前 128 字节']], String(settings.snaplen || 0));
  var lease = select([['','从 DHCP 租约选择设备…']].concat((initial.leases || []).map(function(d) { return [d.ip, (d.name || '设备') + ' · ' + d.ip + ' · ' + d.mac]; })), '');
  lease.addEventListener('change', function() { var found = (initial.leases || []).find(function(d) { return d.ip === lease.value; }); if (found) devices.value = deviceType.value === 'mac' ? found.mac : found.ip; });
  var uc = initial.upload_config || {};
  var uploadHost = E('input', { 'class':'cbi-input-text', value:uc.host || '', placeholder:'sftp.example.com' });
  var uploadPort = E('input', { 'class':'cbi-input-text', type:'number', min:1, max:65535, value:uc.port || 22 });
  var uploadUser = E('input', { 'class':'cbi-input-text', value:uc.user || '' });
  var uploadDir = E('input', { 'class':'cbi-input-text', value:uc.directory || '/captures' });
  var form = E('section', { 'class': 'pc-form pc-hidden' }, [
   E('div', { 'class': 'pc-note' }, '设备地址与流量条件共同生效。远端地址和端口均按双向匹配，保留请求与响应。填写设备 IPv4 只覆盖该 IPv4；选择 MAC 可覆盖经此接口可见的该设备 IPv4/IPv6 流量。'),
   E('div', { 'class': 'pc-two' }, [field('抓包接口',iface),field('目标设备匹配方式',deviceType)]), field('选择已分配设备',lease,'租约不代表设备当前在线。'), field('目标设备地址',devices,'每行一个 IP 或 MAC，最多 16 个。建议固定设备地址。'),
   E('div', { 'class': 'pc-two' }, [field('抓包协议',protocol),field('抓取内容',snap,'前 128 字节仍可能包含少量应用数据，并非严格的纯包头。')]),
   field('单文件上传大小（MB）',segment,'1–64 的整数，默认 20。1 MB = 1,000,000 字节；达到后封存并排队上传，保留完整数据包，实际大小可能略超出。'),
   field('远端 IP / 网段',remote,'留空不限制。每行一个地址或 CIDR 网段，最多 32 项。'), field('端口 / 端口范围',ports,'留空不限制；设置端口会限定为 TCP/UDP，不能与 ICMP 同用。'),
   field('最长等待时间（秒）',age,'默认 60，范围 0–3600；0 表示仅按大小。首条数据写入后开始计时，达到大小或时间就封存上传；没有流量时不产生空文件。'),
   button('保存并应用', function() { var seconds = Number(age.value); if (!Number.isInteger(seconds) || seconds < 0 || seconds > 3600) throw new Error('最长等待时间必须为 0–3600 秒的整数'); var mb = Number(segment.value); if (!Number.isInteger(mb) || mb < 1 || mb > 64) throw new Error('单文件上传大小必须为 1–64 MB 的整数'); return saveSettings(JSON.stringify({ segment_mb: mb, segment_seconds: seconds, interface: iface.value, device_type: deviceType.value, devices: split(devices.value), remote: split(remote.value), ports: split(ports.value), protocol: protocol.value, snaplen: Number(snap.value), enabled: !!(latest.settings || {}).enabled })); }),
   E('h3', {}, '共享 SFTP 上传配置'),
   field('服务器', uploadHost), field('端口', uploadPort), field('账号', uploadUser), field('PCAP 目录', uploadDir),
   E('p', { 'class':'pc-muted' }, 'PCAP 与 TLS 密钥日志共用此服务器和账号；密钥日志目录仍为 /tls-keylogs。私钥保存在设备 /etc/packet-capture/id_sftp，服务器主机密钥须预先验证并写入 SSH known_hosts。更改目标会影响后续待传文件。'),
   button('保存上传设置', function() { return saveUpload(JSON.stringify({host:uploadHost.value.trim(), port:Number(uploadPort.value), user:uploadUser.value.trim(), directory:uploadDir.value.trim()})); }),
   E('p', { 'class': 'pc-muted' }, '应用配置会短暂重启抓包进程，上传队列保留；不会修改 FSD、DNS 或防火墙设置。')
  ]);
  [iface,deviceType,devices,remote,ports,protocol,snap,segment,age,lease,uploadHost,uploadPort,uploadUser,uploadDir].forEach(function(n) { n.disabled = !writable; });
  var follow = E('input', { type: 'checkbox', checked: '' }), logbox = E('pre', { 'class': 'pc-log' });
  var logs = E('section', { 'class': 'pc-hidden' }, [E('label', {}, [follow, text(' 自动滚动')]), E('p', { 'class': 'pc-muted' }, '显示当前后台进程最近 200 条日志，时间使用设备系统时区。'),logbox]);
  var panels = [summary,form,logs], tabs = [];
  ['运行概览','抓包配置','运行日志'].forEach(function(name,i) { tabs.push(E('button', { 'class': 'pc-tab', 'aria-selected': i === 0 ? 'true' : 'false', click: function() { panels.forEach(function(p,j) { p.classList.toggle('pc-hidden',j!==i); tabs[j].setAttribute('aria-selected',String(j===i)); }); } },text(name))); });
  var root = E('div', { 'class': 'pc-page' }, [E('link', { rel: 'stylesheet', href: L.resource('view/fsd/capture.css') }), E('div', { 'class': 'pc-head' }, [E('div', {}, [E('div', { 'class': 'pc-kicker' }, 'PACKET CAPTURE'),E('h2', {}, '抓包管理'),E('div', { 'class': 'pc-muted' }, 'FSD 抓包模块 · 独立进程 · SFTP 上传')]),E('div', { 'class': 'pc-actions' }, [start,stop,uploadNow,boot])]),feedback,refreshed,E('div', { 'class': 'pc-tabs' }, tabs),summary,form,logs]);
  function update(data) {
   if (data.error) throw new Error(data.error); refreshed.textContent='状态已更新 · '+new Date().toLocaleTimeString()+'（本机时间）'; latest=data;var t=data.totals || {};
   var states={offline:'后台未运行',starting:'正在启动',capturing:'正在抓包',waiting_target:'目标设备离线',waiting_link:'等待接口连接',paused_buffer:'缓存满，已暂停',stopping:'正在停止',stopped:'抓包已停止',error:'启动失败'};
   nodes.state.textContent=states[data.capture_state] || '未知';nodes.state.className='pc-number '+(data.capture_state==='capturing'?'pc-good':'pc-warn');
   nodes.state_detail.textContent='目标设备：'+({online:'在线',offline:'离线',unknown:'状态未知（不按离线处理）'}[data.target_state] || '检测中')+' · 开机自启：'+(data.autostart?'已开启':'已关闭');boot.textContent=data.autostart?'关闭自启':'开启自启';
   nodes.captured.textContent=bytes(t.captured_bytes);nodes.captured_detail.textContent=(t.packets || 0).toLocaleString()+' 个已写入数据包';
   nodes.uploaded.textContent=bytes(t.uploaded_bytes);nodes.uploaded_detail.textContent=(t.uploaded_files || 0)+' 个文件 · 失败重试 '+(t.upload_failures || 0)+' 次';
   nodes.drops.textContent=data.running?(t.kernel_dropped || 0).toLocaleString():'—';nodes.drops_detail.textContent='缓存暂停累计 '+(t.paused_seconds || 0)+' 秒；期间漏包未知';
   cache.textContent=bytes(data.cache_bytes)+' / '+bytes(data.cache_limit || 85*1024*1024);bar.style.width=Math.min(100,100*(data.cache_bytes||0)/(data.cache_limit||85*1024*1024))+'%';
   queue.textContent='待传 '+(data.queue_files||0)+' 个文件 / '+bytes(data.queue_bytes)+'；当前分段 '+bytes(data.open_bytes)+'。分段目标 '+((data.settings||{}).segment_mb||20)+' MB；最长等待 '+((data.settings||{}).segment_seconds == null ? 60 : data.settings.segment_seconds)+' 秒（0 表示关闭）。';
   upload.textContent=({unconfigured:'请配置 SFTP 上传',idle:'等待已封存文件',uploading:'正在上传',retrying:'上传失败，等待重试'})[data.upload_state] || '后台未运行';
   destination.textContent=(data.destination || '')+' · 最近成功：'+(t.last_upload || '暂无');error.textContent=data.last_error || '';
   expression.textContent=data.filter || '服务启动后显示';root.querySelector('#pc-since').textContent='累计统计起点：'+(t.since || '尚未开始')+'。计数约每 30 秒持久化，异常断电可能丢失最后一小段统计。';
   logbox.textContent=(data.logs || []).map(function(l) { return l.time+' '+l.text; }).join('\n') || '暂无日志';if(follow.checked)logbox.scrollTop=logbox.scrollHeight;
  }
  update(initial);
  poll.add(function() { return getStatus().then(update).catch(function(e) { refreshed.textContent='状态刷新失败，统计为上次成功读取值：'+e.message; nodes.state.textContent='状态未知'; nodes.state.className='pc-number pc-warn'; }); },3);
  return root;
 }
});
