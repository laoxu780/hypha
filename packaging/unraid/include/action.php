<?php
// Unraid WebGUI endpoint. The platform validates the CSRF token on POST requests.
header('Content-Type: application/json; charset=utf-8');

$pluginDir = '/boot/config/plugins/hypha';
$cfgFile = $pluginDir . '/hypha.cfg';
$nodeToml = $pluginDir . '/node.toml';
$rcScript = '/etc/rc.d/rc.hypha';
$hyphactlBin = '/usr/local/bin/hyphactl';
$sockFile = '/var/run/hypha.sock';
$pidFile = '/var/run/hypha.pid';
$logFile = '/var/log/hypha.log';

function hypha_reply($data) {
    echo json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE);
}

function hypha_load_cfg($cfgFile) {
    $defaults = [
        'SERVICE' => 'enable', 'ADVERTISE_ROUTES' => '', 'ACCEPT_ROUTES' => '0',
        'ENABLE_MASQUERADE' => '1', 'API_LISTEN' => '', 'DNS_LISTEN' => '',
        'TCP_FALLBACK' => '', 'ADVERTISE_EXIT_NODE' => '0', 'EXIT_NODE' => '',
    ];
    $parsed = is_file($cfgFile) ? @parse_ini_file($cfgFile, false, INI_SCANNER_RAW) : [];
    if (!is_array($parsed)) throw new RuntimeException('无法读取 hypha.cfg');
    return array_replace($defaults, array_intersect_key($parsed, $defaults));
}

function hypha_atomic_write($path, $contents) {
    $temp = tempnam(dirname($path), '.hypha-');
    if ($temp === false) throw new RuntimeException('无法创建临时配置文件');
    try {
        if (!chmod($temp, 0600) || file_put_contents($temp, $contents) !== strlen($contents) || !rename($temp, $path)) {
            throw new RuntimeException('无法保存 ' . basename($path));
        }
    } finally {
        if (is_file($temp)) unlink($temp);
    }
}

function hypha_save_cfg($cfgFile, $data) {
    $lines = [];
    foreach ($data as $key => $value) {
        if (strpbrk($value, "\"\\\n\r\$`\0") !== false) throw new RuntimeException('设置中包含非法字符');
        $lines[] = $key . '="' . $value . '"';
    }
    hypha_atomic_write($cfgFile, implode("\n", $lines) . "\n");
}

function hypha_exec($args, $json = false) {
    $command = implode(' ', array_map('escapeshellarg', $args));
    $output = [];
    $code = 0;
    exec($command . ($json ? ' 2>/dev/null' : ' 2>&1'), $output, $code);
    $text = implode("\n", $output);
    return ['ok' => $code === 0, 'text' => $text, 'data' => $json ? json_decode($text, true) : null];
}

function hypha_require($result, $message) {
    if (!$result['ok']) {
        $detail = $result['data']['Error']['message'] ?? $result['text'];
        throw new RuntimeException($detail === '' ? $message : $message . ' · ' . $detail);
    }
    return $result;
}

function hypha_pending_restart($old, $next) {
    foreach (['SERVICE', 'DNS_LISTEN', 'TCP_FALLBACK', 'API_LISTEN'] as $key) {
        if ($old[$key] !== $next[$key]) return true;
    }
    return false;
}

function hypha_validate($cfg) {
    foreach (explode(',', $cfg['ADVERTISE_ROUTES']) as $route) {
        $route = trim($route);
        if ($route === '') continue;
        $parts = explode('/', $route);
        if (count($parts) !== 2 || !filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
            || !ctype_digit($parts[1]) || (int)$parts[1] < 1 || (int)$parts[1] > 32) {
            throw new RuntimeException('无效的 IPv4 子网：' . $route);
        }
    }
    foreach (['DNS_LISTEN', 'TCP_FALLBACK', 'API_LISTEN'] as $key) {
        if ($cfg[$key] === '') continue;
        if (!preg_match('/^(\[[0-9a-f:.]+\]|[0-9.]+):([0-9]+)$/iD', $cfg[$key], $parts)
            || !filter_var(trim($parts[1], '[]'), FILTER_VALIDATE_IP) || (int)$parts[2] < 1 || (int)$parts[2] > 65535) {
            throw new RuntimeException($key . ' 必须为有效的 IP:端口');
        }
    }
    if ($cfg['EXIT_NODE'] !== '' && !preg_match('/^[a-z0-9_.-]{1,255}$/iD', $cfg['EXIT_NODE'])) {
        throw new RuntimeException('出口节点名称或 IP 无效');
    }
}

function hypha_apply_live($cli, $cfg, $status, $old) {
    $changes = [
        ['--advertise-routes', $cfg['ADVERTISE_ROUTES'], implode(',', array_filter($status['advertised_routes'] ?? [], fn($route) => $route !== '0.0.0.0/0'))],
        ['--accept-routes', $cfg['ACCEPT_ROUTES'] === '1' ? 'true' : 'false', !empty($status['accept_routes']) ? 'true' : 'false'],
        ['--advertise-exit-node', $cfg['ADVERTISE_EXIT_NODE'] === '1' ? 'true' : 'false', !empty($status['advertise_exit_node']) ? 'true' : 'false'],
        ['--exit-node', $cfg['EXIT_NODE'] === '' ? 'off' : $cfg['EXIT_NODE'], $status['requested_exit_node'] ?? 'off'],
    ];
    $applied = [];
    try {
        $keys = ['ADVERTISE_ROUTES', 'ACCEPT_ROUTES', 'ADVERTISE_EXIT_NODE', 'EXIT_NODE'];
        foreach ($changes as $index => [$flag, $next, $previous]) {
            if ($cfg[$keys[$index]] === $old[$keys[$index]]) continue;
            hypha_require(hypha_exec(array_merge($cli, ['set', $flag, $next])), '无法热应用 ' . $flag);
            $applied[] = [$flag, $previous];
        }
    } catch (Throwable $error) {
        $failed = [];
        foreach (array_reverse($applied) as [$flag, $previous]) {
            if (!hypha_exec(array_merge($cli, ['set', $flag, $previous]))['ok']) $failed[] = $flag;
        }
        if ($failed) throw new RuntimeException($error->getMessage() . '；回滚失败 ' . implode(', ', $failed));
        throw $error;
    }
}

function hypha_switch_identity($cli, $token, $name, $fallback, $rcScript, $nodeToml, $running) {
    $stage = tempnam(dirname($nodeToml), '.join-');
    if ($stage === false) throw new RuntimeException('无法暂存入网配置');
    unlink($stage);
    try {
        $args = array_merge($cli, ['--config', $stage, 'join', $token]);
        if ($name !== '') array_push($args, '--name', $name);
        if ($fallback !== '') array_push($args, '--tcp-fallback', $fallback);
        hypha_require(hypha_exec($args), '无法加入网络');
        $original = is_file($nodeToml) ? file_get_contents($nodeToml) : null;
        if ($original === false) throw new RuntimeException('无法读取原有身份');
        if ($original !== null) hypha_atomic_write($nodeToml . '.bak', $original);
        if (!rename($stage, $nodeToml)) throw new RuntimeException('无法启用新身份');
        $start = hypha_exec([$rcScript, 'restart']);
        if ($start['ok']) return $start['text'];
        if ($original !== null) {
            hypha_atomic_write($nodeToml, $original);
            hypha_require(hypha_exec([$rcScript, $running ? 'restart' : 'stop']), '新身份启动失败，恢复原有服务状态也失败');
        } else {
            if (!rename($nodeToml, $nodeToml . '.pending')) throw new RuntimeException('新身份启动失败，无法移回待启用配置');
        }
        throw new RuntimeException('新身份启动失败，已保留可恢复的配置 · ' . $start['text']);
    } finally {
        if (is_file($stage)) unlink($stage);
    }
}

try {
    $action = (string)($_POST['action'] ?? $_GET['action'] ?? 'status');
    $cli = [$hyphactlBin, '--config', $nodeToml, '--socket', $sockFile];
    if ($action !== 'status' && ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') throw new RuntimeException('POST required');
    if ($action !== 'status') {
        if (!is_dir($pluginDir) && !mkdir($pluginDir, 0755, true)) throw new RuntimeException('无法创建配置目录');
        $lock = fopen($pluginDir . '/web-action.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) throw new RuntimeException('另一项操作仍在执行');
    }
    $status = null;
    $pid = is_file($pidFile) ? (int)file_get_contents($pidFile) : 0;
    $processRunning = $pid > 1 && is_dir("/proc/$pid");
    if (file_exists($sockFile)) {
        $probe = hypha_exec(array_merge($cli, ['status', '--json']), true);
        $status = $probe['data']['Status'] ?? null;
    }
    $running = is_array($status);
    $hasConfig = is_file($nodeToml);
    $cfg = hypha_load_cfg($cfgFile);
    if ($action === 'status') {
        $acl = $running ? (hypha_exec(array_merge($cli, ['acl', 'status', '--json']), true)['data']['AclStatus'] ?? null) : null;
        $identity = $hasConfig ? hypha_exec(array_merge($cli, ['whoami', '--json']), true)['data'] : null;
        $logs = is_file($logFile) ? hypha_exec(['tail', '-n', '100', $logFile])['text'] : '';
        $version = is_executable($hyphactlBin) ? hypha_exec([$hyphactlBin, '--version'])['text'] : '';
        hypha_reply(['ok' => true, 'running' => $running, 'daemon_unreachable' => $processRunning && !$running,
            'has_config' => $hasConfig, 'cfg' => $cfg, 'status' => $status, 'logs' => $logs, 'version' => $version,
            'can_invite' => $running && !empty($identity['has_ca_key']), 'acl' => $acl]);
        exit;
    }
    switch ($action) {
        case 'save':
            $next = $cfg;
            foreach (array_keys($cfg) as $key) {
                if (array_key_exists($key, $_POST)) $next[$key] = trim((string)$_POST[$key]);
            }
            $next['SERVICE'] = $next['SERVICE'] === 'disable' ? 'disable' : 'enable';
            foreach (['ACCEPT_ROUTES', 'ADVERTISE_EXIT_NODE', 'ENABLE_MASQUERADE'] as $key) $next[$key] = $next[$key] === '1' ? '1' : '0';
            hypha_validate($next);
            if ($next === $cfg) { hypha_reply(['ok' => true, 'output' => '配置没有变更', 'cfg' => $cfg]); exit; }
            $restart = hypha_pending_restart($cfg, $next);
            if ($restart && $hasConfig && ($_POST['confirm_restart'] ?? '') !== '1') {
                hypha_reply(['ok' => false, 'restart_required' => true, 'error' => '应用此设置需要重新启动或停止后台服务。']);
                exit;
            }
            if (!$restart && $processRunning && !$running) throw new RuntimeException('后台进程在线但无法连接控制套接字，请先排查后台服务');
            hypha_save_cfg($cfgFile, $next);
            try {
                if ($restart && $hasConfig) {
                    $command = $next['SERVICE'] === 'disable' ? 'stop' : 'restart';
                    hypha_require(hypha_exec([$rcScript, $command]), '服务未能应用配置');
                } elseif ($running) {
                    // Apply fencing/NAT before announcing newly reachable routes.
                    if ($cfg['ADVERTISE_ROUTES'] !== $next['ADVERTISE_ROUTES'] || $cfg['ADVERTISE_EXIT_NODE'] !== $next['ADVERTISE_EXIT_NODE'] || $cfg['ENABLE_MASQUERADE'] !== $next['ENABLE_MASQUERADE']) {
                        hypha_require(hypha_exec([$rcScript, 'reload-nat']), '无法更新 NAT');
                    }
                    hypha_apply_live($cli, $next, $status, $cfg);
                }
            } catch (Throwable $error) {
                hypha_save_cfg($cfgFile, $cfg);
                if ($restart && $hasConfig) hypha_exec([$rcScript, $running ? 'restart' : 'stop']);
                elseif ($running && ($cfg['ADVERTISE_ROUTES'] !== $next['ADVERTISE_ROUTES'] || $cfg['ADVERTISE_EXIT_NODE'] !== $next['ADVERTISE_EXIT_NODE'] || $cfg['ENABLE_MASQUERADE'] !== $next['ENABLE_MASQUERADE'])) hypha_exec([$rcScript, 'reload-nat']);
                throw $error;
            }
            hypha_reply(['ok' => true, 'output' => $running && !$restart ? '配置已保存并热应用' : '配置已保存', 'cfg' => $next]);
            break;
        case 'start':
        case 'stop':
        case 'restart':
            $result = hypha_require(hypha_exec([$rcScript, $action]), '服务操作失败');
            hypha_reply(['ok' => true, 'output' => $result['text']]);
            break;
        case 'join':
            if ($hasConfig && ($_POST['confirm_switch'] ?? '') !== '1') throw new RuntimeException('请确认切换网络');
            if (!preg_match('/\bhypha[12]_[A-Za-z0-9_-]+/', (string)($_POST['token'] ?? ''), $match)) throw new RuntimeException('请粘贴有效的 Hypha 邀请码');
            $name = trim((string)($_POST['node_name'] ?? ''));
            $message = hypha_switch_identity([$hyphactlBin, '--socket', $sockFile], $match[0], $name, $cfg['TCP_FALLBACK'], $rcScript, $nodeToml, $running);
            hypha_reply(['ok' => true, 'output' => $message]);
            break;
        case 'ping':
            $target = trim((string)($_POST['target'] ?? ''));
            if (!preg_match('/^[a-z0-9_.-]{1,255}$/iD', $target) || $target[0] === '-') throw new RuntimeException('目标节点无效');
            $ping = hypha_exec(array_merge($cli, ['ping', '-c', '3', '--json', '--', $target]), true);
            if (!isset($ping['data']['summary'])) hypha_require($ping, 'Ping 失败');
            hypha_reply(['ok' => true, 'ping' => $ping['data']]);
            break;
        case 'invite':
            $name = trim((string)($_POST['name'] ?? ''));
            $result = hypha_require(hypha_exec(array_merge($cli, ['invite', '--name', $name, '--json']), true), '无法签发邀请码');
            hypha_reply(['ok' => true, 'invite' => $result['data']['Invite'] ?? null]);
            break;
        case 'update':
            $result = hypha_require(hypha_exec(['/usr/sbin/runuser', '-u', 'nobody', '--', $hyphactlBin, 'update', 'check', '--channel', 'stable', '--json'], true), '无法检查签名更新');
            hypha_reply(['ok' => true, 'update' => $result['data']]);
            break;
        default:
            throw new RuntimeException('未知操作');
    }
} catch (Throwable $error) {
    hypha_reply(['ok' => false, 'error' => $error->getMessage()]);
}
