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
        'SERVICE' => 'enable', 'ADVERTISE_ROUTES' => '', 'ACCEPT_ROUTES' => '0', 'MANAGE_SYSTEM_ROUTES' => '1',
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

function hypha_check_update($cli) {
    $runuser = null;
    foreach (['/sbin/runuser', '/usr/sbin/runuser'] as $path) {
        if (is_executable($path)) {
            $runuser = $path;
            break;
        }
    }
    if ($runuser === null) throw new RuntimeException('系统缺少 runuser，无法以普通用户检查更新');

    $args = [$runuser, '-u', 'nobody', '--', $cli, 'update', 'check', '--channel', 'stable', '--json'];
    $stdout = tempnam('/tmp', 'hypha-update-');
    if ($stdout === false) throw new RuntimeException('无法创建更新检查临时文件');
    try {
        $command = implode(' ', array_map('escapeshellarg', $args));
        exec($command . ' 2>&1 > ' . escapeshellarg($stdout), $stderr, $code);
        if ($code !== 0) {
            $detail = trim(implode("\n", $stderr));
            throw new RuntimeException('无法检查签名更新' . ($detail !== '' ? ' · ' . $detail : ''));
        }
        $result = json_decode(file_get_contents($stdout), true);
        if (!is_array($result) || !isset($result['eligibility']['status'])) {
            throw new RuntimeException('更新检查返回了无效结果');
        }
        return $result;
    } finally {
        unlink($stdout);
    }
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
    if ($cfg['EXIT_NODE'] !== '' && !preg_match('/^[a-z0-9_][a-z0-9_.-]{0,254}$/iD', $cfg['EXIT_NODE'])) {
        throw new RuntimeException('出口节点名称或 IP 无效');
    }
}

function hypha_validate_node_name($name) {
    if (!preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/iD', $name)) throw new RuntimeException('节点名称须为 DNS 标签。');
}

function hypha_apply_live($cli, $cfg, $status, $old) {
    $changes = [
        ['--advertise-routes', $cfg['ADVERTISE_ROUTES'], implode(',', array_filter($status['advertised_routes'] ?? [], fn($route) => $route !== '0.0.0.0/0'))],
        ['--accept-routes', $cfg['ACCEPT_ROUTES'] === '1' ? 'true' : 'false', !empty($status['accept_routes']) ? 'true' : 'false'],
        ['--advertise-exit-node', $cfg['ADVERTISE_EXIT_NODE'] === '1' ? 'true' : 'false', !empty($status['advertise_exit_node']) ? 'true' : 'false'],
        ['--manage-system-routes', $cfg['MANAGE_SYSTEM_ROUTES'] === '1' ? 'true' : 'false', ($status['manage_system_routes'] ?? true) ? 'true' : 'false'],
        ['--exit-node', $cfg['EXIT_NODE'] === '' ? 'off' : $cfg['EXIT_NODE'], $status['requested_exit_node'] ?? 'off'],
    ];
    $applied = [];
    try {
        $keys = ['ADVERTISE_ROUTES', 'ACCEPT_ROUTES', 'ADVERTISE_EXIT_NODE', 'MANAGE_SYSTEM_ROUTES', 'EXIT_NODE'];
        foreach ($changes as $index => [$flag, $next, $previous]) {
            if ($cfg[$keys[$index]] === $old[$keys[$index]]) continue;
            hypha_require(hypha_exec(array_merge($cli, ['set', $flag . '=' . $next])), '无法热应用 ' . $flag);
            $applied[] = [$flag, $previous];
        }
    } catch (Throwable $error) {
        $failed = [];
        foreach (array_reverse($applied) as [$flag, $previous]) {
            if (!hypha_exec(array_merge($cli, ['set', $flag . '=' . $previous]))['ok']) $failed[] = $flag;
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
        if ($name !== '') $args[] = '--name=' . $name;
        if ($fallback !== '') $args[] = '--tcp-fallback=' . $fallback;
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
    $readOnly = in_array($action, ['status', 'logs', 'update', 'ping'], true);
    if (!in_array($action, ['status', 'logs'], true) && ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') throw new RuntimeException('POST required');
    if (!$readOnly) {
        if (!is_dir($pluginDir) && !mkdir($pluginDir, 0755, true)) throw new RuntimeException('无法创建配置目录');
        $lock = fopen($pluginDir . '/web-action.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) throw new RuntimeException('另一项操作仍在执行');
    }
    if ($action === 'logs') {
        $logs = is_file($logFile) ? hypha_exec(['tail', '-c', '262144', $logFile])['text'] : '';
        hypha_reply(['ok' => true, 'logs' => $logs]);
        exit;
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
        $mesh = $running ? (hypha_exec(array_merge($cli, ['mesh', '--json']), true)['data']['MeshSnapshot'] ?? null) : null;
        $version = is_executable($hyphactlBin) ? hypha_exec([$hyphactlBin, '--version'])['text'] : '';
        hypha_reply(['ok' => true, 'running' => $running, 'daemon_unreachable' => $processRunning && !$running,
            'has_config' => $hasConfig, 'cfg' => $cfg, 'status' => $status, 'mesh' => $mesh, 'version' => $version,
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
            foreach (['ACCEPT_ROUTES', 'ADVERTISE_EXIT_NODE', 'ENABLE_MASQUERADE', 'MANAGE_SYSTEM_ROUTES'] as $key) $next[$key] = $next[$key] === '1' ? '1' : '0';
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
                    $serviceActive = $running || $processRunning;
                    $disabling = $cfg['SERVICE'] !== $next['SERVICE'] && $next['SERVICE'] === 'disable';
                    if ($serviceActive || $next['SERVICE'] === 'enable') {
                        hypha_require(hypha_exec([$rcScript, $disabling ? 'stop' : 'restart']), '服务未能应用配置');
                    }
                } elseif ($running) {
                    // Apply fencing/NAT before announcing newly reachable routes.
                    if ($cfg['ADVERTISE_ROUTES'] !== $next['ADVERTISE_ROUTES'] || $cfg['ADVERTISE_EXIT_NODE'] !== $next['ADVERTISE_EXIT_NODE'] || $cfg['ENABLE_MASQUERADE'] !== $next['ENABLE_MASQUERADE']) {
                        hypha_require(hypha_exec([$rcScript, 'reload-nat']), '无法更新 NAT');
                    }
                    hypha_apply_live($cli, $next, $status, $cfg);
                }
            } catch (Throwable $error) {
                hypha_save_cfg($cfgFile, $cfg);
                if ($restart && $hasConfig) hypha_exec([$rcScript, ($running || $processRunning) ? 'restart' : 'stop']);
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
            if ($name !== '') hypha_validate_node_name($name);
            $message = hypha_switch_identity([$hyphactlBin, '--socket', $sockFile], $match[0], $name, $cfg['TCP_FALLBACK'], $rcScript, $nodeToml, $running);
            hypha_reply(['ok' => true, 'output' => $message]);
            break;
        case 'init':
            if ($hasConfig) throw new RuntimeException('已有网络身份，请使用切换网络。');
            $name = trim((string)($_POST['node_name'] ?? ''));
            $network = trim((string)($_POST['network_name'] ?? ''));
            $cidr = trim((string)($_POST['network_cidr'] ?? ''));
            hypha_validate_node_name($name);
            if ($network === '' || strlen($network) > 64 || preg_match('/[\x00-\x1f\x7f]/', $network)) throw new RuntimeException('网络名称无效。');
            hypha_require(hypha_exec(array_merge($cli, ['init', '--name=' . $name, '--network=' . $network, '--cidr=' . $cidr])), '无法初始化网络');
            $started = hypha_exec([$rcScript, 'start']);
            hypha_reply(['ok' => true, 'output' => $started['ok'] ? '新网络已创建' : '新网络身份已保存，服务启动失败。请查看运行日志。']);
            break;
        case 'set_subnet':
            if (!$running) throw new RuntimeException('请先启动 Hypha 服务。');
            $cidr = (string)($_POST['cidr'] ?? '');
            $enable = (string)($_POST['enabled'] ?? '');
            if (!in_array($enable, ['0', '1'], true) || !in_array($cidr, array_column($status['subnet_routes'] ?? [], 'cidr'), true)) {
                throw new RuntimeException('远端子网已变化，请刷新状态。');
            }
            hypha_require(hypha_exec(array_merge($cli, ['set', ($enable === '1' ? '--enable-subnet=' : '--disable-subnet=') . $cidr])), '无法更新远端子网');
            hypha_reply(['ok' => true, 'output' => '远端子网设置已应用']);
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
            hypha_validate_node_name($name);
            $result = hypha_require(hypha_exec(array_merge($cli, ['invite', '--name=' . $name, '--json']), true), '无法签发邀请码');
            hypha_reply(['ok' => true, 'invite' => $result['data']['Invite'] ?? null]);
            break;
        case 'update':
            $update = hypha_check_update($hyphactlBin);
            hypha_reply(['ok' => true, 'update' => $update,
                'output' => ($update['eligibility']['status'] ?? '') === 'current' ? '当前已是最新版本' : '']);
            break;
        default:
            throw new RuntimeException('未知操作');
    }
} catch (Throwable $error) {
    hypha_reply(['ok' => false, 'error' => $error->getMessage()]);
}
