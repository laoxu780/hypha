<?php
// /usr/local/emhttp/plugins/hypha/include/action.php
// Backend AJAX handler for Unraid Hypha Mesh VPN Settings Page

header('Content-Type: application/json; charset=utf-8');

$pluginDir = '/boot/config/plugins/hypha';
$cfgFile   = $pluginDir . '/hypha.cfg';
$nodeToml  = $pluginDir . '/node.toml';
$rcScript  = '/etc/rc.d/rc.hypha';
$hyphaBin  = '/usr/local/bin/hypha';
$sockFile  = '/var/run/hypha.sock';
$pidFile   = '/var/run/hypha.pid';
$logFile   = '/var/log/hypha.log';

if (!is_dir($pluginDir)) {
    @mkdir($pluginDir, 0755, true);
}

function hypha_is_running($pidFile) {
    if (!file_exists($pidFile)) return false;
    $pid = intval(trim(@file_get_contents($pidFile)));
    return $pid > 1 && file_exists("/proc/$pid");
}

function hypha_load_cfg($cfgFile) {
    $defaults = [
        'SERVICE'           => 'enable',
        'ADVERTISE_ROUTES'  => '',
        'ACCEPT_ROUTES'     => '0',
        'ENABLE_MASQUERADE' => '1',
        'API_LISTEN'        => '',
        'DNS_LISTEN'        => '',
        'TCP_FALLBACK'      => '',
        'CONSOLE_URL'       => 'http://100.64.0.1:8080',
    ];
    if (file_exists($cfgFile)) {
        $parsed = @parse_ini_file($cfgFile);
        if (is_array($parsed)) {
            foreach ($defaults as $k => $v) {
                if (isset($parsed[$k])) {
                    $defaults[$k] = trim((string)$parsed[$k]);
                }
            }
        }
    }
    return $defaults;
}

function hypha_save_cfg($cfgFile, $data) {
    $lines = [];
    foreach ($data as $k => $v) {
        $safe = str_replace(['"', "\n", "\r", '$', '`'], '', (string)$v);
        $lines[] = $k . '="' . $safe . '"';
    }
    return file_put_contents($cfgFile, implode("\n", $lines) . "\n") !== false;
}

$action = $_REQUEST['action'] ?? 'status';

if ($action === 'status') {
    $running = hypha_is_running($pidFile);
    $hasConfig = file_exists($nodeToml);
    $statusData = null;

    if ($running && file_exists($sockFile)) {
        $cmd = escapeshellcmd($hyphaBin)
            . ' --config ' . escapeshellarg($nodeToml)
            . ' --socket ' . escapeshellarg($sockFile)
            . ' status --json 2>/dev/null';
        $raw = shell_exec($cmd);
        if ($raw) {
            $decoded = json_decode($raw, true);
            if (is_array($decoded) && isset($decoded['Status'])) {
                $statusData = $decoded['Status'];
            }
        }
    }

    $logs = '';
    if (file_exists($logFile)) {
        $logs = (string)shell_exec('tail -n 35 ' . escapeshellarg($logFile) . ' 2>/dev/null');
    }

    echo json_encode([
        'ok'         => true,
        'running'    => $running,
        'has_config' => $hasConfig,
        'cfg'        => hypha_load_cfg($cfgFile),
        'status'     => $statusData,
        'logs'       => $logs,
    ]);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    echo json_encode(['ok' => false, 'error' => 'POST required']);
    exit;
}

switch ($action) {
    case 'save':
        $cfg = hypha_load_cfg($cfgFile);
        $cfg['SERVICE']           = ($_POST['SERVICE'] ?? 'enable') === 'disable' ? 'disable' : 'enable';
        $cfg['ADVERTISE_ROUTES']  = trim((string)($_POST['ADVERTISE_ROUTES'] ?? ''));
        $cfg['ACCEPT_ROUTES']     = ($_POST['ACCEPT_ROUTES'] ?? '0') === '1' ? '1' : '0';
        $cfg['ENABLE_MASQUERADE'] = ($_POST['ENABLE_MASQUERADE'] ?? '1') === '0' ? '0' : '1';
        $cfg['API_LISTEN']        = trim((string)($_POST['API_LISTEN'] ?? ''));
        $cfg['DNS_LISTEN']        = trim((string)($_POST['DNS_LISTEN'] ?? ''));
        $cfg['TCP_FALLBACK']      = trim((string)($_POST['TCP_FALLBACK'] ?? ''));
        $cfg['CONSOLE_URL']       = trim((string)($_POST['CONSOLE_URL'] ?? 'http://100.64.0.1:8080'));

        if (!hypha_save_cfg($cfgFile, $cfg)) {
            echo json_encode(['ok' => false, 'error' => 'Failed to write hypha.cfg']);
            exit;
        }

        $out = '';
        if ($cfg['SERVICE'] === 'enable' && file_exists($nodeToml)) {
            $out = (string)shell_exec(escapeshellcmd($rcScript) . ' restart 2>&1');
        } elseif ($cfg['SERVICE'] === 'disable') {
            $out = (string)shell_exec(escapeshellcmd($rcScript) . ' stop 2>&1');
        }
        echo json_encode(['ok' => true, 'output' => trim($out)]);
        break;

    case 'start':
    case 'stop':
    case 'restart':
        $out = (string)shell_exec(escapeshellcmd($rcScript) . ' ' . escapeshellarg($action) . ' 2>&1');
        echo json_encode(['ok' => true, 'output' => trim($out)]);
        break;

    case 'join':
        $rawToken = trim((string)($_POST['token'] ?? ''));
        $nodeName = trim((string)($_POST['node_name'] ?? ''));
        if ($rawToken === '') {
            echo json_encode(['ok' => false, 'error' => '请先粘贴 hypha1_… 或 hypha2_… 邀请码']);
            exit;
        }
        // Extract the token if the user pasted a full `hypha join` command.
        $token = $rawToken;
        if (preg_match('/(hypha[12]_[A-Za-z0-9_\-]+)/', $rawToken, $m)) {
            $token = $m[1];
        }

        $cmd = escapeshellcmd($hyphaBin)
            . ' --config ' . escapeshellarg($nodeToml)
            . ' --socket ' . escapeshellarg($sockFile)
            . ' join ' . escapeshellarg($token);
        if ($nodeName !== '') {
            $cmd .= ' --name ' . escapeshellarg($nodeName);
        }
        $tcpFallback = hypha_load_cfg($cfgFile)['TCP_FALLBACK'] ?? '';
        if ($tcpFallback !== '') {
            $cmd .= ' --tcp-fallback ' . escapeshellarg($tcpFallback);
        }
        $cmd .= ' 2>&1';

        $output = [];
        $code = 0;
        exec($cmd, $output, $code);
        $joinedOut = implode("\n", $output);
        if ($code !== 0) {
            echo json_encode(['ok' => false, 'error' => $joinedOut ?: 'hypha join failed']);
            exit;
        }

        $startOut = [];
        exec(escapeshellcmd($rcScript) . ' restart 2>&1', $startOut, $code);
        $message = trim($joinedOut . "\n" . implode("\n", $startOut));
        echo json_encode($code === 0 ? ['ok' => true, 'output' => $message] : ['ok' => false, 'error' => $message]);
        break;

    default:
        echo json_encode(['ok' => false, 'error' => 'Unknown action']);
        break;
}
