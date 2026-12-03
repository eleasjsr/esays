<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

require_once __DIR__ . '/db.php';

$isHttps = (
    (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ||
    (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https')
);

if (session_status() === PHP_SESSION_NONE) {
    session_name('ess_session');
    session_set_cookie_params([
        'lifetime' => 86400 * 7,
        'path' => '/',
        'secure' => $isHttps,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

function ess_json_out(int $status, array $payload): void
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function ess_read_json_body(): array
{
    $raw = file_get_contents('php://input');
    if ($raw === false || trim($raw) === '') {
        return [];
    }
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : [];
}

function ess_verify_same_origin(): void
{
    $host = strtolower((string) ($_SERVER['HTTP_HOST'] ?? ''));
    $origin = (string) ($_SERVER['HTTP_ORIGIN'] ?? '');
    if ($origin !== '') {
        $parsedHost = strtolower((string) parse_url($origin, PHP_URL_HOST));
        $parsedPort = parse_url($origin, PHP_URL_PORT);
        $originAuthority = $parsedPort ? ($parsedHost . ':' . $parsedPort) : $parsedHost;
        $hostOnly = explode(':', $host)[0];
        if ($parsedHost !== '' && $originAuthority !== $host && $parsedHost !== $hostOnly) {
            ess_json_out(403, ['ok' => false, 'error' => 'Cross-origin request blocked']);
        }
    }
}

function ess_require_auth(): array
{
    if (empty($_SESSION['ess_user']) || !is_array($_SESSION['ess_user'])) {
        ess_json_out(401, ['ok' => false, 'error' => 'Authentication required']);
    }
    return $_SESSION['ess_user'];
}

function ess_require_csrf(): void
{
    ess_verify_same_origin();
    $sessionToken = (string) ($_SESSION['ess_csrf'] ?? '');
    $headerToken = (string) ($_SERVER['HTTP_X_ESS_CSRF'] ?? '');
    if ($sessionToken === '' || $headerToken === '' || !hash_equals($sessionToken, $headerToken)) {
        ess_json_out(403, ['ok' => false, 'error' => 'Invalid CSRF token']);
    }
}

function ess_is_password_hash(string $val): bool
{
    return substr($val, 0, 4) === '$2y$' || substr($val, 0, 4) === '$2a$' || substr($val, 0, 7) === '$argon2';
}

function ess_can_write_key(string $role, string $key): bool
{
    $r = strtolower(trim($role));
    if ($r === 'site owner') {
        return true;
    }
    $ownerOnlyKeys = [
        'easy_school_license_key',
        'easy_school_client_installations',
    ];
    if (in_array($key, $ownerOnlyKeys, true)) {
        return false;
    }
    if ($r === 'admin') {
        return true;
    }
    $adminOnlyKeys = [
        'ucti_roles',
        'ucti_users',
        'ucti_backups',
        'ucti_institute_settings',
        'ucti_landing_config',
        'ucti_site_settings',
        'ucti_sms_settings',
        'ucti_whatsapp_auto_settings',
    ];
    if (in_array($key, $adminOnlyKeys, true)) {
        return false;
    }
    return in_array($r, ['teacher', 'accountant', 'staff'], true);
}

$PUBLIC_KEYS = [
    'ucti_institute_settings',
    'ucti_landing_config',
    'ucti_site_settings',
    'ucti_subjects',
    'ucti_class_sessions',
    'ucti_academic_calendar',
    'ucti_marks_distributions',
];

$PRIVATE_KEYS = [
    'ucti_students',
    'ucti_fee_transactions',
    'ucti_attendance',
    'ucti_results',
    'ucti_accounts',
    'ucti_roles',
    'ucti_users',
    'ucti_backups',
    'ucti_admission_applications',
    'ucti_online_payments',
    'ucti_sms_settings',
    'ucti_sms_logs',
    'ucti_whatsapp_auto_settings',
    'ucti_whatsapp_reminder_logs',
    'ess_daily_tasks',
    'easy_school_license_key',
    'easy_school_client_installations',
];

$ALL_KEYS = array_merge($PUBLIC_KEYS, $PRIVATE_KEYS);

$action = (string) ($_GET['action'] ?? 'health');
$method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));

$cfg = ess_get_db_config();
if (!$cfg['configured']) {
    if ($action === 'health' || $action === 'session') {
        ess_json_out(200, [
            'ok' => true,
            'mode' => 'php-mysql',
            'configured' => false,
            'initialized' => false,
            'authenticated' => false,
        ]);
    }
    ess_json_out(503, [
        'ok' => false,
        'mode' => 'php-mysql',
        'configured' => false,
        'error' => 'Database not configured. Please open install.php first.',
    ]);
}

try {
    $pdo = ess_connect_pdo($cfg);
    ess_ensure_schema($pdo);
} catch (Throwable $e) {
    ess_json_out(500, [
        'ok' => false,
        'mode' => 'php-mysql',
        'configured' => true,
        'error' => 'Database connection failed.',
    ]);
}

if ($action === 'health') {
    $userCount = (int) $pdo->query('SELECT COUNT(*) FROM `ess_users`')->fetchColumn();
    ess_json_out(200, [
        'ok' => true,
        'mode' => 'php-mysql',
        'configured' => true,
        'initialized' => $userCount > 0,
        'authenticated' => !empty($_SESSION['ess_user']),
    ]);
}

if ($action === 'session') {
    ess_json_out(200, [
        'ok' => true,
        'mode' => 'php-mysql',
        'configured' => true,
        'authenticated' => !empty($_SESSION['ess_user']),
        'user' => $_SESSION['ess_user'] ?? null,
        'csrfToken' => $_SESSION['ess_csrf'] ?? null,
    ]);
}

if ($action === 'setup_owner') {
    if ($method !== 'POST') {
        ess_json_out(405, ['ok' => false, 'error' => 'Method not allowed']);
    }
    ess_verify_same_origin();

    $existingCount = (int) $pdo->query('SELECT COUNT(*) FROM `ess_users`')->fetchColumn();
    if ($existingCount > 0) {
        ess_json_out(403, ['ok' => false, 'error' => 'Site Owner account is already configured.']);
    }

    $body = ess_read_json_body();
    $username = trim((string) ($body['username'] ?? 'owner'));
    $email = trim((string) ($body['email'] ?? 'owner@institute.gov.bd'));
    $password = (string) ($body['password'] ?? '');
    $fullName = trim((string) ($body['fullName'] ?? 'Site Owner'));

    if ($username === '' || strlen($password) < 6) {
        ess_json_out(400, ['ok' => false, 'error' => 'Username and password (min 6 characters) are required.']);
    }

    $hash = password_hash($password, PASSWORD_BCRYPT);
    $ins = $pdo->prepare(
        'INSERT INTO `ess_users` (`id`, `username`, `email`, `full_name`, `role`, `avatar_url`, `password_hash`)
         VALUES (?, ?, ?, ?, ?, ?, ?)'
    );
    $ins->execute(['usr-owner-1', $username, $email, $fullName, 'Site Owner', '', $hash]);

    $safeUser = [
        'id' => 'usr-owner-1',
        'username' => $username,
        'email' => $email,
        'fullName' => $fullName,
        'role' => 'Site Owner',
        'avatarUrl' => '',
        'passwordHash' => '********',
    ];

    $storeCheck = $pdo->prepare('SELECT COUNT(*) FROM `ess_store` WHERE `store_key` = ?');
    $storeCheck->execute(['ucti_users']);
    if ((int) $storeCheck->fetchColumn() === 0) {
        $storeIns = $pdo->prepare(
            'INSERT INTO `ess_store` (`store_key`, `store_value`, `updated_by`, `updated_at`) VALUES (?, ?, ?, NOW())'
        );
        $storeIns->execute([
            'ucti_users',
            (string) json_encode([$safeUser], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            $username,
        ]);
    }

    session_regenerate_id(true);
    $_SESSION['ess_user'] = $safeUser;
    $_SESSION['ess_csrf'] = bin2hex(random_bytes(32));

    ess_json_out(200, [
        'ok' => true,
        'user' => $safeUser,
        'csrfToken' => $_SESSION['ess_csrf'],
    ]);
}

if ($action === 'login') {
    if ($method !== 'POST') {
        ess_json_out(405, ['ok' => false, 'error' => 'Method not allowed']);
    }
    ess_verify_same_origin();

    $attempts = (int) ($_SESSION['ess_login_attempts'] ?? 0);
    $lockedUntil = (int) ($_SESSION['ess_login_locked_until'] ?? 0);
    if ($lockedUntil > time()) {
        ess_json_out(429, ['ok' => false, 'error' => 'Too many login attempts. Please wait a few minutes.']);
    }

    $body = ess_read_json_body();
    $identifier = trim((string) ($body['username'] ?? ''));
    $password = (string) ($body['password'] ?? '');

    if ($identifier === '' || $password === '') {
        ess_json_out(400, ['ok' => false, 'error' => 'Username and password are required.']);
    }

    $stmt = $pdo->prepare(
        'SELECT `id`, `username`, `email`, `full_name`, `role`, `avatar_url`, `password_hash`
         FROM `ess_users`
         WHERE LOWER(`username`) = LOWER(?) OR LOWER(`email`) = LOWER(?)
         LIMIT 1'
    );
    $stmt->execute([$identifier, $identifier]);
    $row = $stmt->fetch();

    if (!$row) {
        $totalUsers = (int) $pdo->query('SELECT COUNT(*) FROM `ess_users`')->fetchColumn();
        if ($totalUsers === 0) {
            ess_json_out(409, [
                'ok' => false,
                'needsSetup' => true,
                'error' => 'প্রথমবার সাইট সেটআপ করতে Site Owner পাসওয়ার্ড নির্ধারণ করুন।',
            ]);
        }
    }

    if (!$row || !password_verify($password, (string) $row['password_hash'])) {
        $attempts++;
        $_SESSION['ess_login_attempts'] = $attempts;
        if ($attempts >= 10) {
            $_SESSION['ess_login_locked_until'] = time() + 900;
            $_SESSION['ess_login_attempts'] = 0;
        }
        ess_json_out(401, ['ok' => false, 'error' => 'Invalid User ID or Password! Please check your credentials.']);
    }

    $_SESSION['ess_login_attempts'] = 0;
    $_SESSION['ess_login_locked_until'] = 0;
    session_regenerate_id(true);

    $safeUser = [
        'id' => $row['id'],
        'username' => $row['username'],
        'email' => $row['email'],
        'fullName' => $row['full_name'],
        'role' => $row['role'],
        'avatarUrl' => $row['avatar_url'] ?: '',
        'passwordHash' => '********',
    ];

    $_SESSION['ess_user'] = $safeUser;
    $_SESSION['ess_csrf'] = bin2hex(random_bytes(32));

    ess_json_out(200, [
        'ok' => true,
        'user' => $safeUser,
        'csrfToken' => $_SESSION['ess_csrf'],
    ]);
}

if ($action === 'logout') {
    if ($method !== 'POST') {
        ess_json_out(405, ['ok' => false, 'error' => 'Method not allowed']);
    }
    ess_verify_same_origin();
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'],
            (bool) $params['secure'],
            (bool) $params['httponly']
        );
    }
    session_destroy();
    ess_json_out(200, ['ok' => true]);
}

if ($action === 'pull') {
    $scope = (string) ($_GET['scope'] ?? 'public');
    if ($scope === 'all') {
        ess_require_auth();
        $keysToFetch = $ALL_KEYS;
    } else {
        $keysToFetch = $PUBLIC_KEYS;
    }

    $placeholders = implode(',', array_fill(0, count($keysToFetch), '?'));
    $stmt = $pdo->prepare("SELECT `store_key`, `store_value` FROM `ess_store` WHERE `store_key` IN ($placeholders)");
    $stmt->execute($keysToFetch);
    $rows = $stmt->fetchAll();

    $data = [];
    foreach ($rows as $r) {
        $data[$r['store_key']] = $r['store_value'];
    }

    ess_json_out(200, [
        'ok' => true,
        'mode' => 'php-mysql',
        'scope' => $scope === 'all' ? 'all' : 'public',
        'data' => $data,
    ]);
}

function ess_sync_users_table(PDO $pdo, string $rawJson): string
{
    $users = json_decode($rawJson, true);
    if (!is_array($users)) {
        return $rawJson;
    }

    $existingHashes = [];
    $stmtAll = $pdo->query('SELECT `id`, `username`, `password_hash` FROM `ess_users`');
    foreach ($stmtAll->fetchAll() as $u) {
        $existingHashes[$u['id']] = $u['password_hash'];
        $existingHashes['u:' . strtolower((string) $u['username'])] = $u['password_hash'];
    }

    $upsert = $pdo->prepare(
        'INSERT INTO `ess_users` (`id`, `username`, `email`, `full_name`, `role`, `avatar_url`, `password_hash`)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
           `username` = VALUES(`username`),
           `email` = VALUES(`email`),
           `full_name` = VALUES(`full_name`),
           `role` = VALUES(`role`),
           `avatar_url` = VALUES(`avatar_url`),
           `password_hash` = VALUES(`password_hash`)'
    );

    $keptIds = [];
    $sanitizedUsers = [];

    foreach ($users as $u) {
        if (!is_array($u)) {
            continue;
        }
        $id = trim((string) ($u['id'] ?? ''));
        $username = trim((string) ($u['username'] ?? ''));
        if ($id === '' || $username === '') {
            continue;
        }
        $email = trim((string) ($u['email'] ?? ($username . '@institute.local')));
        $fullName = trim((string) ($u['fullName'] ?? $username));
        $role = trim((string) ($u['role'] ?? 'Admin'));
        $avatar = (string) ($u['avatarUrl'] ?? '');
        $incomingPw = (string) ($u['passwordHash'] ?? '');

        $prevHash = $existingHashes[$id] ?? ($existingHashes['u:' . strtolower($username)] ?? '');
        if ($incomingPw === '' || $incomingPw === '********') {
            $hash = $prevHash !== '' ? $prevHash : password_hash(bin2hex(random_bytes(16)), PASSWORD_BCRYPT);
        } elseif (ess_is_password_hash($incomingPw)) {
            $hash = $incomingPw;
        } else {
            $hash = password_hash($incomingPw, PASSWORD_BCRYPT);
        }

        $upsert->execute([$id, $username, $email, $fullName, $role, $avatar, $hash]);
        $keptIds[] = $id;
        $u['passwordHash'] = '********';
        $sanitizedUsers[] = $u;
    }

    if (count($keptIds) > 0) {
        $placeholders = implode(',', array_fill(0, count($keptIds), '?'));
        $del = $pdo->prepare("DELETE FROM `ess_users` WHERE `id` NOT IN ($placeholders)");
        $del->execute($keptIds);
    }

    return (string) json_encode($sanitizedUsers, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
}

if ($action === 'push') {
    if ($method !== 'POST') {
        ess_json_out(405, ['ok' => false, 'error' => 'Method not allowed']);
    }
    $user = ess_require_auth();
    ess_require_csrf();

    $body = ess_read_json_body();
    $key = (string) ($body['key'] ?? '');
    $value = $body['value'] ?? null;

    if (!in_array($key, $ALL_KEYS, true) || !is_string($value)) {
        ess_json_out(400, ['ok' => false, 'error' => 'Invalid storage key or payload']);
    }
    if (!ess_can_write_key((string) $user['role'], $key)) {
        ess_json_out(403, ['ok' => false, 'error' => 'Insufficient permissions for key: ' . $key]);
    }

    if ($key === 'ucti_users') {
        $value = ess_sync_users_table($pdo, $value);
    }

    $stmt = $pdo->prepare(
        'INSERT INTO `ess_store` (`store_key`, `store_value`, `updated_by`, `updated_at`)
         VALUES (?, ?, ?, NOW())
         ON DUPLICATE KEY UPDATE
           `store_value` = VALUES(`store_value`),
           `updated_by` = VALUES(`updated_by`),
           `updated_at` = NOW()'
    );
    $stmt->execute([$key, $value, (string) $user['username']]);

    ess_json_out(200, ['ok' => true, 'key' => $key]);
}

if ($action === 'push_batch') {
    if ($method !== 'POST') {
        ess_json_out(405, ['ok' => false, 'error' => 'Method not allowed']);
    }
    $user = ess_require_auth();
    ess_require_csrf();

    $body = ess_read_json_body();
    $items = $body['items'] ?? null;
    $onlyMissing = !empty($body['onlyMissing']);
    if (!is_array($items)) {
        ess_json_out(400, ['ok' => false, 'error' => 'Invalid batch payload']);
    }

    $existingKeys = [];
    if ($onlyMissing) {
        $rows = $pdo->query('SELECT `store_key` FROM `ess_store`')->fetchAll();
        foreach ($rows as $r) {
            $existingKeys[$r['store_key']] = true;
        }
    }

    $stmt = $pdo->prepare(
        'INSERT INTO `ess_store` (`store_key`, `store_value`, `updated_by`, `updated_at`)
         VALUES (?, ?, ?, NOW())
         ON DUPLICATE KEY UPDATE
           `store_value` = VALUES(`store_value`),
           `updated_by` = VALUES(`updated_by`),
           `updated_at` = NOW()'
    );

    $saved = [];
    foreach ($items as $key => $value) {
        $key = (string) $key;
        if (!in_array($key, $ALL_KEYS, true) || !is_string($value)) {
            continue;
        }
        if ($onlyMissing && !empty($existingKeys[$key])) {
            continue;
        }
        if (!ess_can_write_key((string) $user['role'], $key)) {
            continue;
        }
        if ($key === 'ucti_users') {
            $value = ess_sync_users_table($pdo, $value);
        }
        $stmt->execute([$key, $value, (string) $user['username']]);
        $saved[] = $key;
    }

    ess_json_out(200, ['ok' => true, 'saved' => $saved]);
}

if ($action === 'submit_admission' || $action === 'submit_payment') {
    if ($method !== 'POST') {
        ess_json_out(405, ['ok' => false, 'error' => 'Method not allowed']);
    }
    ess_verify_same_origin();

    $body = ess_read_json_body();
    $record = $body['record'] ?? null;
    if (!is_array($record)) {
        ess_json_out(400, ['ok' => false, 'error' => 'Invalid submission record']);
    }

    $targetKey = $action === 'submit_admission' ? 'ucti_admission_applications' : 'ucti_online_payments';
    $record['status'] = 'pending';
    $record['id'] = substr(trim((string) ($record['id'] ?? (($action === 'submit_admission' ? 'app-' : 'pay-') . time()))), 0, 80);

    $pdo->beginTransaction();
    try {
        $sel = $pdo->prepare('SELECT `store_value` FROM `ess_store` WHERE `store_key` = ? FOR UPDATE');
        $sel->execute([$targetKey]);
        $row = $sel->fetch();
        $list = ($row && is_string($row['store_value'])) ? json_decode($row['store_value'], true) : [];
        if (!is_array($list)) {
            $list = [];
        }

        $exists = false;
        foreach ($list as $item) {
            if (is_array($item) && ($item['id'] ?? '') === $record['id']) {
                $exists = true;
                break;
            }
        }
        if (!$exists) {
            array_unshift($list, $record);
            $list = array_slice($list, 0, 1000);
            $encoded = (string) json_encode($list, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            $ins = $pdo->prepare(
                'INSERT INTO `ess_store` (`store_key`, `store_value`, `updated_by`, `updated_at`)
                 VALUES (?, ?, ?, NOW())
                 ON DUPLICATE KEY UPDATE
                   `store_value` = VALUES(`store_value`),
                   `updated_by` = VALUES(`updated_by`),
                   `updated_at` = NOW()'
            );
            $ins->execute([$targetKey, $encoded, 'public-portal']);
        }
        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        ess_json_out(500, ['ok' => false, 'error' => 'Failed to save submission']);
    }

    ess_json_out(200, ['ok' => true, 'id' => $record['id']]);
}

ess_json_out(404, ['ok' => false, 'error' => 'Unknown action']);
