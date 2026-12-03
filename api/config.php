<?php
declare(strict_types=1);

if (basename($_SERVER['SCRIPT_FILENAME'] ?? '') === 'config.php') {
    http_response_code(403);
    exit('Forbidden');
}

function ess_get_db_config(): array
{
    $localFile = __DIR__ . '/config.local.php';
    $cfg = [
        'host' => getenv('DB_HOST') ?: 'localhost',
        'port' => (int) (getenv('DB_PORT') ?: 3306),
        'dbname' => getenv('DB_NAME') ?: '',
        'username' => getenv('DB_USER') ?: '',
        'password' => getenv('DB_PASS') ?: '',
        'charset' => 'utf8mb4',
        'configured' => false,
    ];

    if (is_file($localFile)) {
        $loaded = include $localFile;
        if (is_array($loaded)) {
            $cfg = array_merge($cfg, $loaded);
        }
    }

    $cfg['configured'] = !empty($cfg['dbname']) && !empty($cfg['username']);
    return $cfg;
}
