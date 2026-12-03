<?php
declare(strict_types=1);

if (basename($_SERVER['SCRIPT_FILENAME'] ?? '') === 'db.php') {
    http_response_code(403);
    exit('Forbidden');
}

require_once __DIR__ . '/config.php';

function ess_connect_pdo(?array $customCfg = null): PDO
{
    $cfg = $customCfg ?? ess_get_db_config();
    $host = (string) ($cfg['host'] ?? 'localhost');
    $port = (int) ($cfg['port'] ?? 3306);
    $dbname = (string) ($cfg['dbname'] ?? '');
    $charset = (string) ($cfg['charset'] ?? 'utf8mb4');
    $user = (string) ($cfg['username'] ?? '');
    $pass = (string) ($cfg['password'] ?? '');

    $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=%s', $host, $port, $dbname, $charset);
    return new PDO($dsn, $user, $pass, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
}

function ess_ensure_schema(PDO $pdo): void
{
    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS `ess_store` (
            `store_key` VARCHAR(100) NOT NULL,
            `store_value` LONGTEXT NOT NULL,
            `updated_by` VARCHAR(120) DEFAULT NULL,
            `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (`store_key`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
    );

    $pdo->exec(
        "CREATE TABLE IF NOT EXISTS `ess_users` (
            `id` VARCHAR(80) NOT NULL,
            `username` VARCHAR(100) NOT NULL,
            `email` VARCHAR(160) NOT NULL,
            `full_name` VARCHAR(160) NOT NULL,
            `role` VARCHAR(60) NOT NULL DEFAULT 'Admin',
            `avatar_url` TEXT DEFAULT NULL,
            `password_hash` VARCHAR(255) NOT NULL,
            `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (`id`),
            UNIQUE KEY `uq_ess_users_username` (`username`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
    );
}
