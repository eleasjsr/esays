<?php
declare(strict_types=1);

require_once __DIR__ . '/api/db.php';

function ess_h(string $v): string
{
    return htmlspecialchars($v, ENT_QUOTES, 'UTF-8');
}

function ess_is_local_env(): bool
{
    $host = strtolower((string) ($_SERVER['HTTP_HOST'] ?? ''));
    $addr = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    return strpos($host, 'localhost') === 0
        || strpos($host, '127.0.0.1') === 0
        || $addr === '127.0.0.1'
        || $addr === '::1';
}

// Check if already installed and initialized with a Site Owner account
$alreadyLocked = false;
$cfg = ess_get_db_config();
if ($cfg['configured']) {
    try {
        $pdoCheck = ess_connect_pdo($cfg);
        ess_ensure_schema($pdoCheck);
        $cnt = (int) $pdoCheck->query("SELECT COUNT(*) FROM `ess_users`")->fetchColumn();
        if ($cnt > 0) {
            $alreadyLocked = true;
        }
    } catch (Throwable $e) {
        $alreadyLocked = false;
    }
}

$isLocal = ess_is_local_env();
$error = '';
$success = false;

$dbHost = (string) ($_POST['db_host'] ?? ($cfg['host'] ?: 'localhost'));
$dbPort = (int) ($_POST['db_port'] ?? ($cfg['port'] ?: 3306));
$dbName = trim((string) ($_POST['db_name'] ?? ($cfg['dbname'] ?: ($isLocal ? 'easy_school_db' : ''))));
$dbUser = trim((string) ($_POST['db_user'] ?? ($cfg['username'] ?: ($isLocal ? 'root' : ''))));
$dbPass = (string) ($_POST['db_pass'] ?? '');
$ownerUsername = trim((string) ($_POST['owner_username'] ?? 'owner'));
$ownerEmail = trim((string) ($_POST['owner_email'] ?? 'eleasjsr@gmail.com'));
$ownerPassword = (string) ($_POST['owner_password'] ?? '');

if (!$alreadyLocked && strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')) === 'POST') {
    if ($dbName === '' || $dbUser === '' || $ownerUsername === '' || $ownerPassword === '') {
        $error = 'অনুগ্রহ করে ডাটাবেজের নাম, ইউজারনেম এবং Site Owner পাসওয়ার্ড পূরণ করুন।';
    } elseif (preg_match('/^[a-zA-Z0-9_]+$/', $dbName) !== 1) {
        $error = 'ডাটাবেজের নামে শুধু ইংরেজি অক্ষর, সংখ্যা ও আন্ডারস্কোর (_) ব্যবহার করুন।';
    } elseif (strlen($ownerPassword) < 6) {
        $error = 'নিরাপত্তার জন্য Site Owner পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে।';
    } else {
        $testCfg = [
            'host' => $dbHost !== '' ? $dbHost : 'localhost',
            'port' => $dbPort > 0 ? $dbPort : 3306,
            'dbname' => $dbName,
            'username' => $dbUser,
            'password' => $dbPass,
            'charset' => 'utf8mb4',
        ];
        try {
            // Attempt to auto-create database cleanly on XAMPP / local MySQL if missing
            try {
                $pdo = ess_connect_pdo($testCfg);
            } catch (PDOException $connectEx) {
                $dsnNoDb = sprintf('mysql:host=%s;port=%d;charset=utf8mb4', $testCfg['host'], $testCfg['port']);
                $bootPdo = new PDO($dsnNoDb, $testCfg['username'], $testCfg['password'], [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                ]);
                $bootPdo->exec("CREATE DATABASE IF NOT EXISTS `{$dbName}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
                $pdo = ess_connect_pdo($testCfg);
            }

            ess_ensure_schema($pdo);

            $ownerHash = password_hash($ownerPassword, PASSWORD_BCRYPT);
            $stmt = $pdo->prepare(
                'INSERT INTO `ess_users` (`id`, `username`, `email`, `full_name`, `role`, `avatar_url`, `password_hash`)
                 VALUES (?, ?, ?, ?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE
                   `email` = VALUES(`email`),
                   `role` = VALUES(`role`),
                   `password_hash` = VALUES(`password_hash`)'
            );
            $stmt->execute([
                'usr-owner-1',
                $ownerUsername,
                $ownerEmail !== '' ? $ownerEmail : 'owner@institute.gov.bd',
                'Site Owner',
                'Site Owner',
                '',
                $ownerHash,
            ]);

            $initialUsers = json_encode([
                [
                    'id' => 'usr-owner-1',
                    'username' => $ownerUsername,
                    'email' => $ownerEmail !== '' ? $ownerEmail : 'owner@institute.gov.bd',
                    'fullName' => 'Site Owner',
                    'role' => 'Site Owner',
                    'passwordHash' => '********',
                ],
            ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

            $storeStmt = $pdo->prepare(
                'INSERT INTO `ess_store` (`store_key`, `store_value`, `updated_by`, `updated_at`)
                 VALUES (?, ?, ?, NOW())
                 ON DUPLICATE KEY UPDATE
                   `store_value` = VALUES(`store_value`),
                   `updated_by` = VALUES(`updated_by`),
                   `updated_at` = NOW()'
            );
            $storeStmt->execute(['ucti_users', $initialUsers, $ownerUsername]);

            $configExport = "<?php\nreturn " . var_export($testCfg, true) . ";\n";
            if (@file_put_contents(__DIR__ . '/api/config.local.php', $configExport, LOCK_EX) === false) {
                $error = 'ডাটাবেজ তৈরি হয়েছে, তবে api/config.local.php ফাইলে রাইট করার পারমিশন নেই। অনুগ্রহ করে ফাইল পারমিশন চেক করুন অথবা api/config.example.php কপি করে api/config.local.php তৈরি করুন।';
            } else {
                $success = true;
                $alreadyLocked = true;
            }
        } catch (Throwable $e) {
            $error = 'MySQL ডাটাবেজে সংযোগ করা যায়নি: ' . $e->getMessage();
        }
    }
}
?><!doctype html>
<html lang="bn">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Easy School Sys — XAMPP & PHP Setup Installer</title>
  <style>
    body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,#0f172a,#3b0764);font-family:system-ui,-apple-system,sans-serif;padding:20px;color:#0f172a}
    .card{background:#fff;max-width:540px;width:100%;border-radius:18px;box-shadow:0 25px 50px -12px rgba(0,0,0,.45);overflow:hidden}
    .head{background:linear-gradient(135deg,#581c87,#7e22ce);color:#fff;padding:22px 24px}
    .head h1{margin:0;font-size:20px;font-weight:800}
    .head p{margin:6px 0 0;font-size:13px;color:#e9d5ff}
    .body{padding:24px;display:flex;flex-direction:column;gap:14px}
    label{display:block;font-size:12px;font-weight:700;color:#334155;margin-bottom:5px}
    input{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cbd5e1;border-radius:10px;font-size:14px}
    input:focus{outline:none;border-color:#7e22ce;box-shadow:0 0 0 3px rgba(126,34,206,.15)}
    .grid{display:grid;grid-template-columns:1fr 110px;gap:12px}
    .btn{display:inline-block;text-align:center;width:100%;padding:12px 18px;background:#7e22ce;color:#fff;font-weight:700;border:none;border-radius:12px;font-size:14px;cursor:pointer;text-decoration:none}
    .btn:hover{background:#6b21a8}
    .alert{padding:12px 14px;border-radius:10px;font-size:13px;line-height:1.55}
    .err{background:#fef2f2;border:1px solid #fecaca;color:#991b1b}
    .ok{background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46}
    .info{background:#eff6ff;border:1px solid #bfdbfe;color:#1e3a8a}
    .sep{border-top:1px solid #e2e8f0;margin:6px 0;padding-top:12px;font-size:12px;font-weight:800;color:#6b21a8;text-transform:uppercase}
  </style>
</head>
<body>
  <div class="card">
    <div class="head">
      <h1>Easy School Sys — XAMPP & PHP Installer</h1>
      <p>লোকাল পিসি (XAMPP) অথবা লাইভ PHP সার্ভারে MySQL ডাটাবেজ সংযোগ সেটআপ</p>
    </div>
    <div class="body">
      <?php if ($success): ?>
        <div class="alert ok">
          <strong>✅ XAMPP / MySQL ডাটাবেজ ইনস্টলেশন সফল হয়েছে!</strong><br />
          ডাটাবেজ (<code><?php echo ess_h($dbName); ?></code>) এবং সব টেবিল প্রস্তুত। এখন আপনার তৈরি করা Site Owner ইউজারনেম ও পাসওয়ার্ড দিয়ে লগইন করতে পারবেন।
        </div>
        <a class="btn" href="./index.html">অ্যাপ্লিকেশন ওপেন করুন →</a>
      <?php elseif ($alreadyLocked): ?>
        <div class="alert ok">
          <strong>🔒 ইনস্টলার ইতিমধ্যে সম্পন্ন ও লক করা আছে</strong><br />
          আপনার MySQL ডাটাবেজ সক্রিয় রয়েছে। পুনরায় সেটআপ করতে চাইলে ফোল্ডার থেকে <code>api/config.local.php</code> ফাইলটি সরিয়ে পেজ রিফ্রেশ করুন।
        </div>
        <a class="btn" href="./index.html">মূল সাইটে যান →</a>
      <?php else: ?>
        <?php if ($isLocal): ?>
          <div class="alert info">
            <strong>💡 XAMPP দ্রুত সেটআপ:</strong> XAMPP Control Panel থেকে <strong>Apache</strong> ও <strong>MySQL</strong> চালু রাখুন। নিচে ডিফল্ট XAMPP তথ্য বসানো আছে — ডাটাবেজ না থাকলে এটি স্বয়ংক্রিয়ভাবে তৈরি হয়ে যাবে।
          </div>
        <?php endif; ?>
        <?php if ($error !== ''): ?>
          <div class="alert err"><?php echo ess_h($error); ?></div>
        <?php endif; ?>
        <form method="post" style="display:flex;flex-direction:column;gap:12px">
          <div class="grid">
            <div>
              <label for="db_host">Database Host</label>
              <input id="db_host" name="db_host" value="<?php echo ess_h($dbHost); ?>" required />
            </div>
            <div>
              <label for="db_port">Port</label>
              <input id="db_port" name="db_port" type="number" value="<?php echo ess_h((string) $dbPort); ?>" required />
            </div>
          </div>
          <div>
            <label for="db_name">MySQL Database Name</label>
            <input id="db_name" name="db_name" placeholder="যেমন: easy_school_db" value="<?php echo ess_h($dbName); ?>" required />
          </div>
          <div>
            <label for="db_user">MySQL Username</label>
            <input id="db_user" name="db_user" placeholder="XAMPP-এ ডিফল্ট: root" value="<?php echo ess_h($dbUser); ?>" required />
          </div>
          <div>
            <label for="db_pass">MySQL Password (XAMPP-এ সাধারণত খালি রাখুন)</label>
            <input id="db_pass" name="db_pass" type="password" placeholder="XAMPP ডিফল্টে খালি রাখুন" />
          </div>

          <div class="sep">Site Owner Account Setup</div>
          <div>
            <label for="owner_username">Owner Username</label>
            <input id="owner_username" name="owner_username" value="<?php echo ess_h($ownerUsername); ?>" required />
          </div>
          <div>
            <label for="owner_email">Owner Email</label>
            <input id="owner_email" name="owner_email" type="email" value="<?php echo ess_h($ownerEmail); ?>" required />
          </div>
          <div>
            <label for="owner_password">Owner Password (কমপক্ষে ৬ অক্ষর)</label>
            <input id="owner_password" name="owner_password" type="password" minlength="6" placeholder="লগইন করার জন্য পাসওয়ার্ড দিন" required />
          </div>

          <button class="btn" type="submit">ডাটাবেজ কানেক্ট ও ইনস্টল করুন</button>
        </form>
      <?php endif; ?>
    </div>
  </div>
</body>
</html>
