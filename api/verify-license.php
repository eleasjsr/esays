<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

$raw = file_get_contents('php://input');
$body = ($raw !== false && trim($raw) !== '') ? json_decode($raw, true) : [];
if (!is_array($body)) {
    $body = [];
}

$licenseKey = strtoupper(trim((string) ($body['licenseKey'] ?? '')));
$machineId = (string) ($body['machineId'] ?? '');
$institutionName = (string) ($body['institutionName'] ?? '');

$vendorContact = [
    'name' => 'Easy School System Software Authority',
    'phone' => '+880 1923862251',
    'whatsapp' => '+880 1923862251',
    'email' => 'eleasjsr@gmail.com',
    'website' => 'https://easyschoolsystem.com',
];

$nowIso = gmdate('Y-m-d\TH:i:s\Z');

if ($licenseKey === '') {
    http_response_code(403);
    echo json_encode([
        'valid' => false,
        'status' => 'unregistered',
        'licenseKey' => '',
        'message' => 'No license key provided. Software lock engaged.',
        'machineId' => $machineId,
        'vendorContact' => $vendorContact,
    ]);
    exit;
}

$known = [
    'ESYS-2026-SCHOOL-PRO-VALID' => [
        'valid' => true,
        'status' => 'active',
        'institutionName' => $institutionName ?: 'Authorized Client Institution',
        'licenseType' => 'Pro School Edition (Commercial)',
        'expiresAt' => '2026-12-31',
        'issuedTo' => 'Licensed School Management',
        'features' => ['All Modules', 'Online Fees', 'Student Id Cards', 'Report Cards', 'WhatsApp Reminders'],
        'message' => 'License is authentic, authorized, and active.',
    ],
    'ESYS-LIFETIME-GOLD-2099' => [
        'valid' => true,
        'status' => 'active',
        'institutionName' => $institutionName ?: 'Authorized Enterprise Institution',
        'licenseType' => 'Lifetime Enterprise Edition',
        'expiresAt' => 'Lifetime (Never Expires)',
        'issuedTo' => 'Premier Enterprise Client',
        'features' => ['All Modules Unlimited', 'Database Sync', 'Offline Backup', 'Multi-Campus'],
        'message' => 'Lifetime Enterprise License is valid and authorized.',
    ],
    'ESYS-TRIAL-30DAYS-PASS' => [
        'valid' => true,
        'status' => 'active',
        'institutionName' => $institutionName ?: 'Evaluation Institute',
        'licenseType' => '30-Day Trial License',
        'expiresAt' => '2026-11-20',
        'issuedTo' => 'Trial User',
        'features' => ['Basic Core Modules'],
        'message' => 'Trial License is active.',
    ],
    'ESYS-EXPIRED-TEST-LOCK' => [
        'valid' => false,
        'status' => 'expired',
        'institutionName' => 'Unrenewed Institute',
        'licenseType' => 'Pro Edition (Expired)',
        'expiresAt' => '2024-12-31',
        'message' => 'The license subscription for this software expired on December 31, 2024. Please contact the vendor to renew.',
    ],
    'ESYS-SUSPENDED-TEST' => [
        'valid' => false,
        'status' => 'suspended',
        'institutionName' => 'Suspended Account',
        'licenseType' => 'Standard School',
        'message' => 'This software installation has been suspended by the vendor due to pending dues or policy breach.',
    ],
];

if (isset($known[$licenseKey])) {
    $res = $known[$licenseKey];
    $res['licenseKey'] = $licenseKey;
    $res['lastVerified'] = $nowIso;
    $res['machineId'] = $machineId;
    $res['vendorContact'] = $vendorContact;
    http_response_code($res['valid'] ? 200 : 403);
    echo json_encode($res);
    exit;
}

if (preg_match('/^ESYS-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/', $licenseKey) === 1) {
    http_response_code(200);
    echo json_encode([
        'valid' => true,
        'status' => 'active',
        'licenseKey' => $licenseKey,
        'institutionName' => $institutionName ?: 'Custom Licensed Institution',
        'licenseType' => 'Commercial Serial License',
        'expiresAt' => '2027-12-31',
        'issuedTo' => 'Authorized Institution Owner',
        'features' => ['All Modules'],
        'lastVerified' => $nowIso,
        'machineId' => $machineId,
        'message' => 'Custom license serial key verified.',
        'vendorContact' => $vendorContact,
    ]);
    exit;
}

http_response_code(403);
echo json_encode([
    'valid' => false,
    'status' => 'invalid',
    'licenseKey' => $licenseKey,
    'machineId' => $machineId,
    'message' => 'Invalid license key. The entered key was not recognized or authorized for this installation.',
    'vendorContact' => $vendorContact,
]);
