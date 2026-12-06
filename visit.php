<?php
/* Nayi Panchayat visit counter.
   POST: records one page view (time, page, referrer site, device, anonymous visitor id, member id if logged in).
   GET:  returns recent visits, only for a logged-in Super Admin or Community Admin (checked against PocketBase). */
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

$dir = dirname(__DIR__) . '/np-data';
if (!is_dir($dir)) { @mkdir($dir, 0700, true); }
$log = $dir . '/visits.jsonl';
$saltFile = $dir . '/salt.txt';
if (!is_file($saltFile)) { @file_put_contents($saltFile, bin2hex(random_bytes(16))); }
$salt = (string) @file_get_contents($saltFile);

function clip($s, $n) {
  $s = preg_replace('/[\x00-\x1F\x7F]/u', '', (string) $s);
  return function_exists('mb_substr') ? mb_substr($s, 0, $n) : substr($s, 0, $n);
}
function device($ua) {
  $ua = strtolower((string) $ua);
  if (preg_match('/bot|crawl|spider|slurp|preview|fetch|monitor/', $ua)) return 'bot';
  $os = 'other';
  if (strpos($ua, 'android') !== false) $os = 'Android';
  elseif (preg_match('/iphone|ipad|ipod/', $ua)) $os = 'iPhone';
  elseif (strpos($ua, 'windows') !== false) $os = 'Windows';
  elseif (strpos($ua, 'mac os') !== false) $os = 'Mac';
  elseif (strpos($ua, 'linux') !== false) $os = 'Linux';
  $kind = preg_match('/mobile|android|iphone/', $ua) ? 'फ़ोन' : 'कंप्यूटर';
  return $kind . ' · ' . $os;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  $raw = file_get_contents('php://input', false, null, 0, 2000);
  $in = json_decode($raw, true);
  if (!is_array($in)) { http_response_code(400); echo '{"ok":false}'; exit; }
  $d = device($_SERVER['HTTP_USER_AGENT'] ?? '');
  if ($d === 'bot') { echo '{"ok":true}'; exit; }
  if (is_file($log) && filesize($log) > 30 * 1024 * 1024) { echo '{"ok":false,"full":true}'; exit; }
  $ref = parse_url((string) ($in['r'] ?? ''), PHP_URL_HOST);
  $ip = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? ($_SERVER['REMOTE_ADDR'] ?? ''));
  $ip = trim(explode(',', $ip)[0]);
  $row = [
    't' => time(),
    'v' => clip(preg_replace('/[^a-z0-9]/i', '', (string) ($in['v'] ?? '')), 16),
    'p' => clip(preg_replace('/[^a-z0-9\-]/i', '', (string) ($in['p'] ?? '')), 30),
    'r' => clip($ref ?: '', 80),
    'm' => clip(preg_replace('/[^a-z0-9]/i', '', (string) ($in['m'] ?? '')), 20),
    'd' => $d,
    'i' => substr(hash('sha256', $salt . $ip), 0, 10),
  ];
  @file_put_contents($log, json_encode($row, JSON_UNESCAPED_UNICODE) . "\n", FILE_APPEND | LOCK_EX);
  echo '{"ok":true}';
  exit;
}

/* ---- GET: admins only ---- */
$token = $_SERVER['HTTP_X_NP_TOKEN'] ?? '';
if (!preg_match('/^[A-Za-z0-9\-_\.]{20,2000}$/', $token)) { http_response_code(401); echo '{"error":"login"}'; exit; }
$host = preg_replace('/[^a-z0-9\.\-]/i', '', $_SERVER['HTTP_HOST'] ?? 'nayipanchayat.fun');
$ch = curl_init('https://' . $host . '/api/collections/users/auth-refresh');
curl_setopt_array($ch, [
  CURLOPT_POST => true,
  CURLOPT_POSTFIELDS => '{}',
  CURLOPT_HTTPHEADER => ['Authorization: ' . $token, 'Content-Type: application/json'],
  CURLOPT_RETURNTRANSFER => true,
  CURLOPT_TIMEOUT => 10,
]);
$res = curl_exec($ch);
$code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
curl_close($ch);
$j = json_decode((string) $res, true);
$rec = is_array($j) ? ($j['record'] ?? null) : null;
if ($code !== 200 || !$rec || ($rec['status'] ?? '') !== 'approved' || !in_array($rec['role'] ?? '', ['super', 'admin'], true)) {
  http_response_code(403); echo '{"error":"admin"}'; exit;
}

$rows = [];
if (is_file($log)) {
  $size = filesize($log);
  $fh = fopen($log, 'r');
  $take = 4 * 1024 * 1024;
  if ($size > $take) { fseek($fh, $size - $take); fgets($fh); }
  while (($line = fgets($fh)) !== false) {
    $r = json_decode($line, true);
    if (is_array($r)) $rows[] = $r;
  }
  fclose($fh);
}
echo json_encode(['now' => time(), 'rows' => $rows], JSON_UNESCAPED_UNICODE);
