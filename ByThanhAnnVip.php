<?php
declare(strict_types=1);

date_default_timezone_set('Asia/Ho_Chi_Minh');

$CFG = [
    'app_name' => 'ByThanhAnnVip',
    'admin_contact' => '@Minhhoang881',
    'admin_access_key' => getenv('APP_ADMIN_KEY') ?: 'THANHANN_ADMIN_KEY',
    'admin_create_pin' => getenv('APP_ADMIN_PIN') ?: '888888',
    'hmac_secret' => getenv('APP_HMAC_SECRET') ?: 'CHANGE_THIS_HMAC_SECRET_IN_ENV',
    'session_secret' => getenv('APP_SESSION_SECRET') ?: 'CHANGE_THIS_SESSION_SECRET_IN_ENV',
    'endpoints' => [
        'taixiu_md5' => getenv('API_TAIXIU_MD5') ?: 'https://example.com/api/taixiu-md5',
        'xoc_dia'    => getenv('API_XOC_DIA')    ?: 'https://example.com/api/xoc-dia',
        'betvip'     => getenv('API_BETVIP')     ?: 'https://example.com/api/betvip',
    ],
    'worker_interval_sec' => 3,
];

function resolve_data_dir(): string {
    $candidates = [
        '/var/data/bythanhannvip',
        __DIR__ . '/data',
        sys_get_temp_dir() . '/bythanhannvip_data',
    ];
    foreach ($candidates as $dir) {
        if (!is_dir($dir)) {
            @mkdir($dir, 0775, true);
        }
        if (is_dir($dir) && is_writable($dir)) {
            return rtrim($dir, '/');
        }
    }
    return sys_get_temp_dir();
}

$DATA_DIR = resolve_data_dir();
$FILES = [
    'licenses' => $DATA_DIR . '/license_vault.json',
    'orders'   => $DATA_DIR . '/payment_orders.json',
    'history'  => $DATA_DIR . '/session_history.json',
    'lock'     => $DATA_DIR . '/worker.lock',
];

function load_json_file(string $path, array $default = []): array {
    if (!is_file($path)) {
        return $default;
    }
    $raw = @file_get_contents($path);
    if ($raw === false || trim($raw) === '') {
        return $default;
    }
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : $default;
}

function save_json_file(string $path, array $data): bool {
    $dir = dirname($path);
    if (!is_dir($dir)) {
        @mkdir($dir, 0775, true);
    }
    $tmp = $path . '.tmp.' . getmypid();
    $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    if ($json === false) {
        return false;
    }
    if (@file_put_contents($tmp, $json, LOCK_EX) === false) {
        return false;
    }
    return @rename($tmp, $path);
}

function normalize_token(string $raw): string {
    $v = strtoupper(trim($raw));
    if ($v === '' || $v === 'CHƯA RÕ') {
        return '';
    }
    if (in_array($v, ['TAI', 'TÀI', 'T', 'OVER', 'CHAN', 'CHẴN', 'C'], true)) {
        return 'A';
    }
    if (in_array($v, ['XIU', 'XỈU', 'X', 'UNDER', 'LE', 'LẺ', 'L'], true)) {
        return 'B';
    }
    return '';
}

function format_side_label(string $code, string $mode = 'taixiu'): string {
    $m = strtolower(trim($mode));
    if ($m === 'xoc_dia' || $m === 'xocdia') {
        return $code === 'A' ? 'CHẴN' : 'LẺ';
    }
    return $code === 'A' ? 'TÀI' : 'XỈU';
}

function build_pattern_signature(array $codes, int $len = 3): string {
    $n = count($codes);
    if ($n < $len) {
        return '';
    }
    return implode('', array_slice($codes, -$len));
}

function analyze_sequence(array $items, string $mode = 'taixiu'): array {
    $codes = [];
    foreach ($items as $item) {
        $tok = normalize_token((string)$item);
        if ($tok !== '') {
            $codes[] = $tok;
        }
    }

    $total = count($codes);
    if ($total === 0) {
        return [
            'total' => 0,
            'mode' => $mode,
            'prediction' => format_side_label('A', $mode),
            'prediction_code' => 'A',
            'confidence' => 50,
            'streak' => 0,
            'last_side' => 'CHƯA RÕ',
            'pattern_3' => '',
            'pattern_4' => '',
            'alternating_score' => 0.0,
            'ratio_a' => 50.0,
            'ratio_b' => 50.0,
            'signals' => [],
            'reason' => 'Chưa có chuỗi kết quả hợp lệ, đang dùng trạng thái cân bằng mặc định.',
        ];
    }

    $lastCode = $codes[$total - 1];
    $streak = 1;
    for ($i = $total - 2; $i >= 0; $i--) {
        if ($codes[$i] === $lastCode) {
            $streak++;
        } else {
            break;
        }
    }

    // Đếm nhịp đánh xen kẽ (1-1) ở đuôi chuỗi
    $altLen = 1;
    for ($i = $total - 1; $i >= 1; $i--) {
        if ($codes[$i] !== $codes[$i - 1]) {
            $altLen++;
        } else {
            break;
        }
    }

    // Thống kê ngắn hạn (12 phiên gần nhất) và dài hạn (tối đa 100 phiên gần nhất)
    $shortSlice = array_slice($codes, -12);
    $longSlice = array_slice($codes, -100);

    $shortA = count(array_filter($shortSlice, fn($c) => $c === 'A'));
    $longA = count(array_filter($longSlice, fn($c) => $c === 'A'));
    $shortRatioA = $shortA / max(1, count($shortSlice));
    $longRatioA = $longA / max(1, count($longSlice));

    // Đối chiếu mẫu n-gram (3 và 4 phiên) trong lịch sử quá khứ
    $pat3 = build_pattern_signature($codes, 3);
    $pat4 = build_pattern_signature($codes, 4);
    $hist3A = 0; $hist3B = 0;
    for ($i = 0; $i <= $total - 4; $i++) {
        $seg3 = implode('', array_slice($codes, $i, 3));
        if ($seg3 === $pat3) {
            $next = $codes[$i + 3];
            if ($next === 'A') $hist3A++; else $hist3B++;
        }
    }

    // Điểm chấm từng nhóm tín hiệu (dương nghiêng A, âm nghiêng B)
    $scoreA = 0.0;
    $signals = [];

    // 1. Nhịp cầu bệt ngắn (1-3) theo chuỗi, bệt dài (>=4) giảm lực theo cầu hoặc xét đảo nhịp
    if ($streak >= 2 && $streak <= 3) {
        $delta = ($lastCode === 'A' ? 1 : -1) * (0.8 + $streak * 0.25);
        $scoreA += $delta;
        $signals[] = 'Bệt ngắn ' . format_side_label($lastCode, $mode) . " x{$streak}";
    } elseif ($streak >= 4) {
        $opp = $lastCode === 'A' ? 'B' : 'A';
        $delta = ($opp === 'A' ? 1 : -1) * min(1.8, 0.7 + ($streak - 3) * 0.25);
        $scoreA += $delta;
        $signals[] = 'Bệt dài ' . format_side_label($lastCode, $mode) . " x{$streak} (cảnh báo bẻ nhịp)";
    }

    // 2. Nhịp xen kẽ 1-1 liên tục (>=3 phiên đổi chiều)
    if ($altLen >= 3) {
        $nextAlt = $lastCode === 'A' ? 'B' : 'A';
        $scoreA += ($nextAlt === 'A' ? 1 : -1) * min(1.6, 0.5 + $altLen * 0.22);
        $signals[] = "Nhịp 1-1 ({$altLen} phiên đổi chiều)";
    }

    // 3. Lệch tỷ trọng ngắn hạn so với dài hạn (mean reversion nhẹ)
    $diffRatio = $shortRatioA - $longRatioA;
    if (abs($diffRatio) >= 0.15) {
        $revertCode = $diffRatio > 0 ? 'B' : 'A';
        $scoreA += ($revertCode === 'A' ? 1 : -1) * min(1.2, abs($diffRatio) * 3.0);
        $signals[] = 'Lệch nhịp 12 phiên (' . round($shortRatioA * 100) . '% A vs ' . round($longRatioA * 100) . '% dài hạn)';
    }

    // 4. Khớp mẫu 3 phiên trước đó
    $histTotal3 = $hist3A + $hist3B;
    if ($histTotal3 > 0) {
        $pA = $hist3A / $histTotal3;
        if (abs($pA - 0.5) >= 0.2) {
            $patCode = $pA > 0.5 ? 'A' : 'B';
            $scoreA += ($patCode === 'A' ? 1 : -1) * min(1.1, abs($pA - 0.5) * 2.2);
            $signals[] = "Mẫu {$pat3}: {$hist3A}/{$histTotal3} lần ra A";
        }
    }

    if (abs($scoreA) < 0.05) {
        $chosenCode = $lastCode;
        $confidence = 54;
        $reason = 'Tín hiệu trung tính, bám theo kết quả gần nhất (' . format_side_label($lastCode, $mode) . ').';
    } else {
        $chosenCode = $scoreA >= 0 ? 'A' : 'B';
        $strength = min(1.0, abs($scoreA) / 3.5);
        $confidence = (int)round(55 + $strength * 27);
        $confidence = max(52, min(82, $confidence));
        $reason = 'Ưu tiên ' . format_side_label($chosenCode, $mode) . ' dựa trên: ' . (empty($signals) ? 'nhịp tổng hợp' : implode('; ', $signals)) . '.';
    }

    return [
        'total' => $total,
        'mode' => $mode,
        'prediction' => format_side_label($chosenCode, $mode),
        'prediction_code' => $chosenCode,
        'confidence' => $confidence,
        'streak' => $streak,
        'alt_streak' => $altLen,
        'last_side' => format_side_label($lastCode, $mode),
        'pattern_3' => $pat3,
        'pattern_4' => $pat4,
        'ratio_a' => round($longRatioA * 100, 1),
        'ratio_b' => round((1.0 - $longRatioA) * 100, 1),
        'signals' => $signals,
        'reason' => $reason,
    ];
}

function fetch_feed(string $url): array {
    if ($url === '' || str_contains($url, 'example.com')) {
        return ['ok' => false, 'error' => 'Endpoint chưa cấu hình URL thật', 'data' => []];
    }
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_TIMEOUT => 8,
        CURLOPT_CONNECTTIMEOUT => 4,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_USERAGENT => 'ByThanhAnnVip/2.1',
    ]);
    $body = curl_exec($ch);
    $err = curl_error($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($body === false || $code >= 400) {
        return ['ok' => false, 'error' => $err ?: "HTTP {$code}", 'data' => []];
    }

    $decoded = json_decode($body, true);
    if (!is_array($decoded)) {
        return ['ok' => false, 'error' => 'Phản hồi không phải JSON hợp lệ', 'data' => []];
    }

    return ['ok' => true, 'error' => null, 'data' => $decoded];
}

function handle_api_request(array $CFG, array $FILES): void {
    header('Content-Type: application/json; charset=utf-8');
    $action = (string)($_REQUEST['action'] ?? 'status');

    if ($action === 'ping') {
        echo json_encode([
            'ok' => true,
            'app' => $CFG['app_name'],
            'time' => date('Y-m-d H:i:s'),
        ], JSON_UNESCAPED_UNICODE);
        return;
    }

    if ($action === 'analyze') {
        $rawSeq = $_POST['sequence'] ?? $_GET['sequence'] ?? '';
        $mode = (string)($_POST['mode'] ?? $_GET['mode'] ?? 'taixiu');
        if (is_array($rawSeq)) {
            $seq = $rawSeq;
        } else {
            $seq = preg_split('/[\s,;|]+/', (string)$rawSeq, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        }
        $result = analyze_sequence($seq, $mode);
        echo json_encode(['ok' => true, 'analysis' => $result], JSON_UNESCAPED_UNICODE);
        return;
    }

    if ($action === 'create_key') {
        $pin = (string)($_POST['pin'] ?? '');
        if (!hash_equals((string)$CFG['admin_create_pin'], $pin)) {
            http_response_code(403);
            echo json_encode(['ok' => false, 'error' => 'Mã PIN quản trị không đúng'], JSON_UNESCAPED_UNICODE);
            return;
        }
        $days = max(1, min(3650, (int)($_POST['days'] ?? 30)));
        $newKey = 'VIP-' . strtoupper(bin2hex(random_bytes(4)));
        $licenses = load_json_file($FILES['licenses'], []);
        $licenses[$newKey] = [
            'key' => $newKey,
            'created_at' => date('Y-m-d H:i:s'),
            'expires_at' => date('Y-m-d H:i:s', time() + $days * 86400),
            'active' => true,
        ];
        save_json_file($FILES['licenses'], $licenses);
        echo json_encode(['ok' => true, 'license' => $licenses[$newKey]], JSON_UNESCAPED_UNICODE);
        return;
    }

    if ($action === 'verify_key') {
        $key = strtoupper(trim((string)($_REQUEST['key'] ?? '')));
        $licenses = load_json_file($FILES['licenses'], []);
        if (!isset($licenses[$key]) || empty($licenses[$key]['active'])) {
            echo json_encode(['ok' => false, 'valid' => false, 'message' => 'Key không tồn tại hoặc đã khóa'], JSON_UNESCAPED_UNICODE);
            return;
        }
        $exp = strtotime((string)$licenses[$key]['expires_at']) ?: 0;
        $valid = $exp > time();
        echo json_encode([
            'ok' => true,
            'valid' => $valid,
            'license' => $licenses[$key],
            'message' => $valid ? 'Key còn hiệu lực' : 'Key đã hết hạn',
        ], JSON_UNESCAPED_UNICODE);
        return;
    }

    $licenses = load_json_file($FILES['licenses'], []);
    echo json_encode([
        'ok' => true,
        'app' => $CFG['app_name'],
        'contact' => $CFG['admin_contact'],
        'total_keys' => count($licenses),
        'server_time' => date('Y-m-d H:i:s'),
    ], JSON_UNESCAPED_UNICODE);
}

if (PHP_SAPI === 'cli' && in_array('--worker', $argv ?? [], true)) {
    $lockFp = @fopen($FILES['lock'], 'c+');
    if (!$lockFp || !@flock($lockFp, LOCK_EX | LOCK_NB)) {
        exit(0);
    }
    while (true) {
        $hist = load_json_file($FILES['history'], ['ticks' => []]);
        $hist['last_tick'] = date('Y-m-d H:i:s');
        save_json_file($FILES['history'], $hist);
        sleep((int)$CFG['worker_interval_sec']);
    }
}

if (isset($_REQUEST['api']) || isset($_REQUEST['action'])) {
    handle_api_request($CFG, $FILES);
    exit;
}
?>
<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title><?= htmlspecialchars($CFG['app_name'], ENT_QUOTES, 'UTF-8') ?></title>
  <style>
    * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { margin: 0; background: #0b1120; color: #f8fafc; padding: 16px; }
    .wrap { max-width: 760px; margin: 0 auto; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 16px; margin-bottom: 14px; }
    h1 { margin: 0 0 6px; font-size: 20px; }
    .muted { color: #94a3b8; font-size: 13px; }
    label { display: block; margin-top: 10px; margin-bottom: 6px; font-size: 13px; color: #cbd5e1; }
    select, input, textarea, button { width: 100%; padding: 10px 12px; border-radius: 10px; border: 1px solid #475569; font-size: 14px; }
    select, input, textarea { background: #0f172a; color: #f8fafc; }
    button { margin-top: 10px; background: #2563eb; color: #fff; border: none; font-weight: 600; cursor: pointer; }
    button:hover { background: #1d4ed8; }
    .summary-box { display: none; margin-top: 12px; background: #0f172a; border: 1px solid #334155; border-radius: 12px; padding: 14px; }
    .pick-line { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 8px; }
    .pick-badge { font-size: 18px; font-weight: 800; padding: 6px 12px; border-radius: 8px; background: #16a34a; color: #fff; }
    .conf-pill { font-size: 13px; font-weight: 700; padding: 5px 10px; border-radius: 999px; background: #1d4ed8; color: #eff6ff; }
    .meta-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; margin: 10px 0; font-size: 13px; }
    .meta-item { background: #1e293b; padding: 8px 10px; border-radius: 8px; color: #e2e8f0; }
    .reason-text { font-size: 13px; color: #cbd5e1; line-height: 1.45; margin-bottom: 10px; }
    details summary { cursor: pointer; font-size: 12px; color: #94a3b8; }
    pre { background: #020617; padding: 10px; border-radius: 8px; overflow-x: auto; font-size: 12px; color: #e2e8f0; margin-top: 8px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1><?= htmlspecialchars($CFG['app_name'], ENT_QUOTES, 'UTF-8') ?></h1>
      <div class="muted">Hỗ trợ: <?= htmlspecialchars($CFG['admin_contact'], ENT_QUOTES, 'UTF-8') ?> · Giờ máy chủ: <?= date('H:i:s d/m/Y') ?></div>
    </div>

    <div class="card">
      <strong>Phân tích chuỗi phiên &amp; báo kết quả</strong>
      <label for="modeSelect">Chế độ hiển thị nhãn</label>
      <select id="modeSelect">
        <option value="taixiu">Tài / Xỉu</option>
        <option value="xoc_dia">Chẵn / Lẻ</option>
      </select>

      <label for="seqInput">Nhập chuỗi (ví dụ: T, T, X, X, T hoặc C, L, C)</label>
      <textarea id="seqInput" rows="3" placeholder="T, T, X, X, T"></textarea>
      <button type="button" onclick="runAnalyze()">Phân tích &amp; báo kết quả</button>

      <div id="summaryBox" class="summary-box">
        <div class="pick-line">
          <div>
            <div class="muted">Đề xuất phiên tiếp theo</div>
            <div id="pickLabel" class="pick-badge">TÀI</div>
          </div>
          <div id="confBadge" class="conf-pill">Độ tin cậy: 50%</div>
        </div>
        <div id="metaGrid" class="meta-grid"></div>
        <div id="reasonText" class="reason-text"></div>
        <details>
          <summary>Xem chi tiết JSON</summary>
          <pre id="analyzeOut"></pre>
        </details>
      </div>
    </div>

    <div class="card">
      <strong>Kiểm tra / Tạo Key</strong>
      <label for="keyInput">Key cần kiểm tra</label>
      <input id="keyInput" type="text" placeholder="VIP-XXXXXXXX" />
      <button type="button" onclick="verifyKey()">Kiểm tra Key</button>

      <label for="pinInput">Mã PIN tạo key mới</label>
      <input id="pinInput" type="password" placeholder="Nhập PIN" />
      <button type="button" onclick="createKey()">Tạo Key (30 ngày)</button>
      <pre id="keyOut">Sẵn sàng...</pre>
    </div>
  </div>

  <script>
    function renderAnalysis(data) {
      const box = document.getElementById('summaryBox');
      const a = data && data.analysis ? data.analysis : null;
      if (!a) {
        box.style.display = 'none';
        return;
      }
      box.style.display = 'block';
      document.getElementById('pickLabel').textContent = a.prediction;
      document.getElementById('confBadge').textContent = 'Độ tin cậy: ' + a.confidence + '%';
      document.getElementById('reasonText').textContent = a.reason;

      const metaItems = [
        'Phiên gần nhất: ' + a.last_side,
        'Chuỗi hiện tại: ' + a.streak + ' phiên',
        'Nhịp đổi 1-1: ' + (a.alt_streak || 1) + ' phiên',
        'Tỷ lệ dài hạn: ' + a.ratio_a + '% / ' + a.ratio_b + '%',
      ];
      document.getElementById('metaGrid').innerHTML = metaItems
        .map(t => '<div class="meta-item">' + t + '</div>')
        .join('');

      document.getElementById('analyzeOut').textContent = JSON.stringify(data, null, 2);
    }

    async function runAnalyze() {
      const seq = document.getElementById('seqInput').value;
      const mode = document.getElementById('modeSelect').value;
      const fd = new FormData();
      fd.append('action', 'analyze');
      fd.append('mode', mode);
      fd.append('sequence', seq);
      const res = await fetch('?api=1', { method: 'POST', body: fd });
      const data = await res.json();
      renderAnalysis(data);
    }

    async function verifyKey() {
      const key = document.getElementById('keyInput').value;
      const res = await fetch('?api=1&action=verify_key&key=' + encodeURIComponent(key));
      const data = await res.json();
      document.getElementById('keyOut').textContent = JSON.stringify(data, null, 2);
    }

    async function createKey() {
      const pin = document.getElementById('pinInput').value;
      const fd = new FormData();
      fd.append('action', 'create_key');
      fd.append('pin', pin);
      fd.append('days', '30');
      const res = await fetch('?api=1', { method: 'POST', body: fd });
      const data = await res.json();
      document.getElementById('keyOut').textContent = JSON.stringify(data, null, 2);
    }
  </script>
</body>
</html>
