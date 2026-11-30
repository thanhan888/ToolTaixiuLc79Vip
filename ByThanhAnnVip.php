<?php
// Hiển thị thời gian theo múi giờ Việt Nam (UTC+7).
date_default_timezone_set('Asia/Ho_Chi_Minh');
/**
 * THANHAN LC79VIP — 100-Layer Adaptive Prediction Engine
 * Multi-model ensemble + adaptive learning + anti-rig detection
 * Auto bet engine (WebSocket, flat stake risk cap, history, session)
 */

$CFG = [
    'game' => [
        'login_url'    => 'https://apifo88daigia.tele68.com/api?c=3&un={USER}&pw={PASS_MD5}&cp=R&cl=R&pf=web&at=',
        'lobby_url'    => 'https://wlb.tele68.com/v1/lobby/auth/login?cp=R&cl=R&pf=web&at=',
        'ws_host'      => 'wtxmd52.tele68.com',
        'ws_path'      => '/txmd5/',
        'sessions_api' => 'https://wtxmd52.tele68.com/v1/txmd5/sessions',
    ],
    'security' => [
        'hmac_secret' => 'CR7_DENIUS_AUTH_HMAC_v3',
        'session_ttl' => 2592000,
    ],
    'worker' => [
        'loop_sleep'     => 1,
        'resume_timeout' => 90,
        'max_runtime'    => 3600,
        'respawn_buffer' => 60,
    ],
    'default_config' => [
        'base_bet'    => 0,
        'profit_stop' => 0,
        'stake_mode'  => 'flat',
        'stake_cap'   => 0,
        'auto'        => false,
        'paused'      => false,
        'lose_streak' => 0,
        'bet_streak'  => 0,
        'onboarded'   => false,
    ],
    'max_history' => 20,
];

const DATA_DIR = __DIR__ . '/.data';
const KEY_DIR  = DATA_DIR . '/by_key';

const LEARNING_DIR = DATA_DIR . '/learning';
if (!is_dir(LEARNING_DIR)) @mkdir(LEARNING_DIR, 0700, true);
@file_put_contents(LEARNING_DIR . '/.htaccess', "Require all denied\nDeny from all\n");

function learning_paths(string $key): array {
    $id = hash('sha256', strtolower(trim($key)));
    return [LEARNING_DIR . '/' . $id . '.jsonl', LEARNING_DIR . '/' . $id . '.stats.json'];
}

/** Append-only, per-key training store. Each session is recorded once. */
function learning_record_session(string $key, int $sid, string $actual, array $sessions): void {
    if ($sid <= 0 || !in_array($actual, ['T','X'], true)) return;
    [$rawPath, $statsPath] = learning_paths($key);
    $lockPath = $rawPath . '.lock';
    $lock = @fopen($lockPath, 'c+');
    if (!$lock) return;
    if (!@flock($lock, LOCK_EX)) { fclose($lock); return; }
    $stats = is_file($statsPath) ? (json_decode((string)@file_get_contents($statsPath), true) ?: []) : [];
    $lastSid = (int)($stats['last_session_id'] ?? 0);
    if ($sid <= $lastSid) { @flock($lock, LOCK_UN); fclose($lock); return; }

    // API trả danh sách mới nhất trước; chỉ lấy các phiên đứng trước phiên đang học.
    $prior = [];
    foreach ($sessions as $row) {
        $rid = (int)($row['id'] ?? 0);
        if ($rid >= $sid) continue;
        $mapped = map_result((string)($row['resultTruyenThong'] ?? ''));
        if ($mapped !== null) $prior[$rid] = $mapped === 'TAI' ? 'T' : 'X';
    }
    ksort($prior, SORT_NUMERIC);
    $sequence = array_values($prior);
    $patterns = $stats['patterns'] ?? [];
    $maxN = min(8, count($sequence));
    for ($n = 2; $n <= $maxN; $n++) {
        $context = implode('', array_slice($sequence, -$n));
        if (!isset($patterns[$n][$context])) $patterns[$n][$context] = ['T'=>0,'X'=>0];
        $patterns[$n][$context][$actual] = (int)($patterns[$n][$context][$actual] ?? 0) + 1;
    }
    $row = ['session'=>$sid, 'result'=>$actual, 'context'=>implode('', array_slice($sequence, -8)), 'ts'=>time()];
    @file_put_contents($rawPath, json_encode($row, JSON_UNESCAPED_UNICODE) . "\n", FILE_APPEND | LOCK_EX);
    $stats['version'] = 2;
    $stats['last_session_id'] = $sid;
    $stats['total_sessions'] = (int)($stats['total_sessions'] ?? 0) + 1;
    $stats['patterns'] = $patterns;
    $tmp = $statsPath . '.tmp';
    if (@file_put_contents($tmp, json_encode($stats, JSON_UNESCAPED_UNICODE), LOCK_EX) !== false) { @rename($tmp, $statsPath); @chmod($statsPath, 0600); }
    @chmod($rawPath, 0600);
    @flock($lock, LOCK_UN); fclose($lock);
}

function learning_vote(string $key, array $hist): ?array {
    [, $statsPath] = learning_paths($key);
    if (!is_file($statsPath)) return null;
    $stats = json_decode((string)@file_get_contents($statsPath), true);
    if (!is_array($stats) || empty($stats['patterns'])) return null;
    $patterns = $stats['patterns'];
    $votes = ['T'=>0.0, 'X'=>0.0]; $evidence = 0;
    // hist newest-first; reverse the recent segment to form chronological context.
    for ($n = 2; $n <= min(8, count($hist)); $n++) {
        $context = implode('', array_reverse(array_slice($hist, 0, $n)));
        $counts = $patterns[$n][$context] ?? null;
        if (!is_array($counts)) continue;
        $t = (int)($counts['T'] ?? 0); $x = (int)($counts['X'] ?? 0); $total = $t + $x;
        if ($total < 3) continue;
        $weight = log(1 + $total) * (1 + ($n * 0.08));
        $votes['T'] += (($t + 1) / ($total + 2)) * $weight;
        $votes['X'] += (($x + 1) / ($total + 2)) * $weight;
        $evidence += $total;
    }
    $sum = $votes['T'] + $votes['X'];
    if ($sum <= 0) return null;
    $side = $votes['T'] >= $votes['X'] ? 'T' : 'X';
    $edge = abs($votes['T'] - $votes['X']) / $sum;
    return ['side'=>$side, 'strength'=>$edge, 'evidence'=>$evidence, 'total'=>(int)($stats['total_sessions'] ?? 0)];
}

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Cache-Control: no-store');

if (!is_dir(DATA_DIR)) @mkdir(DATA_DIR, 0700, true);
if (!is_dir(KEY_DIR))  @mkdir(KEY_DIR, 0700, true);
@file_put_contents(DATA_DIR . '/.htaccess', "Require all denied\nDeny from all\n");
@file_put_contents(DATA_DIR . '/index.html', '');
@file_put_contents(KEY_DIR  . '/.htaccess', "Require all denied\nDeny from all\n");
@file_put_contents(KEY_DIR  . '/index.html', '');

// ═══════ AUTH ═══════
function hmac_sign(string $p): string { global $CFG; return hash_hmac('sha256', $p, $CFG['security']['hmac_secret']); }
function issue_token(string $u): string {
    $exp = time() + ($GLOBALS['CFG']['security']['session_ttl'] ?? 2592000);
    return base64_encode($u . '|' . $exp . '|' . hmac_sign($u . '|' . $exp));
}
function verify_token(string $tok, string $u): bool {
    $d = base64_decode($tok, true); if ($d === false) return false;
    $p = explode('|', $d); if (count($p) !== 3) return false;
    [$uu, $exp, $sig] = $p;
    if ($uu !== $u || (int)$exp < time()) return false;
    return hash_equals(hmac_sign($uu . '|' . $exp), $sig);
}
function require_auth(string $u, string $tok): bool {
    if (!$u || !$tok || !verify_token($tok, $u)) return false;
    $s=key_load_by_user($u); if(!$s) return false;
    return !empty(license_check((string)($s['license_key']??''),(string)($s['device']??''))['ok']);
}

// ═══════ STORAGE ═══════
function key_path(string $key): string { return KEY_DIR . '/' . hash('sha256', strtolower(trim($key))) . '.json'; }
function key_load(string $key): array {
    $p = key_path($key); if (!is_file($p)) return [];
    $j = json_decode(file_get_contents($p), true); return is_array($j) ? $j : [];
}
function key_save(string $key, array $d): void {
    $p = key_path($key); $t = $p . '.tmp';
    file_put_contents($t, json_encode($d, JSON_UNESCAPED_UNICODE|JSON_PRETTY_PRINT), LOCK_EX);
    rename($t, $p); @chmod($p, 0600);
}
function key_update(string $key, callable $f): array {
    $p = key_path($key); $fp = @fopen($p, 'c+');
    if (!$fp) { $d = key_load($key); $f($d); return $d; }
    @flock($fp, LOCK_EX);
    $d = json_decode(stream_get_contents($fp) ?: '{}', true);
    if (!is_array($d)) $d = [];
    $n = $f($d); if (is_array($n)) $d = $n;
    ftruncate($fp, 0); rewind($fp);
    fwrite($fp, json_encode($d, JSON_UNESCAPED_UNICODE|JSON_PRETTY_PRINT));
    fflush($fp); @flock($fp, LOCK_UN); fclose($fp); @chmod($p, 0600);
    return $d;
}
/** Persistent bet-only ledger. Keeps wager history independent from the general result stream. */
function get_bet_history(array $d): array {
    $out = [];
    $seen = [];
    $sources = [];
    if (isset($d['bet_history']) && is_array($d['bet_history'])) $sources[] = $d['bet_history'];
    if (isset($d['history']) && is_array($d['history'])) $sources[] = $d['history'];
    foreach ($sources as $rows) {
        foreach ($rows as $h) {
            if (!is_array($h)) continue;
            if (!array_key_exists('win', $h) || !is_bool($h['win'])) continue;
            $sid = (string)($h['session'] ?? '');
            $dedupe = $sid !== '' ? 'sid:'.$sid : 'row:'.md5(json_encode($h, JSON_UNESCAPED_UNICODE));
            if (isset($seen[$dedupe])) continue;
            $seen[$dedupe] = true;
            $out[] = $h;
        }
    }
    usort($out, static function($a,$b){ return (int)($b['ts_unix'] ?? 0) <=> (int)($a['ts_unix'] ?? 0); });
    return $out;
}

/** Return a compact wager history for the UI/API. */
function compact_bet_history(array $d, int $limit = 20): array {
    $rows = get_bet_history($d);
    return array_slice($rows, 0, max(1, $limit));
}

function key_log(string $key, string $lvl, string $msg): void {
    key_update($key, function($d) use ($lvl, $msg) {
        $d['logs'] = $d['logs'] ?? [];
        array_unshift($d['logs'], ['ts'=>date('H:i:s d/m'), 'level'=>$lvl, 'msg'=>$msg]);
        $d['logs'] = array_slice($d['logs'], 0, 300); return $d;
    });
}
function key_load_by_user(string $user): array {
    $idx = DATA_DIR . '/user_index.json'; if (!is_file($idx)) return [];
    $m = json_decode(file_get_contents($idx), true) ?: [];
    $k = $m[strtolower($user)] ?? null; return $k ? key_load($k) : [];
}
function key_save_by_user(string $user, string $key): void {
    $idx = DATA_DIR . '/user_index.json';
    $m = is_file($idx) ? (json_decode(file_get_contents($idx), true) ?: []) : [];
    $m[strtolower($user)] = $key;
    file_put_contents($idx, json_encode($m, JSON_UNESCAPED_UNICODE|JSON_PRETTY_PRINT), LOCK_EX);
}
function key_resolve(string $u): string {
    $idx = DATA_DIR . '/user_index.json';
    if (is_file($idx)) { $m = json_decode(file_get_contents($idx), true) ?: [];
        if (isset($m[strtolower($u)])) return $m[strtolower($u)]; }
    return $u;
}

// ═══════ GAME LOGIN ═══════
function game_login(string $u, string $p): array {
    global $CFG;
    $url = str_replace(['{USER}','{PASS_MD5}'], [urlencode($u), md5($p)], $CFG['game']['login_url']);
    $ctx = stream_context_create(['http'=>['timeout'=>15,'ignore_errors'=>true,'header'=>"User-Agent: Mozilla/5.0\r\n"]]);
    $raw = @file_get_contents($url, false, $ctx);
    if (!$raw) return ['_error'=>'Không kết nối server'];
    $d = json_decode($raw, true);
    if (!is_array($d) || empty($d['success'])) return ['_error'=>'Đăng nhập thất bại: ' . ($d['message'] ?? 'Sai TK/MK')];
    $sk = $d['sessionKey'] ?? ''; $sk .= str_repeat('=', (4 - strlen($sk) % 4) % 4);
    $sess = json_decode(base64_decode($sk), true) ?: [];
    $nick = $sess['nickname'] ?? $sess['nickName'] ?? '';
    $body = json_encode(['nickName'=>$nick,'accessToken'=>$d['accessToken'] ?? '']);
    $ctx2 = stream_context_create(['http'=>['method'=>'POST','header'=>"Content-Type: application/json\r\nUser-Agent: Mozilla/5.0\r\n",'content'=>$body,'timeout'=>15,'ignore_errors'=>true]]);
    $raw2 = @file_get_contents($CFG['game']['lobby_url'], false, $ctx2);
    $lb = json_decode($raw2 ?: '', true) ?: [];
    if (empty($lb['token'])) return ['_error'=>'Lobby không trả JWT'];
    $money = $lb['loginResp']['money'] ?? $lb['remoteLoginResp']['money'] ?? 0;
    return ['token'=>$lb['token'],'nickname'=>$nick,'money'=>$money];
}
function fetch_sessions_api(): ?array {
    global $CFG;
    $ctx = stream_context_create([
        'http'=>['timeout'=>5,'ignore_errors'=>true,'header'=>"User-Agent: Mozilla/5.0\r\nAccept: application/json\r\n"],
        'ssl'=>['verify_peer'=>false,'verify_peer_name'=>false],
    ]);
    $raw = @file_get_contents($CFG['game']['sessions_api'], false, $ctx);
    if (!$raw) return null;
    $j = json_decode($raw, true);
    return (is_array($j) && isset($j['list'])) ? $j : null;
}

// ═══════ HELPERS ═══════
function map_result(string $raw): ?string {
    // Normalize API values before matching: some responses contain whitespace,
    // non-breaking spaces, or inconsistent casing.
    $value = trim(str_replace(["\xC2\xA0", "\xE2\x80\x8B"], '', $raw));
    $value = strtr($value, ['TÀI'=>'tài','TÁI'=>'tái','XỈU'=>'xỉu']);
    $value = strtolower($value);
    if ($value === 'tài' || $value === 'tai' || $value === 't') return 'TAI';
    if ($value === 'xỉu' || $value === 'xiu' || $value === 'x') return 'XIU';
    return null;
}

function session_md5_value(array $row): ?string {
    foreach (['md5','sessionMd5','session_md5','hash','seedHash','seed_hash'] as $field) {
        if (isset($row[$field]) && is_string($row[$field]) &&
            preg_match('/^[a-f0-9]{32}$/i', trim($row[$field]))) {
            return strtolower(trim($row[$field]));
        }
    }
    return null;
}

function find_session(array $sessions, int $targetId): ?array {
    foreach ($sessions as $row) if ((int)$row['id'] === $targetId) return $row;
    return null;
}
function detect_jackpot(array $found, array $dices): bool {
    foreach (['isJackpot','jackpot','isJackPot','isBaoLoc','baoloc','noHu','nohu','jackpotResult','isJackpotResult','is_baoloc','is_jackpot'] as $f) {
        if (isset($found[$f])) { $v = $found[$f];
            if ($v === true || $v === 1 || $v === '1' || $v === 'true') return true; }
    }
    if (count($dices) === 3) {
        $u = array_unique($dices);
        if (count($u) === 1 && $dices[0] >= 1 && $dices[0] <= 6) return true;
    }
    return false;
}

/**
 * Bộ thư viện cầu từ cau.txt.
 * Mỗi dòng là chuỗi độ dài run 1..5, ví dụ 2-1-3-1-1.
 * Thuật toán mới dùng nó như một tín hiệu hình dạng, không coi đây là xác suất.
 */
function cau_library(): array {
    static $lib=null; if($lib!==null)return $lib; $lib=[];
    $path=__DIR__.'/cau.txt'; if(!is_file($path))return $lib;
    $lines=@file($path,FILE_IGNORE_NEW_LINES|FILE_SKIP_EMPTY_LINES); if(!$lines)return $lib;
    foreach($lines as $line){
        $line=trim($line);
        if(!preg_match('/^\\d+(?:-\\d+)+$/',$line))continue;
        $parts=array_map('intval',explode('-',$line));
        if(count($parts)<4||count($parts)>8)continue;
        if(count(array_filter($parts,static fn($v)=>$v<1||$v>5)))continue;
        $key=implode('-',$parts); if(!isset($lib[$key]))$lib[$key]=['seq'=>$parts,'freq'=>0,'len'=>count($parts)];
        $lib[$key]['freq']++;
    }
    uasort($lib,static fn($a,$b)=>($b['freq']<=>$a['freq'])?:($b['len']<=>$a['len']));
    return $lib;
}
function cau_bucket_total(int $total): int {
    if($total<=5)return 1; if($total<=8)return 2; if($total<=11)return 3; if($total<=14)return 4; return 5;
}
function cau_library_signal(array $sessionRows): array {
    $lib=cau_library(); if(!$lib)return ['matched'=>0,'hot'=>[],'coverage'=>0.0,'evaluated'=>0,'unevaluated'=>0];
    $rows=array_values(array_filter($sessionRows,static fn($r)=>is_array($r)&&isset($r['id'])&&isset($r['dices'])&&is_array($r['dices'])&&count($r['dices'])>=3));
    usort($rows,static fn($a,$b)=>(int)$b['id']<=>(int)$a['id']);
    // Với mỗi phiên, lấy độ dài run T/X hiện tại, rồi cap về 1..5.
    $results=[];foreach($rows as $r){$v=map_result((string)($r['resultTruyenThong']??''));if($v!==null)$results[]=$v==='TAI'?'T':'X';}
    if(count($results)<2)return ['matched'=>0,'hot'=>[],'coverage'=>0.0,'evaluated'=>count($rows),'unevaluated'=>count($lib)];
    $chron=array_reverse($results);$run=[];$side=$chron[0];$len=1;
    for($i=1;$i<count($chron);$i++){if($chron[$i]===$side)$len++;else{$run[]=min(5,$len);$side=$chron[$i];$len=1;}}
    $run[]=min(5,$len);$recent=array_reverse(array_slice($run,-8));
    $matched=[];$max=min(8,count($recent));
    for($len=4;$len<=$max;$len++){$sig=implode('-',array_slice($recent,0,$len));if(isset($lib[$sig]))$matched[$sig]=$lib[$sig];}
    $hot=array_values($matched);usort($hot,static fn($a,$b)=>($b['freq']<=>$a['freq'])?:($b['len']<=>$a['len']));
    return ['matched'=>count($matched),'hot'=>array_slice($hot,0,5),'coverage'=>$max>=4?round(count($matched)/($max-3),3):0.0,'evaluated'=>count($rows),'unevaluated'=>max(0,count($lib)-count($matched))];
}

// ═══════════════════════════════════════════════════════════════
// LC79 ADAPTIVE V6 — 1000 configured evidence channels
// No reverse/anti-rig rules. Per-account weights adapt after each settled session.
function ai_default_weights(): array {
    $w = [
        'freq_6'=>1.00,'freq_12'=>1.00,'freq_24'=>0.92,'freq_48'=>0.70,
        'ewma_fast'=>1.05,'ewma_mid'=>1.00,'ewma_slow'=>0.72,
        'markov_1'=>1.08,'markov_2'=>1.00,'markov_3'=>0.82,
        'run_continue'=>0.90,'run_length'=>0.72,
        'alternation'=>0.62,'transition'=>0.82,
        'trend'=>0.86,'change'=>0.72,
        'cau_shape'=>0.38,
        'sum_regime'=>0.46,'dice_parity'=>0.34,'dice_double'=>0.30,
        'freq_5'=>0.90,'freq_20'=>0.88,'freq_40'=>0.78,'freq_80'=>0.62,
        'ewma_ultra'=>0.82,'weighted_transition'=>0.88,'markov_4'=>0.62,
        'gap_tai'=>0.42,'gap_xiu'=>0.42,'run_hazard'=>0.66,
        'entropy_regime'=>0.55,'stability'=>0.60,'recent_shift'=>0.70,
        'block_balance'=>0.52,'pair_bias'=>0.45,'triple_bias'=>0.40,
    ];
    // 100 trọng số học riêng cho 100 lớp phân tích chuyên sâu.
    for ($i=1; $i<=100; $i++) $w['deep_layer_'.str_pad((string)$i,3,'0',STR_PAD_LEFT)] = 1.0;
    return $w;
}

/**
 * 100 lớp phân tích độc lập theo 10 họ x 10 cấu hình cửa sổ.
 * Mỗi lớp chỉ tạo một tín hiệu mềm và có reliability riêng; các lớp
 * tương quan được gộp trong một họ duy nhất trước khi vào ensemble.
 */
function ai_deep_100_layers(array $hist, callable $rate, callable $clamp): array {
    $n=count($hist); if($n<6) return [];
    $windows=[6,8,10,12,16,20,24,32,48,64];
    $signals=[]; $idx=0; $last=$hist[0];
    $chron=array_reverse($hist); $str=implode('', $chron);
    $runs=[]; $side=$chron[0]??$last; $len=0;
    foreach($chron as $v){ if($v===$side)$len++; else {$runs[]=['side'=>$side,'len'=>$len];$side=$v;$len=1;} }
    if($len)$runs[]=['side'=>$side,'len'=>$len];
    $current=1; for($i=1;$i<$n && $hist[$i]===$last;$i++)$current++;
    $push=function(float $p,float $r) use (&$signals,&$idx,$clamp):void {
        $idx++; $name='deep_layer_'.str_pad((string)$idx,3,'0',STR_PAD_LEFT);
        $signals[$name]=['p'=>$clamp($p,.12,.88),'r'=>$clamp($r,0,1)];
    };
    // Họ 1: tần suất Bayes trên 10 cửa sổ.
    foreach($windows as $w){$a=array_slice($hist,0,min($w,$n));$push($rate($a),min(1,count($a)/$w));}
    // Họ 2: EWMA với 10 tốc độ suy giảm.
    foreach([.08,.10,.12,.15,.18,.22,.26,.30,.36,.42] as $alpha){$v=.5;foreach(array_reverse(array_slice($hist,0, min(100,$n))) as $x)$v=$alpha*($x==='T'?1:0)+(1-$alpha)*$v;$push($v,min(1,$n/20));}
    // Họ 3: Markov bậc 1 trên 10 độ dài lịch sử.
    foreach($windows as $w){$m=min($w,$n-1);$t=2;$x=2;for($i=1;$i<=$m;$i++){if($hist[$i]===$last){$hist[$i-1]==='T'?$t++:$x++;}}$p=$t/($t+$x);$push($p,min(1,$m/12));}
    // Họ 4: Markov bậc 2, yêu cầu đủ số lần khớp.
    foreach($windows as $w){$m=min($w,$n);$ctx=substr($str,-2);$t=2;$x=2;$matches=0;for($i=max(0,strlen($str)-$m-2);$i+2<strlen($str);$i++){if(substr($str,$i,2)===$ctx){$str[$i+2]==='T'?$t++:$x++;$matches++;}}$push($t/($t+$x),min(.85,$matches/6));}
    // Họ 5: Markov bậc 3.
    foreach($windows as $w){$m=min($w,$n);$ctx=substr($str,-3);$t=2;$x=2;$matches=0;for($i=max(0,strlen($str)-$m-3);$i+3<strlen($str);$i++){if(substr($str,$i,3)===$ctx){$str[$i+3]==='T'?$t++:$x++;$matches++;}}$push($t/($t+$x),min(.75,$matches/5));}
    // Họ 6: xác suất tiếp diễn run theo độ dài cửa sổ.
    foreach($windows as $w){$same=2;$flip=2;$samples=0;foreach(array_slice(array_slice($runs,0,-1),-$w) as $r){if($r['side']===$last && $r['len']>=$current){$r['len']>$current?$same++:$flip++;$samples++;}}$p=$same/($same+$flip);$push($p,min(.8,$samples/5));}
    // Họ 7: mức luân phiên; tín hiệu chỉ có trọng số khi đủ dữ liệu.
    foreach($windows as $w){$a=array_slice($hist,0,min($w,$n));$flips=0;for($i=1;$i<count($a);$i++)if($a[$i]!==$a[$i-1])$flips++;$fr=$flips/max(1,count($a)-1);$p=$last==='T'?$fr:1-$fr;$push($p,min(1,count($a)/$w)*.65);}
    // Họ 8: gap balance, làm mềm quanh 50%, không dùng quy tắc "đến lượt".
    foreach($windows as $w){$a=array_slice($hist,0,min($w,$n));$gt=null;$gx=null;foreach($a as $i=>$v){if($v==='T'&&$gt===null)$gt=$i;if($v==='X'&&$gx===null)$gx=$i;} $gt=$gt??count($a);$gx=$gx??count($a);$p=$clamp(.5+($gx-$gt)/max(12,count($a))*.12,.43,.57);$push($p,min(1,count($a)/$w)*.45);}
    // Họ 9: so sánh nửa mới với nửa cũ trên 10 cửa sổ.
    foreach($windows as $w){$a=array_slice($hist,0,min($w,$n));$half=max(1,(int)floor(count($a)/2));$new=array_slice($a,0,$half);$old=array_slice($a,$half);$p=$old?$clamp(.5+($rate($new)-$rate($old))*.65,.2,.8):.5;$push($p,min(1,count($old)/6));}
    // Họ 10: ổn định/entropy điều tiết độ tin cậy của tần suất.
    foreach($windows as $w){$a=array_slice($hist,0,min($w,$n));$p=$rate($a);$h=0.0;foreach([$p,1-$p] as $q)if($q>0&&$q<1)$h-=$q*log($q,2);$adjusted=.5+($p-.5)*(1-$h*.35);$push($adjusted,min(1,count($a)/$w)*.7);}
    return $signals;
}

function ai_adjust_model(string $name, bool $hit, array &$weights, array &$streaks, array &$stats): void {
    $old=max(0.60,min(1.40,(float)($weights[$name]??1.0)));
    $streaks[$name]=$hit?(int)($streaks[$name]??0)+1:0;
    $stats[$name]['seen']=(int)($stats[$name]['seen']??0)+1;
    if($hit)$stats[$name]['hits']=(int)($stats[$name]['hits']??0)+1;
    else $stats[$name]['misses']=(int)($stats[$name]['misses']??0)+1;
    $seen=(int)$stats[$name]['seen'];$hits=(int)($stats[$name]['hits']??0);
    $posterior=($hits+10.0)/($seen+20.0);
    $target=max(0.60,min(1.40,1.0+($posterior-0.5)*0.80));
    $weights[$name]=max(0.60,min(1.40,$old*0.90+$target*0.10));
}

function ai_basic_probability(array $hist, int $window, callable $rate): float {
    $a=array_slice($hist,0,min($window,count($hist)));
    return $rate($a);
}

/** Import API results into the visible app history without creating fake bets. */
function ai_backfill_history(string $key, array $sessions): void {
    $rows = [];
    foreach ($sessions as $row) {
        if (!is_array($row)) continue;
        $sid = (int)($row['id'] ?? 0);
        $result = map_result((string)($row['resultTruyenThong'] ?? ''));
        if ($sid <= 0 || $result === null) continue;
        $dices = $row['dices'] ?? [0,0,0];
        if (!is_array($dices)) $dices = [0,0,0];
        $dices = array_map('intval', array_slice($dices, 0, 3));
        while (count($dices) < 3) $dices[] = 0;
        $rows[$sid] = [
            'ts'=>date('H:i:s d/m'), 'ts_unix'=>time(), 'session'=>$sid,
            'session_md5'=>session_md5_value($row),
            'pred'=>'—', 'result'=>$result, 'dices'=>$dices,
            'tong'=>array_sum($dices), 'win'=>null, 'amount'=>0,
            'balance_after'=>0, 'streak'=>0, 'bet_streak'=>0,
            'jackpot'=>detect_jackpot($row, $dices), 'conf'=>0,
        ];
    }
    if (!$rows) return;
    key_update($key, function($d) use ($rows) {
        $existing = [];
        foreach (($d['history'] ?? []) as $h) {
            $sid = (int)($h['session'] ?? 0);
            if ($sid > 0) $existing[$sid] = $h;
        }
        foreach ($rows as $sid => $h) {
            // Never replace an already settled/predicted record.
            if (!isset($existing[$sid])) $existing[$sid] = $h;
        }
        krsort($existing, SORT_NUMERIC);
        $d['history'] = array_values($existing);
        return $d;
    });
}

/** Walk-forward online calibration for models that produced the pending signal. */
function ai_learn_result(string $key, string $actual, int $sid): void {
    if (!in_array($actual, ['T','X'], true) || $sid <= 0) return;
    key_update($key, function($d) use ($actual, $sid) {
        if ((int)($d['ai_pending_for_session'] ?? 0) !== $sid) return $d;
        $models = $d['ai_pending_models'] ?? [];
        if (!is_array($models) || !$models) return $d;
        $weights = array_merge(ai_default_weights(), is_array($d['ai_weights'] ?? null) ? $d['ai_weights'] : []);
        $streaks = is_array($d['ai_model_streaks'] ?? null) ? $d['ai_model_streaks'] : [];
        $stats = is_array($d['ai_model_stats'] ?? null) ? $d['ai_model_stats'] : [];
        foreach ($models as $name => $side) {
            // Include every signal actually emitted by the current engine.
            // Older builds only learned names present in the legacy defaults,
            // silently skipping momentum/run/deep-family signals.
            if (!isset($weights[$name])) $weights[$name] = 1.0;
            ai_adjust_model((string)$name, (string)$side === $actual, $weights, $streaks, $stats);
        }
        $d['ai_weights'] = $weights;
        $d['ai_model_streaks'] = $streaks;
        $d['ai_model_stats'] = $stats;
        $d['ai_training_count'] = (int)($d['ai_training_count'] ?? 0) + 1;
        $d['ai_pending_models'] = [];
        $d['ai_pending_context'] = null;
        $d['ai_pending_for_session'] = null;
        return $d;
    });
}

/**
 * LC79 Adaptive V12.
 *
 * Thiết kế lại từ đầu theo nguyên tắc: ít mô hình nhưng độc lập hơn, không
 * "đếm phiếu" hàng trăm biến thể tương quan. Tất cả xác suất đều được làm
 * mềm về 50/50 khi dữ liệu ít. Kết quả walk-forward chỉ dùng để giảm/giữ
 * độ mạnh, tuyệt đối không dùng để ép chiều.
 */
/**
 * LC79 V19: 120 biến thể gốc + 1.200 cấu hình V18 + 10.000 biến thể tham số V19, chia sẻ trong 24 họ.
 * Mỗi họ chỉ đóng góp một phiếu tổng hợp để hạn chế đếm trùng mô hình.
 * hist luôn theo thứ tự mới nhất trước. Đây là bộ ước lượng mẫu, không phải
 * xác suất thắng đã được chứng minh.
 */
function ai_multi_model_v18(array $hist): array {
    $hist = array_values(array_filter($hist, static fn($v) => $v === 'T' || $v === 'X'));
    $n = count($hist);
    if ($n < 8) return ['p_tai'=>0.5, 'models'=>0, 'families'=>[], 'edge'=>0.0];
    $chron = array_reverse($hist);
    $str = implode('', $chron);
    $last = $hist[0];
    $clamp = static fn($v,$lo=.08,$hi=.92) => max($lo,min($hi,(float)$v));
    $rate = static function(array $a): float {
        $m=count($a); if(!$m) return .5;
        $t=count(array_filter($a,static fn($v)=>$v==='T'));
        return ($t+2.0)/($m+4.0);
    };
    $groups=[]; $count=0;
    $push=static function(string $family,float $p,float $rel=1.0) use (&$groups,&$count,$clamp): void {
        $groups[$family][]=['p'=>$clamp($p),'r'=>max(0.0,min(1.0,$rel))]; $count++;
    };
    // 01: Bayesian frequency, ten windows.
    foreach([5,7,9,12,16,20,28,36,52,80] as $w){$a=array_slice($hist,0,min($w,$n));$push('frequency',$rate($a),min(1,count($a)/$w));}
    // 02: EWMA, ten decay rates.
    foreach([.07,.09,.11,.14,.17,.20,.24,.28,.34,.42] as $alpha){$v=.5;foreach(array_reverse(array_slice($hist,0,min(100,$n))) as $x)$v=$alpha*($x==='T'?1:0)+(1-$alpha)*$v;$push('ewma',$v,min(1,$n/24));}
    // 03: Markov orders 1-5, two evidence thresholds each.
    foreach([1,2,3,4,5] as $order){if($n<=$order+4)continue;$ctx=substr($str,-$order);foreach([2,4] as $prior){$t=$prior;$x=$prior;$m=0;for($i=0;$i+$order<strlen($str);$i++){if(substr($str,$i,$order)===$ctx){$str[$i+$order]==='T'?$t++:$x++;$m++;}}$push('markov',$t/($t+$x),min(.95,$m/8));}}
    // 04: Transition probability with ten recency decays.
    foreach([.90,.92,.94,.955,.965,.975,.982,.988,.993,.997] as $decay){$same=2.0;$flip=2.0;for($i=1;$i<$n;$i++){if($hist[$i]===$last){$same+=pow($decay,$i);}else{$flip+=pow($decay,$i);}}$pStay=$same/($same+$flip);$push('transition',$last==='T'?$pStay:1-$pStay,min(1,$n/20));}
    // 05: Run survival, ten minimum-history cutoffs; only completed runs count.
    $runs=[];$side=$chron[0];$len=1;for($i=1;$i<$n;$i++){if($chron[$i]===$side)$len++;else{$runs[]=['side'=>$side,'len'=>$len];$side=$chron[$i];$len=1;}}$runs[]=['side'=>$side,'len'=>$len];
    $streak=1;while($streak<$n && $hist[$streak]===$last)$streak++;
    foreach([0,1,2,3,4,5,6,7,8,9] as $extra){$survive=2.0;$end=2.0;$seen=0;foreach(array_slice($runs,0,-1) as $r){if($r['side']!==$last||$r['len']<$streak+$extra)continue;if($r['len']>$streak+$extra)$survive++;else $end++;$seen++;}$p=$survive/($survive+$end);$push('run',$last==='T'?$p:1-$p,min(.8,$seen/6));}
    // 06: Alternation regime, ten windows.
    foreach([4,5,6,7,8,9,10,12,14,16] as $w){$a=array_slice($hist,0,min($w,$n));$flips=0;for($i=1;$i<count($a);$i++)if($a[$i]!==$a[$i-1])$flips++;$tr=max(0,count($a)-1);$pFlip=($flips+2.0)/($tr+4.0);$push('alternation',$last==='T'?1-$pFlip:$pFlip,min(1,$tr/10));}
    // 07: Lag/periodicity: conditional result at the same phase, ten lags.
    foreach([2,3,4,5,6,7,8,9,10,12] as $lag){$t=2.0;$x=2.0;$m=0;for($i=0;$i+$lag<$n;$i++){if($hist[$i]===$last){$hist[$i+$lag]==='T'?$t++:$x++;$m++;}}$push('periodicity',$t/($t+$x),min(.8,$m/8));}
    // 08: Similar suffix contexts, lengths 2-6 with two recency windows.
    foreach([2,3,4,5,6] as $order){$ctx=substr($str,-$order);foreach([24,48] as $window){$start=max(0,strlen($str)-$window-$order);$t=2.0;$x=2.0;$m=0;for($i=$start;$i+$order<strlen($str);$i++){if(substr($str,$i,$order)===$ctx){$str[$i+$order]==='T'?$t++:$x++;$m++;}}$push('suffix',$t/($t+$x),min(.9,$m/7));}}
    // 09: Short-vs-long block momentum, ten window pairs.
    foreach([[5,15],[6,18],[8,24],[10,30],[12,36],[5,25],[7,28],[9,36],[12,48],[16,64]] as [$short,$long]){$a=array_slice($hist,0,min($short,$n));$b=array_slice($hist,$short,min($long-$short,max(0,$n-$short)));$p=$b?$clamp(.5+($rate($a)-$rate($b))*.55,.2,.8):.5;$push('momentum',$p,min(1,count($b)/10));}
    // 10: Bayesian change-point proxy, compare recent rates at several splits.
    foreach([6,8,10,12,14,16,18,20,24,28] as $split){$a=array_slice($hist,0,min($split,$n));$b=array_slice($hist,$split,min($split,max(0,$n-$split)));$p=$b?$clamp(.5+($rate($a)-$rate($b))*.4,.25,.75):.5;$push('change',$p,min(1,count($b)/10));}
    // 11: Weighted transition matrix by previous side.
    foreach([.90,.92,.94,.96,.97,.98,.985,.99,.995,.998] as $decay){$t=2.0;$x=2.0;for($i=1;$i<$n;$i++){if($hist[$i]===$last){$hist[$i-1]==='T'?$t+=pow($decay,$i):$x+=pow($decay,$i);}}$push('conditional',$t/($t+$x),min(1,$n/24));}
    // 12: Bayesian run-length distribution, ten smoothing strengths.
    foreach([.5,.75,1,1.25,1.5,1.75,2,2.5,3,4] as $prior){$longer=0.0;$equal=0.0;$m=0;foreach(array_slice($runs,0,-1) as $r){if($r['side']!==$last)continue;if($r['len']>$streak)$longer++;elseif($r['len']===$streak)$equal++;$m++;}$p=($longer+$prior)/($longer+$equal+2*$prior);$push('run_length',$last==='T'?$p:1-$p,min(.75,$m/7));}
    // V18: 12 họ mở rộng x 100 cấu hình = 1.200 tín hiệu bổ sung.
    // Các biến thể được gom về đúng họ trước khi hợp nhất để tránh "đếm phiếu"
    // giả tạo từ những cửa sổ/siêu tham số tương quan.
    $extendedWindows = [];
    for ($k=0; $k<100; $k++) $extendedWindows[] = 6 + $k*2;
    // Họ 13: Bayesian frequency, 100 cửa sổ (6..204).
    foreach ($extendedWindows as $w) {
        $a=array_slice($hist,0,min($w,$n));
        $push('frequency_ext',$rate($a),min(1,count($a)/max(1,$w)));
    }
    // Họ 14: EWMA, 100 alpha values.
    for ($k=0; $k<100; $k++) {
        $alpha=.025 + $k*.004;
        $v=.5;
        foreach(array_reverse(array_slice($hist,0,min(240,$n))) as $x)
            $v=$alpha*($x==='T'?1:0)+(1-$alpha)*$v;
        $push('ewma_ext',$v,min(1,$n/30));
    }
    // Họ 15: Markov bậc 1 với 100 độ suy giảm theo thời gian.
    for ($k=0; $k<100; $k++) {
        $decay=.80+$k*.002;
        $t=2.0; $x=2.0;
        for($i=1;$i<$n;$i++) {
            if($hist[$i]===$last) { if($hist[$i-1]==='T') $t+=pow($decay,$i); else $x+=pow($decay,$i); }
        }
        $push('markov1_decay_ext',$t/($t+$x),min(1,$n/24));
    }
    // Họ 16: Markov bậc 2 với 100 mức prior.
    $ctx2=substr($str,-2);
    for ($k=0; $k<100; $k++) {
        $prior=.5+$k*.05; $t=$prior; $x=$prior; $m=0;
        for($i=0;$i+2<strlen($str);$i++) if(substr($str,$i,2)===$ctx2) {
            $str[$i+2]==='T'?$t++:$x++; $m++;
        }
        $push('markov2_prior_ext',$t/($t+$x),min(.9,$m/8));
    }
    // Họ 17: Markov bậc 3 với 100 cửa sổ tìm kiếm.
    $ctx3=substr($str,-3);
    for ($k=0; $k<100; $k++) {
        $window=12+$k*3; $start=max(0,strlen($str)-$window-3);
        $t=2.0; $x=2.0; $m=0;
        for($i=$start;$i+3<strlen($str);$i++) if(substr($str,$i,3)===$ctx3) {
            $str[$i+3]==='T'?$t++:$x++; $m++;
        }
        $push('markov3_window_ext',$t/($t+$x),min(.9,$m/6));
    }
    // Họ 18: xác suất tiếp diễn chuỗi với 100 ngưỡng run.
    for ($k=0; $k<100; $k++) {
        $threshold=1+$k; $stay=2.0; $end=2.0; $m=0;
        foreach(array_slice($runs,0,-1) as $r) if($r['side']===$last && $r['len']>=$threshold) {
            if($r['len']>$threshold) $stay++; else $end++;
            $m++;
        }
        $p=$stay/($stay+$end);
        $push('run_threshold_ext',$last==='T'?$p:1-$p,min(.8,$m/7));
    }
    // Họ 19: chu kỳ/lag với 100 độ trễ.
    for ($k=0; $k<100; $k++) {
        $lag=2+$k; $t=2.0; $x=2.0; $m=0;
        for($i=0;$i+$lag<$n;$i++) if($hist[$i]===$last) {
            $hist[$i+$lag]==='T'?$t++:$x++; $m++;
        }
        $push('periodicity_lag_ext',$t/($t+$x),min(.8,$m/8));
    }
    // Họ 20: luân phiên, 100 cửa sổ.
    for ($k=0; $k<100; $k++) {
        $w=4+$k*2; $a=array_slice($hist,0,min($w,$n)); $flips=0;
        for($i=1;$i<count($a);$i++) if($a[$i]!==$a[$i-1]) $flips++;
        $tr=max(0,count($a)-1); $pf=($flips+2.0)/($tr+4.0);
        $push('alternation_window_ext',$last==='T'?1-$pf:$pf,min(1,$tr/12));
    }
    // Họ 21: động lượng ngắn/dài với 100 cặp cửa sổ.
    for ($k=0; $k<100; $k++) {
        $short=4+$k; $long=$short*3;
        $a=array_slice($hist,0,min($short,$n));
        $b=array_slice($hist,$short,min($long-$short,max(0,$n-$short)));
        $p=$b?$clamp(.5+($rate($a)-$rate($b))*.5,.2,.8):.5;
        $push('momentum_windows_ext',$p,min(1,count($b)/12));
    }
    // Họ 22: phát hiện đổi pha bằng 100 điểm chia lịch sử.
    for ($k=0; $k<100; $k++) {
        $split=4+$k*2;
        $a=array_slice($hist,0,min($split,$n));
        $b=array_slice($hist,$split,min($split,max(0,$n-$split)));
        $p=$b?$clamp(.5+($rate($a)-$rate($b))*.45,.2,.8):.5;
        $push('change_split_ext',$p,min(1,count($b)/10));
    }
    // Họ 23: chuyển tiếp có trọng số với 100 hệ số suy giảm.
    for ($k=0; $k<100; $k++) {
        $decay=.80+$k*.002; $t=2.0; $x=2.0;
        for($i=1;$i<$n;$i++) if($hist[$i]===$last) {
            if($hist[$i-1]==='T') $t+=pow($decay,$i); else $x+=pow($decay,$i);
        }
        $push('conditional_decay_ext',$t/($t+$x),min(1,$n/24));
    }
    // Họ 24: prior run-length với 100 mức làm trơn.
    for ($k=0; $k<100; $k++) {
        $prior=.25+$k*.05; $longer=0.0; $equal=0.0; $m=0;
        foreach(array_slice($runs,0,-1) as $r) if($r['side']===$last) {
            if($r['len']>$streak) $longer++; elseif($r['len']===$streak) $equal++;
            $m++;
        }
        $p=($longer+$prior)/($longer+$equal+2*$prior);
        $push('runlength_prior_ext',$last==='T'?$p:1-$p,min(.8,$m/7));
    }

    // V20: 100.000 biến thể tham số bổ sung (10 họ x 10.000 cấu hình).
    // Tính base một lần rồi tạo các mức shrinkage khác nhau; đây là các biến thể
    // tham số tương quan, không phải 100.000 thuật toán độc lập. Chúng được gộp
    // ngay trong họ gốc để không tạo thêm phiếu họ hay thổi phồng độ tin cậy.
    $variantFamilies = ['frequency','ewma','markov','transition','run',
        'alternation','periodicity','suffix','momentum','change'];
    foreach ($variantFamilies as $familyName) {
        if (empty($groups[$familyName])) continue;
        $baseLogit = 0.0; $baseWeight = 0.0; $baseReliability = 0.0;
        foreach ($groups[$familyName] as $item) {
            $prob = $clamp($item['p'], .02, .98);
            $rel = max(0.0, min(1.0, $item['r']));
            $baseLogit += log($prob / (1.0 - $prob)) * $rel;
            $baseWeight += $rel;
            $baseReliability += $rel;
        }
        $baseP = $baseWeight > 0 ? 1.0 / (1.0 + exp(-$baseLogit / $baseWeight)) : .5;
        $baseR = count($groups[$familyName]) ? $baseReliability / count($groups[$familyName]) : 0.0;
        for ($variant = 0; $variant < 10000; $variant++) {
            // 10.000 mức shrinkage/temperature từ thận trọng đến gần tín hiệu gốc.
            $strength = .05 + (.95 * $variant / 9999.0);
            $variantP = .5 + ($baseP - .5) * $strength;
            $variantR = $baseR * (.35 + .30 * $strength);
            $groups[$familyName][] = ['p'=>$clamp($variantP), 'r'=>$variantR];
            $count++;
        }
    }

    // Equal-family pooling in log-odds space. A family with weak evidence is shrunk to 50%.
    $familyOut=[];$sum=0.0;$total=0.0;
    foreach($groups as $name=>$items){$z=0.0;$w=0.0;foreach($items as $it){$p=$clamp($it['p'],.02,.98);$r=$it['r'];$z+=log($p/(1-$p))*$r;$w+=$r;}if($w<=0)continue;$mean=$z/$w;$rel=min(1.0,$w/count($items));$familyOut[$name]=['models'=>count($items),'reliability'=>round($rel,3),'edge'=>round($mean,3)];$sum+=$mean*$rel;$total+=$rel;}
    $logit=$total>0?$sum/$total:0.0;
    $pTai=$clamp(.5+.5*tanh($logit*.42),.20,.80);
    return ['p_tai'=>$pTai,'models'=>$count,'families'=>$familyOut,'edge'=>round($logit,3),'version'=>'V20-101320+-account-calibrated'];
}


/**
 * Stable per-account strategy profile. Every license receives its own model-family
 * weighting; the profile is deterministic (does not change on refresh) and is
 * stored with the account for diagnostics. This diversifies analysis, not odds.
 */
function ai_profile_for_key(string $key): array {
    // Deterministic account-specific strategy. It is intentionally stable across refreshes,
    // but uses a wider family allocation than the previous near-identical profile.
    $families = [
        'frequency'=>.2024, 'momentum'=>.2024, 'conditional'=>.2484,
        'run'=>.1288, 'alternation'=>.092, 'recency'=>.046, 'deep100'=>.08
    ];
    $hash = hash('sha256', strtolower(trim($key)));
    $caps = []; $offset = 0;
    foreach ($families as $name => $base) {
        $chunk = hexdec(substr($hash, $offset, 8)) / 4294967295;
        $offset += 8;
        // 0.15..3.50: licenses can emphasize genuinely different model families.
        $factor = .03 + ($chunk * 5.97);
        $caps[$name] = $base * $factor;
    }
    $sum = array_sum($caps);
    foreach ($caps as $name => $value) $caps[$name] = $sum > 0 ? $value / $sum : 1 / count($families);

    // Two more stable per-license parameters prevent a universal final blend from
    // overriding the personalized ensemble on every account.
    $h1 = hexdec(substr($hash, 56, 4)) / 65535;
    $h2 = hexdec(substr($hash, 60, 4)) / 65535;
    return [
        'name'=>'PERSONAL-'.strtoupper(substr($hash, 0, 10)),
        'caps'=>$caps,
        'legacy_blend'=>.01 + ($h1 * .09),
        'regime_blend'=>.06 + ($h2 * .24),
        'deep_scale'=>.35 + ($h1 * 1.30),
        'strategy_salt'=>substr($hash, 16, 16),
        'seed'=>substr($hash, 0, 16)
    ];
}

function ai_predict_core(array $hist, array $weights, array $sessionRows = [], bool $runValidation = true, array $profile = []): array {
    // LC79 Regime Matrix V2: mô hình gọn, tách biệt tín hiệu xu hướng,
    // chuyển trạng thái, độ bền chuỗi và luân phiên. Không coi chuỗi bệt/1-1
    // là quy luật chắc chắn; xác suất luôn co về 50% khi thiếu bằng chứng.
    $hist=array_values(array_filter($hist,static fn($v)=>$v==='T'||$v==='X'));
    $n=count($hist); $last=$n?$hist[0]:'T';
    $clamp=static fn($v,$a,$b)=>max($a,min($b,(float)$v));
    $rate=static function(array $a):float {
        $m=count($a); if(!$m)return .5;
        $t=count(array_filter($a,static fn($v)=>$v==='T'));
        return ($t+2)/($m+4);
    };
    if(!$n) return ['side'=>'T','confidence'=>50,'models'=>[],
        'scores'=>['T'=>.5,'X'=>.5],
        'diagnostics'=>['history'=>0,'signal_state'=>'WAIT','evidence_level'=>'LOW',
        'method'=>'lc79-regime-matrix-v2','risk_flags'=>['CHƯA CÓ DỮ LIỆU']]];

    $seq=array_reverse($hist); $runs=[]; $runSide=$seq[0]; $runLen=1;
    for($i=1;$i<$n;$i++){ if($seq[$i]===$runSide)$runLen++; else {$runs[]=['side'=>$runSide,'len'=>$runLen];$runSide=$seq[$i];$runLen=1;} }
    $runs[]=['side'=>$runSide,'len'=>$runLen];
    $streak=1; for($i=1;$i<$n && $hist[$i]===$last;$i++)$streak++;

    $signals=[]; $models=[]; $add=function($name,$p,$reliability=1.0)use(&$signals,&$models,$clamp){
        $p=$clamp($p,.08,.92);$signals[$name]=['p'=>$p,'r'=>$clamp($reliability,0,1)];
        $models[$name]=$p>=.5?'T':'X';
    };
    // Tần suất đa cửa sổ: prior trung tính giảm nhiễu mẫu nhỏ.
    foreach([8,16,32,64] as $w){$a=array_slice($hist,0,min($w,$n));$add('freq_'.$w,$rate($a),min(1,count($a)/$w));}
    // EWMA: trọng số mới lớn hơn, đồng thời giữ một nhánh chậm.
    foreach([['momentum_fast',.34],['momentum_mid',.16],['momentum_slow',.07]] as [$name,$alpha]){
        $v=.5;foreach(array_reverse(array_slice($hist,0,80)) as $x)$v=$alpha*($x==='T'?1:0)+(1-$alpha)*$v;
        $add($name,$v,min(1,$n/24));
    }
    // Markov bậc 1-3 với prior Laplace và tối thiểu số lần xuất hiện.
    $str=implode('',$seq);
    foreach([1,2,3] as $order){
        if($n<$order+8)continue;$ctx=substr($str,-$order);$t=2;$x=2;$matches=0;
        for($i=0;$i+$order<strlen($str);$i++)if(substr($str,$i,$order)===$ctx){$str[$i+$order]==='T'?$t++:$x++;$matches++;}
        if($matches>=3)$add('markov_'.$order,$t/($t+$x),min(1,$matches/10)*($order===3?.65:1));
    }
    // Mở rộng các góc nhìn độc lập: tần suất ngắn/dài, EWMA siêu nhanh.
    foreach([5,20,40,80] as $w){$a=array_slice($hist,0,min($w,$n));$add('freq_'.$w,$rate($a),min(1,count($a)/$w));}
    $ultra=.5;foreach(array_reverse(array_slice($hist,0,40)) as $x)$ultra=.48*($x==='T'?1:0)+.52*$ultra;
    $add('ewma_ultra',$ultra,min(1,$n/18));
    // Markov bậc 4 chỉ kích hoạt khi có đủ mẫu trùng khớp.
    if($n>=20){$ctx=substr($str,-4);$t=2;$x=2;$matches=0;for($i=0;$i+4<strlen($str);$i++)if(substr($str,$i,4)===$ctx){$str[$i+4]==='T'?$t++:$x++;$matches++;}if($matches>=4)$add('markov_4',$t/($t+$x),min(.65,$matches/14));}
    // Transition có trọng số thời gian: mẫu mới có ảnh hưởng lớn hơn mẫu cũ.
    $wt=2.0;$wx=2.0;$decay=1.0;
    for($i=1;$i<$n;$i++){$same=($hist[$i]===$hist[$i-1]);$w=pow(.965,$i);if($hist[$i]==='T'){if($same)$wt+=$w;else $wx+=$w;}else{if($same)$wx+=$w;else $wt+=$w;}$decay+=$w;}
    $pStay=$last==='T'?$wt/($wt+$wx):$wx/($wt+$wx);
    $add('weighted_transition',$pStay,min(1,$n/24));
    // Khoảng cách lần xuất hiện gần nhất: dùng prior trung tính, không áp dụng quy tắc "đến lượt".
    $gapT=null;$gapX=null;foreach($hist as $i=>$v){if($v==='T'&&$gapT===null)$gapT=$i;if($v==='X'&&$gapX===null)$gapX=$i;if($gapT!==null&&$gapX!==null)break;}
    $gapT=$gapT??$n;$gapX=$gapX??$n;
    $gapTP=$clamp(.5+($gapX-$gapT)/max(12,$n)*.16,.40,.60);
    $gapXP=1-$gapTP;$add('gap_tai',$gapTP,min(1,$n/30)*.45);$add('gap_xiu',$gapXP,min(1,$n/30)*.45);
    // Cân bằng khối 5 phiên và 20 phiên để phát hiện dịch chuyển chế độ.
    $short=$rate(array_slice($hist,0,min(5,$n)));$long=$rate(array_slice($hist,0,min(20,$n)));
    $shift=$clamp(.5+($short-$long)*.9,.18,.82);$add('recent_shift',$shift,min(1,$n/20));
    $blockT=count(array_filter(array_slice($hist,0,min(10,$n)),static fn($v)=>$v==='T'));
    $blockP=($blockT+2)/(min(10,$n)+4);$add('block_balance',$blockP,min(1,$n/16));
    // Cặp/ bộ ba gần nhất: Bayesian smoothing, cần tối thiểu 4 lần lặp.
    foreach([2,3] as $ord){if($n<$ord+10)continue;$ctx=substr($str,-$ord);$t=2;$x=2;$m=0;for($i=0;$i+$ord<strlen($str);$i++)if(substr($str,$i,$ord)===$ctx){$str[$i+$ord]==='T'?$t++:$x++;$m++;}if($m>=4)$add($ord===2?'pair_bias':'triple_bias',$t/($t+$x),min(.55,$m/16));}
    // Độ hỗn loạn Shannon và độ ổn định: chỉ điều chỉnh độ mạnh tổng hợp bên dưới.
    $pRecent=$rate(array_slice($hist,0,min(20,$n)));$entropy=0.0;foreach([$pRecent,1-$pRecent] as $q)if($q>0&&$q<1)$entropy-=$q*log($q,2);
    $stability=$clamp(1-$entropy*.45,.45,1.0);$add('stability',$pRecent,min(1,$n/20)*$stability);
    // Run hazard: thống kê lịch sử xem chuỗi cùng phía thường kết thúc ở độ dài nào.
    $endSame=2;$endFlip=2;foreach($runs as $rr){if($rr['len']>=max(1,$streak-1)){if($rr['side']===$last)$endSame++;else $endFlip++;}}
    $hazardSame=$endSame/($endSame+$endFlip);$add('run_hazard',$last==='T'?$hazardSame:1-$hazardSame,min(.7,count($runs)/12));
    // Xác suất tiếp diễn chuỗi ở cùng độ dài, chỉ dựa trên các run lịch sử.
    $same=2;$flip=2;$runSamples=0;
    foreach($runs as $r)if($r['side']===$last && $r['len'] >= $streak){$r['len']>$streak?$same++:$flip++;$runSamples++;}
    $runContinue=$same/($same+$flip);
    if($runSamples>=2)$add('run_survival',$last==='T'?$runContinue:1-$runContinue,min(1,$runSamples/8));
    // Chuyển tiếp theo phía hiện tại.
    $st=2;$sf=2;$xt=2;$xf=2;
    for($i=1;$i<$n;$i++){
        if($hist[$i]==='T'){$hist[$i-1]==='T'?$st++:$sf++;}
        else {$hist[$i-1]==='X'?$xt++:$xf++;}
    }
    $trans=$last==='T'?$st/($st+$sf):$xf/($xt+$xf);
    $add('transition',$trans,min(1,$n/20));
    // Luân phiên 1-1: nhận diện chế độ nhưng làm mềm mạnh, không đảo cứng.
    $recentN=min(16,$n);$flips=0;
    for($i=1;$i<$recentN;$i++)if($hist[$i]!==$hist[$i-1])$flips++;
    $flipRate=$flips/max(1,$recentN-1);
    $pattern11=($recentN>=8 && $flipRate>=.72);
    $pAlt=$last==='T'?1-$flipRate:$flipRate;
    $add('alternation',$pAlt,min(1,($recentN-1)/12)*.65);
    // So sánh hai khối gần nhất để nhận biết xu hướng/chuyển chế độ.
    $a=array_slice($hist,0,min(12,$n));$b=array_slice($hist,12,min(12,max(0,$n-12)));
    $trend=$b ? $clamp(.5+($rate($a)-$rate($b))*.8,.15,.85):.5;
    $add('block_trend',$trend,min(1,count($b)/12));
    // 100 lớp chuyên sâu; mỗi lớp được lưu để hiệu chỉnh riêng, nhưng chỉ
    // đóng góp qua một nhóm tổng hợp nhằm tránh đếm trùng tín hiệu.
    $deepLayers=ai_deep_100_layers($hist,$rate,$clamp);
    foreach($deepLayers as $layerName=>$layerData){
        $layerData['r']=$clamp($layerData['r']*(float)($weights[$layerName]??1.0)*(float)($profile['deep_scale']??1.0),0,1);
        $signals[$layerName]=$layerData;
        $models[$layerName]=$layerData['p']>=.5?'T':'X';
    }
    // Apply the account's learned reliability to ALL emitted model signals,
    // not just the 100 deep layers. This was missing in V4 and made most
    // per-account learning data ineffective in the final ensemble.
    foreach($signals as $signalName=>$signalData){
        if(str_starts_with((string)$signalName,'deep_layer_')) continue;
        $learned=(float)($weights[$signalName]??1.0);
        $signals[$signalName]['r']=$clamp((float)$signalData['r']*$learned,.0,1.0);
    }
    // Gộp theo họ độc lập, tránh cộng phiếu nhiều biến thể cùng nguồn.
    $families=[
      'frequency'=>['freq_5','freq_8','freq_16','freq_20','freq_32','freq_40','freq_64','freq_80','block_balance','stability'],
      'momentum'=>['momentum_fast','momentum_mid','momentum_slow','ewma_ultra','block_trend','recent_shift'],
      'conditional'=>['markov_1','markov_2','markov_3','markov_4','transition','weighted_transition','pair_bias','triple_bias'],
      'run'=>['run_survival','run_hazard'], 'alternation'=>['alternation'],
      'recency'=>['gap_tai','gap_xiu'],
      'deep100'=>array_keys($deepLayers)
    ];
    // Các họ cũ giữ 92% trọng số; 100 lớp mới chỉ nhận 8% tổng trọng số.
    $caps=['frequency'=>.2024,'momentum'=>.2024,'conditional'=>.2484,'run'=>.1288,'alternation'=>.092,'recency'=>.046,'deep100'=>.08];
    if (isset($profile['caps']) && is_array($profile['caps'])) {
        $caps = array_merge($caps, $profile['caps']);
        $capTotal = array_sum($caps);
        if ($capTotal > 0) foreach ($caps as $family => $cap) $caps[$family] = max(0.0, (float)$cap) / $capTotal;
    }
    $z=0;$totalW=0;$votes=['T'=>0,'X'=>0];$familyDiag=[];
    foreach($families as $fam=>$names){
        $fz=0;$fw=0;$ft=0;$fx=0;
        foreach($names as $name)if(isset($signals[$name])){
            $g=$signals[$name];$w=$g['r'];$pp=$clamp($g['p'],.04,.96);
            $fz+=log($pp/(1-$pp))*$w;$fw+=$w;
            if($pp>=.5)$ft++;else$fx++;
        }
        if(!$fw)continue;$mean=$fz/$fw;$weight=$caps[$fam];
        $z+=$mean*$weight;$totalW+=$weight;$votes['T']+=$ft;$votes['X']+=$fx;
        $familyDiag[$fam]=['active'=>$ft+$fx,'tai'=>$ft,'xiu'=>$fx,'edge'=>round($mean,3),'weight'=>$weight];
    }
    $raw=$totalW?($z/$totalW):0;
    // Nhiễu cao hoặc chuỗi dài làm giảm độ quyết đoán, không tự động bẻ cầu.
    $noisePenalty=$flipRate>.82?.35:($flipRate>.70?.58:($flipRate>.58?.78:1));
    $strength=$raw*$noisePenalty*$stability*($streak>=8?.48:($streak>=5?.72:1));
    $pTai=$clamp(.5+.5*tanh($strength*.62),.12,.88);
    $consensus=max($votes['T'],$votes['X'])/max(1,$votes['T']+$votes['X']);
    $pTai=.5+($pTai-.5)*($n<12?.35:($n<24?.62:1));
    if($consensus<.58)$pTai=.5+($pTai-.5)*.60;
    $pTai=$clamp($pTai,.12,.88);

    $side=$pTai>=.5?'T':'X';

    // V17 multi-family ensemble: 120 variants / 12 families, pooled by family.
    // Blend conservatively; the dedicated 1-1 and streak regime layer below
    // retains final priority when the recent structure has enough evidence.
    $v17=ai_multi_model_v18($hist);
    $baseLegacyBlend=$n>=16?0.24:0.12;
    $v17Blend=isset($profile['legacy_blend'])?(float)$profile['legacy_blend']:$baseLegacyBlend;
    $v17Blend=$clamp($v17Blend,0.04,0.32);
    $pTai=$clamp($pTai*(1-$v17Blend)+$v17['p_tai']*$v17Blend,.16,.84);

    // Regime-follow layer: condition on the actual current structure instead
    // of letting unrelated frequency/Markov votes reverse a clear 1-1 or run.
    // Hist is newest-first. This is a pattern estimator, not a guarantee.
    $regimeMode='MIXED'; $regimeSamples=0; $regimeEdge=0.0;
    $recentAlt=array_slice($hist,0,min(10,$n));
    $altTransitions=max(0,count($recentAlt)-1); $altFlips=0;
    for($i=1;$i<count($recentAlt);$i++) if($recentAlt[$i]!==$recentAlt[$i-1]) $altFlips++;
    $altRate=$altTransitions?$altFlips/$altTransitions:0.0;

    if($altTransitions>=7 && $altRate>=.75) {
        // Estimate P(flip) with a weak Beta(2,2) prior.
        $pFlip=($altFlips+2.0)/($altTransitions+4.0);
        $regimePTai=$last==='T'?1.0-$pFlip:$pFlip;
        $regimeMode='ALTERNATING';
        $regimeSamples=$altTransitions;
        $regimeEdge=abs($regimePTai-.5);
        // Strong recent alternation gets priority, but never certainty.
        $baseBlend=$clamp(.55 + min(.15,($altRate-.75)*.6),.55,.70);
        $personalBlend=(float)($profile['regime_blend']??.42);
        $blend=$clamp(($baseBlend*.25)+($personalBlend*.75),.06,.34);
        $pTai=$clamp($pTai*(1-$blend)+$regimePTai*$blend,.20,.80);
    } elseif($streak>=3) {
        // For a live streak, count completed historical runs of the same side
        // that reached this exact length: longer runs survived; equal runs ended.
        $survived=0; $ended=0;
        foreach(array_slice($runs,0,-1) as $pastRun) {
            if($pastRun['side']!==$last) continue;
            if($pastRun['len']>$streak) $survived++;
            elseif($pastRun['len']===$streak) $ended++;
        }
        $regimeSamples=$survived+$ended;
        if($regimeSamples>=2) {
            $pContinue=($survived+2.0)/($regimeSamples+4.0);
            $regimePTai=$last==='T'?$pContinue:1.0-$pContinue;
            $regimeMode='STREAK_FOLLOW';
            $regimeEdge=abs($regimePTai-.5);
            $baseBlend=$clamp(.45+min(.20,$regimeSamples*.025),.45,.65);
            $personalBlend=(float)($profile['regime_blend']??.42);
            $blend=$clamp(($baseBlend*.25)+($personalBlend*.75),.05,.32);
            $pTai=$clamp($pTai*(1-$blend)+$regimePTai*$blend,.20,.80);
        } else {
            // No comparable historical run: do not invent continuation odds.
            $regimeMode='LONG_STREAK_LOW_SAMPLE';
            $pTai=.5+($pTai-.5)*.45;
        }
    }
    $side=$pTai>=.5?'T':'X';


    // Kiểm định walk-forward trên quá khứ: chỉ đánh giá, không dùng để ép hướng.
    $wfHits=0;$wfTests=0;$wfRecentHits=0;$wfRecentTests=0;
    if($runValidation && $n>=22){
        for($k=min(12,$n-12);$k>=1;$k--){
            $past=array_slice($hist,$k);if(count($past)<12)continue;
            $rr=ai_predict_core($past,$weights,[],false,$profile);$actual=$hist[$k-1];
            $wfTests++;if($rr['side']===$actual)$wfHits++;
            if($k<=6){$wfRecentTests++;if($rr['side']===$actual)$wfRecentHits++;}
        }
    }
    $wfRate=$wfTests?$wfHits/$wfTests:.5;
    $score=(int)round(50+min(15,abs($pTai-.5)*48+max(0,$consensus-.5)*8+min(1,$n/40)*3));
    $score=min(65,max(50,$score));
    if($n<12)$score=min(55,$score);
    if($pattern11||$flipRate>.82)$score=min(57,$score);
    if($wfTests>=8&&$wfRate<.45)$score=min(55,$score);
    $state=$n<12?'WAIT':(($pattern11||$flipRate>.82||($wfTests>=8&&$wfRate<.45))?'RISK_HIGH':($consensus<.58?'WEAK':'ACTIVE'));
    $longest=0;foreach($runs as $r)$longest=max($longest,$r['len']);
    $risk=[];if($n<12)$risk[]='DỮ LIỆU ÍT';if($flipRate>.70)$risk[]='BIẾN ĐỘNG / ĐẢO CHIỀU CAO';
    if($pattern11)$risk[]='MẪU 1-1 / LUÂN PHIÊN';if($streak>=5)$risk[]='CẦU BỆT DÀI — KHÔNG TỰ ĐỘNG ĐẢO';
    if($consensus<.58)$risk[]='MÔ HÌNH CHƯA ĐỒNG THUẬN';if($wfTests>=8&&$wfRate<.45)$risk[]='KIỂM ĐỊNH GẦN ĐÂY YẾU';
    $diag=[
      'history'=>$n,'streak'=>$streak,'last'=>$last,'regime_mode'=>$regimeMode,'regime_samples'=>$regimeSamples,'regime_edge'=>round($regimeEdge,3),'flip_rate'=>round($flipRate,3),'recent_flip_rate'=>round($flipRate,3),
      'pattern_1_1'=>$pattern11,'recent_tai_rate'=>round($rate($a),3),'prior_tai_rate'=>round($b?$rate($b):.5,3),
      'run_continue_posterior'=>round($runContinue,3),'run_samples'=>$runSamples,
      'run_shape'=>implode('-',array_map(static fn($r)=>min(9,$r['len']),array_slice($runs,-8))),
      'longest_run'=>$longest,'recent20_tai'=>count(array_filter(array_slice($hist,0,20),static fn($v)=>$v==='T')),
      'recent20_xiu'=>count(array_filter(array_slice($hist,0,20),static fn($v)=>$v==='X')),
      'cau_matched'=>0,'cau_coverage'=>0,'cau_signal'=>'NONE','cau_strength'=>0,'cau_hot'=>[],
      'vote_consensus'=>round($consensus,3),'votes'=>$votes,'family_diagnostics'=>$familyDiag,
      'model_count'=>count($models),'v17_model_count'=>(int)($v17['models']??0),'v17_families'=>$v17['families']??[],'v17_blend'=>$v17Blend,'active_signal_groups'=>count($signals),'configured_layers'=>count($weights),'deep_analysis_layers'=>count($deepLayers),'deep_layer_families'=>10,
      'walkforward_hits'=>$wfHits,'walkforward_tests'=>$wfTests,'walkforward_accuracy'=>round($wfRate,3),
      'walkforward_recent_accuracy'=>$wfRecentTests?round($wfRecentHits/$wfRecentTests,3):null,
      'dice_diagnostics'=>[],'score_semantics'=>'PATTERN_STRENGTH_ONLY','p_tai_model'=>round($pTai,4),
      'signal_state'=>$state,'signal_score'=>$score,'evidence_level'=>$n<12?'LOW':($n<30?'BUILDING':'ESTABLISHED'),
      'regime'=>$pattern11?'ALTERNATING':($flipRate<.30?'TRENDING':($flipRate>.70?'NOISY':'MIXED')),
      'risk_flags'=>$risk,'confidence_label'=>$state==='WAIT'?'CHỜ DỮ LIỆU':($state==='RISK_HIGH'?'RỦI RO CAO':($state==='WEAK'?'TÍN HIỆU YẾU':'THAM KHẢO')),
      'method'=>'lc79-per-account-learned-reliability-v23','account_strategy'=>$profile['name']??'DEFAULT','account_family_weights'=>$caps,'account_legacy_blend'=>round($v17Blend,3),'account_deep_scale'=>round((float)($profile['deep_scale']??1.0),3),'account_strategy_salt'=>$profile['strategy_salt']??null,'account_regime_blend'=>round((float)($profile['regime_blend']??.42),3),'signal_scale'=>'50-65 pattern-strength score; not win probability','entropy'=>round($entropy,3),'stability_factor'=>round($stability,3),'extended_models'=>count($models)
    ];
    return ['side'=>$side,'confidence'=>$score,'models'=>$models,'scores'=>['T'=>round($pTai,4),'X'=>round(1-$pTai,4)],'diagnostics'=>$diag];
}


/**
 * LC79 ALT ENGINE — bộ tín hiệu gọn, độc lập, không dùng lại ensemble cũ.
 * Đây chỉ là bộ phân tích mẫu lịch sử; không đảm bảo kết quả thắng.
 */
function ai_predict_alt(array $hist): array {
    /*
     * ZENITH STAT V1
     * Bộ phân tích mới, độc lập với engine cũ.
     * Mục tiêu: đo tín hiệu lịch sử một cách bảo thủ, không khẳng định
     * một kết quả ngẫu nhiên có thể được dự đoán chắc chắn.
     */
    $hist = array_values(array_filter($hist, static fn($v) => $v === 'T' || $v === 'X'));
    $n = count($hist);
    $clamp = static fn($v,$a,$b) => max($a,min($b,(float)$v));
    $bayes = static function(array $a): float {
        $m=count($a); if(!$m) return .5;
        $t=count(array_filter($a,static fn($v)=>$v==='T'));
        return ($t+2.0)/($m+4.0);
    };
    $logit = static fn($p) => log($p/max(.0001,1-$p));

    if ($n < 6) {
        return [
            'side'=>'T','confidence'=>50,'models'=>[],
            'scores'=>['T'=>.5,'X'=>.5],
            'diagnostics'=>[
                'history'=>$n,'signal_state'=>'WAIT','method'=>'zenith-stat-v1',
                'signal_score'=>50,'evidence_level'=>'LOW',
                'risk_flags'=>['CHƯA ĐỦ DỮ LIỆU'],
                'note'=>'Tín hiệu tham khảo từ lịch sử; không phải xác suất thắng.'
            ]
        ];
    }

    $last=$hist[0];
    $streak=1; while($streak<$n && $hist[$streak]===$last)$streak++;
    $chron=array_reverse($hist); // cũ -> mới
    $models=[]; $signals=[];
    $add=function(string $name,float $p,float $w)use(&$signals,&$models,$clamp){
        $p=$clamp($p,.08,.92); $w=$clamp($w,0,3);
        $signals[$name]=['p'=>$p,'w'=>$w];
        $models[$name]=$p>=.5?'T':'X';
    };

    // 1) Tần suất nhiều cửa sổ: ngắn để bắt thay đổi, dài để chống nhiễu.
    foreach([6,12,24,40] as $w){
        $a=array_slice($hist,0,min($w,$n));
        $p=$bayes($a);
        $rel=min(1,count($a)/$w);
        $add('freq_'.$w,$p,.75*$rel);
    }

    // 2) EWMA: ưu tiên dữ liệu mới nhưng không đẩy xác suất quá xa 50/50.
    foreach([.18,.08] as $idx=>$alpha){
        $v=.5;
        foreach($chron as $x)$v=$alpha*($x==='T'?1:0)+(1-$alpha)*$v;
        $add($idx===0?'ewma_fast':'ewma_slow',$v,min(1,$n/18));
    }

    // 3) Chuyển trạng thái: P(next=T | current=T/X), có Laplace prior.
    $tt=2.;$tx=2.;$xt=2.;$xx=2.;
    for($i=0;$i<$n-1;$i++){
        $a=$chron[$i];$b=$chron[$i+1];
        if($a==='T'&&$b==='T')$tt++; elseif($a==='T')$tx++;
        elseif($b==='T')$xt++; else $xx++;
    }
    $pNextT=$last==='T' ? $tt/($tt+$tx) : $xt/($xt+$xx);
    $transWeight=min(1.25,($n-1)/18);
    $add('transition',$pNextT,$transWeight);

    // 4) Markov bậc 2: chỉ dùng khi ngữ cảnh gần nhất xuất hiện đủ lần.
    $ctx=substr(implode('',$chron),-2);$mt=2.;$mx=2.;$matches=0;
    for($i=0;$i+2<$n;$i++){
        if($chron[$i].$chron[$i+1]===$ctx){
            $matches++;
            if($chron[$i+2]==='T')$mt++;else$mx++;
        }
    }
    if($matches>=3)$add('context2',$mt/($mt+$mx),min(1.15,$matches/8));

    // 5) Markov bậc 3: tín hiệu phụ, tránh cho mẫu hiếm chi phối toàn bộ.
    $ctx3=substr(implode('',$chron),-3);$m3t=2.;$m3x=2.;$m3=0;
    for($i=0;$i+3<$n;$i++){
        if($chron[$i].$chron[$i+1].$chron[$i+2]===$ctx3){
            $m3++;
            if($chron[$i+3]==='T')$m3t++;else$m3x++;
        }
    }
    if($m3>=3)$add('context3',$m3t/($m3t+$m3x),min(.9,$m3/9));

    // 6) Chế độ luân phiên / chuỗi: chỉ tạo tín hiệu khi có bằng chứng đủ rõ.
    $recentN=min(14,$n);$flips=0;
    for($i=0;$i<$recentN-1;$i++)if($hist[$i]!==$hist[$i+1])$flips++;
    $flipRate=$flips/max(1,$recentN-1);
    if($flipRate>=.72){
        $pFlip=($flips+2.0)/($recentN-1+4.0);
        $add('alternation',$last==='T'?1-$pFlip:$pFlip,1.10);
    }elseif($streak>=3){
        // Ước lượng sống sót của các run hoàn tất trong lịch sử.
        $survive=2.;$end=2.;
        for($i=0;$i<$n;){
            $side=$chron[$i];$len=1;$i++;
            while($i<$n&&$chron[$i]===$side){$len++;$i++;}
            if($side===$last){
                if($len>$streak)$survive++;
                elseif($len===$streak)$end++;
            }
        }
        $pCont=$survive/($survive+$end);
        $add('run_survival',$last==='T'?$pCont:1-$pCont,min(1.05,($survive+$end)/10));
    }

    // 7) So sánh block gần nhất với block trước đó để phát hiện đổi chế độ.
    $a=array_slice($hist,0,min(10,$n));
    $b=array_slice($hist,10,min(10,max(0,$n-10)));
    if(count($b)>=6){
        $pa=$bayes($a);$pb=$bayes($b);
        $shift=$clamp(.5+($pa-$pb)*.85,.20,.80);
        $add('regime_shift',$shift,min(1,count($b)/10));
    }

    // 8) Robust consensus: tổng hợp log-odds có trọng số, rồi co mạnh về 50/50.
    $z=0.;$wSum=0.;$votes=['T'=>0,'X'=>0];
    foreach($signals as $name=>$g){
        $z += $logit($g['p'])*$g['w']; $wSum += $g['w'];
        $votes[$g['p']>=.5?'T':'X']++;
    }
    $raw=$wSum>0?$z/$wSum:0.;
    $pT=.5+.5*tanh($raw*.55);

    // Không cho tín hiệu đơn lẻ tạo độ tự tin quá mức.
    $consensus=max($votes['T'],$votes['X'])/max(1,$votes['T']+$votes['X']);
    $sampleFactor=$clamp($n/30,.25,1);
    $noiseFactor=$flipRate>=.80?.55:($flipRate>=.68?.72:1.0);
    $consensusFactor=.65+.35*$consensus;
    $pT=.5+($pT-.5)*$sampleFactor*$noiseFactor*$consensusFactor;
    $pT=$clamp($pT,.25,.75);

    $side=$pT>=.5?'T':'X';
    $edge=abs($pT-.5);
    $confidence=(int)round(50+min(14,$edge*70));
    if($n<12)$confidence=min($confidence,55);
    if($flipRate>=.80)$confidence=min($confidence,55);
    if($consensus<.60)$confidence=min($confidence,56);

    $state=$n<12?'WAIT':(($confidence>=60&&$consensus>=.62)?'ACTIVE':($confidence>=55?'WEAK':'RISK_HIGH'));
    $risk=[];
    if($n<12)$risk[]='DỮ LIỆU ÍT';
    if($flipRate>=.68)$risk[]='BIẾN ĐỘNG CAO';
    if($streak>=5)$risk[]='CHUỖI DÀI';
    if($consensus<.60)$risk[]='THIẾU ĐỒNG THUẬN';

    // Walk-forward nhẹ để đo chất lượng tín hiệu trên chính dữ liệu quá khứ.
    $wfHits=0;$wfTests=0;
    if($n>=18){
        $limit=min(10,$n-8);
        for($cut=1;$cut<=$limit;$cut++){
            $train=array_slice($hist,$cut);
            if(count($train)<8)continue;
            $actual=$hist[$cut-1];
            $recent=array_slice($train,0,min(8,count($train)));
            $pred=$bayes($recent)>=.5?'T':'X';
            $wfTests++; if($pred===$actual)$wfHits++;
        }
    }
    $wfRate=$wfTests?$wfHits/$wfTests:null;

    $method='zenith-stat-v1';
    $diag=[
        'history'=>$n,'streak'=>$streak,'last'=>$last,
        'flip_rate'=>round($flipRate,3),
        'vote_consensus'=>round($consensus,3),'votes'=>$votes,
        'signal_state'=>$state,'signal_score'=>$confidence,
        'evidence_level'=>$n<12?'LOW':($n<30?'BUILDING':'ESTABLISHED'),
        'regime'=>$flipRate>=.68?'ALTERNATING/NOISY':($flipRate<.30?'TRENDING':'MIXED'),
        'walkforward_hits'=>$wfHits,'walkforward_tests'=>$wfTests,
        'walkforward_accuracy'=>$wfRate===null?null:round($wfRate,3),
        'p_tai_model'=>round($pT,4),
        'active_signal_groups'=>count($signals),
        'risk_flags'=>$risk,
        'method'=>$method,
        'score_semantics'=>'SIGNAL STRENGTH ONLY',
        'note'=>'Phân tích thống kê lịch sử; không phải xác suất thắng và không đảm bảo kết quả.'
    ];
    return [
        'side'=>$side,'confidence'=>$confidence,'models'=>$models,
        'scores'=>['T'=>round($pT,4),'X'=>round(1-$pT,4)],
        'diagnostics'=>$diag
    ];
}

function engine_predict(string $key, array $sessions): ?array {
    $ordered=array_values(array_filter($sessions,static fn($r)=>is_array($r)&&isset($r['id'])));
    usort($ordered,static fn($a,$b)=>(int)$b['id']<=>(int)$a['id']);
    $hist=[];$latestId=0;
    foreach($ordered as $row){$r=map_result((string)($row['resultTruyenThong']??''));if($r!==null){$hist[]=$r==='TAI'?'T':'X';if($latestId===0)$latestId=(int)$row['id'];}}
    if(!$hist)return null;
    $state=key_load($key);$weights=array_merge(ai_default_weights(),$state['ai_weights']??[]);
    $profile=ai_profile_for_key($key);
    $r=ai_predict_alt($hist);
    key_update($key,function($d)use($r,$hist,$latestId,$profile){
        $d['ai_strategy_profile']=$profile['name'];
        $d['ai_strategy_parameters']=['family_weights'=>$profile['caps'],'legacy_blend'=>$profile['legacy_blend'],'regime_blend'=>$profile['regime_blend'],'seed'=>$profile['seed']];
        $d['ai_pending_models']=$r['models'];
        $d['ai_pending_context']=implode('',array_reverse(array_slice($hist,0,16)));
        $d['ai_pending_for_session']=$latestId+1;
        $d['ai_last_analysis_at']=time();$d['ai_last_diagnostics']=$r['diagnostics'];return $d;
    });
    return ['prediction'=>$r['side']==='T'?'TAI':'XIU','base'=>$r['side'],'final_sym'=>$r['side'],'confidence'=>$r['confidence'],'history_count'=>count($hist),'models'=>$r['models'],'parameter_variants'=>0,'scores'=>$r['scores'],'diagnostics'=>$r['diagnostics']];
}

// ═══════ TINY WS ═══════
class TinyWS {
    public $sock; public $error = '';
    private $h, $p, $path, $headers;
    public function __construct($h, $p, $path, $headers = []) {
        $this->h = $h; $this->p = $p; $this->path = $path; $this->headers = $headers;
    }
    public function connect(): bool {
        $ctx = stream_context_create(['ssl'=>['verify_peer'=>false,'verify_peer_name'=>false,'allow_self_signed'=>true]]);
        $this->sock = @stream_socket_client("tls://{$this->h}:{$this->p}", $en, $es, 8, STREAM_CLIENT_CONNECT, $ctx);
        if (!$this->sock) { $this->error = "TCP: $en:$es"; return false; }
        stream_set_timeout($this->sock, 10); stream_set_blocking($this->sock, true);
        $key = base64_encode(random_bytes(16));
        $req = "GET {$this->path} HTTP/1.1\r\nHost: {$this->h}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {$key}\r\nSec-WebSocket-Version: 13\r\nOrigin: https://{$this->h}\r\nUser-Agent: Mozilla/5.0\r\n";
        foreach ($this->headers as $hd) $req .= $hd . "\r\n";
        $req .= "\r\n";
        fwrite($this->sock, $req);
        $resp = ''; $dl = microtime(true) + 8;
        while (!str_contains($resp, "\r\n\r\n") && microtime(true) < $dl) {
            $c = fread($this->sock, 2048);
            if ($c === false || $c === '') { $this->error = 'Handshake no data'; return false; }
            $resp .= $c;
        }
        if (stripos($resp, ' 101') === false) { $this->error = 'Handshake: '.substr($resp,0,100); return false; }
        return true;
    }
    public function sendRaw(string $p): void {
        if (!$this->sock) return;
        $len = strlen($p); $f = chr(0x81);
        if ($len < 126) $f .= chr(0x80 | $len);
        elseif ($len < 65536) $f .= chr(0x80 | 126) . pack('n', $len);
        else $f .= chr(0x80 | 127) . pack('J', $len);
        $m = random_bytes(4); $f .= $m;
        for ($i = 0; $i < $len; $i++) $f .= $p[$i] ^ $m[$i % 4];
        @fwrite($this->sock, $f);
    }
    public function readOneFrame(int $to = 1): ?array {
        if (!$this->sock) return null;
        $r = [$this->sock]; $w = null; $e = null;
        $n = @stream_select($r, $w, $e, $to, 0);
        if ($n === false) return null;
        if ($n === 0) return [];
        $hdr = @fread($this->sock, 2);
        if ($hdr === false || strlen($hdr) < 2) return null;
        $b1 = ord($hdr[0]); $b2 = ord($hdr[1]);
        $op = $b1 & 0x0f; $masked = ($b2 & 0x80) !== 0; $len = $b2 & 0x7f;
        if ($len === 126) { $ext = @fread($this->sock, 2); if (strlen($ext) < 2) return null; $len = unpack('n', $ext)[1]; }
        elseif ($len === 127) { $ext = @fread($this->sock, 8); if (strlen($ext) < 8) return null; $len = unpack('J', $ext)[1]; }
        $mask = null;
        if ($masked) { $mask = @fread($this->sock, 4); if (strlen($mask) < 4) return null; }
        $data = '';
        while (strlen($data) < $len) {
            $c = @fread($this->sock, $len - strlen($data));
            if ($c === false || $c === '') return null;
            $data .= $c;
        }
        if ($mask) { $u = ''; for ($i = 0; $i < $len; $i++) $u .= $data[$i] ^ $mask[$i % 4]; $data = $u; }
        if ($op === 0x8) return null;
        if ($op === 0x9) { $this->sendPong($data); return []; }
        if ($op === 0xA) return [];
        if ($op === 0x0 || $op === 0x1) return [$data];
        return [];
    }
    private function sendPong(string $pl): void {
        if (!$this->sock) return;
        $len = strlen($pl); $f = chr(0x8A);
        if ($len < 126) $f .= chr(0x80 | $len);
        elseif ($len < 65536) $f .= chr(0x80 | 126) . pack('n', $len);
        else $f .= chr(0x80 | 127) . pack('J', $len);
        $m = random_bytes(4); $f .= $m;
        for ($i = 0; $i < $len; $i++) $f .= $pl[$i] ^ $m[$i % 4];
        @fwrite($this->sock, $f);
    }
    public function close(): void { if ($this->sock) @fclose($this->sock); $this->sock = null; }
}

// ═══════ WS BET ═══════
function do_ws_bet(string $key, array $s, array &$actions): array {
    global $CFG;
    if (empty($s['token'])) return ['ok'=>false, 'reason'=>'Missing token'];
    $pred = $s['pending_pred'] ?? null;
    if (!$pred) return ['ok'=>false, 'reason'=>'No pending_pred'];
    // Never silently turn an unrecognized prediction into XIU.
    if (in_array($pred, ['Tài','T','TAI'], true)) $side = 'TAI';
    elseif (in_array($pred, ['Xỉu','X','XIU'], true)) $side = 'XIU';
    else return ['ok'=>false, 'reason'=>'Invalid prediction side; bet cancelled'];
    $ps = (int)($s['pending_session'] ?? 0);
    $amount = (int)($s['pending_bet_amount'] ?? 10000);
    if ($amount < 1000) $amount = 1000;

    $wsPath = rtrim($CFG['game']['ws_path'], '/') . '/?EIO=4&transport=websocket';
    $ws = new TinyWS($CFG['game']['ws_host'], 443, $wsPath, ['Authorization: Bearer ' . $s['token']]);
    if (!$ws->connect()) {
        key_log($key, 'error', '❌ WS connect: ' . $ws->error);
        return ['ok'=>false, 'reason'=>'Connect: '.$ws->error];
    }
    key_log($key, 'info', '✅ WS connected');

    $auth = json_encode(['token'=>$s['token']], JSON_UNESCAPED_UNICODE);
    $stage = 'wait_open';
    $joined = false; $done = false;
    $sawBetting = false; $lastTickState = '';
    $deadline = microtime(true) + 8;

    while (microtime(true) < $deadline) {
        $frames = $ws->readOneFrame(1);
        if ($frames === null) {
            $ws->close();
            return ['ok'=>false, 'reason'=>'WS closed at: '.$stage];
        }
        if ($frames === []) continue;
        foreach ($frames as $pkt) {
            if ($pkt === '' || $pkt === null) continue;
            if (str_starts_with($pkt, '0{')) {
                $stage = 'auth_sent';
                $ws->sendRaw('40/txmd5,' . $auth);
                continue;
            }
            if ($pkt === '2') { $ws->sendRaw('3'); continue; }
            if ($pkt === '3' || $pkt === '6') continue;
            if ($pkt === '1') { $ws->close(); return ['ok'=>false, 'reason'=>'Engine.IO close']; }
            if (!str_starts_with($pkt, '4')) continue;
            $sio = substr($pkt, 1);
            if (str_starts_with($sio, '0/txmd5,')) { $stage = 'joined'; $joined = true; continue; }
            if (str_starts_with($sio, '1')) { $ws->close(); return ['ok'=>false, 'reason'=>'SIO disconnect']; }
            if (str_starts_with($sio, '4')) { $ws->close(); return ['ok'=>false, 'reason'=>'CONNECT_ERROR: '.substr($sio,0,80)]; }
            if (!str_starts_with($sio, '2')) continue;

            $body = substr($sio, 1);
            if (str_starts_with($body, '/txmd5,')) $body = substr($body, strlen('/txmd5,'));
            $msg = json_decode($body, true);
            if (!is_array($msg) || count($msg) < 1) continue;
            $ev = $msg[0] ?? ''; $d = $msg[1] ?? [];

            if ($ev === 'tick-update') {
                $state = $d['state'] ?? '';
                $tickSid = isset($d['id']) ? (int)$d['id'] : (isset($d['sessionId']) ? (int)$d['sessionId'] : null);
                if ($state !== $lastTickState) $lastTickState = $state;
                if ($state === 'BETTING' && $joined && !$done) {
                    if ($tickSid !== null && $tickSid < $ps) continue;
                    $sawBetting = true;
                    $stage = 'bet_sent';
                    $ws->sendRaw('42/txmd5,' . json_encode(['bet', ['type'=>$side, 'amount'=>$amount]], JSON_UNESCAPED_UNICODE));
                    $done = true;
                    key_log($key, 'success', '💰 Bet: #'.$ps.' '.$side.' '.number_format($amount));
                    $actions[] = ['type'=>'bet', 'msg'=>"Bet #$ps $side $amount"];
                    key_update($key, function($dd) use ($ps, $amount) {
                        $dd['bet_session'] = $ps;
                        $dd['bet_amount'] = $amount;
                        return $dd;
                    });
                    $wait = microtime(true) + 2;
                    while (microtime(true) < $wait) {
                        $more = $ws->readOneFrame(1);
                        if ($more === null || $more === []) continue;
                        foreach ($more as $p2) {
                            if ($p2 === '2') { $ws->sendRaw('3'); continue; }
                            if (!str_starts_with($p2, '4')) continue;
                            $s2 = substr($p2, 1);
                            if (!str_starts_with($s2, '2')) continue;
                            $b2 = substr($s2, 1);
                            if (str_starts_with($b2, '/txmd5,')) $b2 = substr($b2, strlen('/txmd5,'));
                            $m2 = json_decode($b2, true);
                            if (!is_array($m2)) continue;
                            if (($m2[0] ?? '') === 'bet-result') {
                                key_log($key, 'success', '✅ Bet ACK');
                                if (isset($m2[1]['postBalance'])) {
                                    key_update($key, function($dd) use ($m2) {
                                        $dd['last_post_balance'] = $m2[1]['postBalance'];
                                        return $dd;
                                    });
                                }
                            }
                        }
                    }
                    $ws->close();
                    return ['ok'=>true, 'reason'=>'Bet sent + ack'];
                }
            }
            if ($ev === 'session-result') { $ws->close(); return ['ok'=>false, 'reason'=>'Session settled before bet']; }
        }
    }
    $ws->close();
    $reason = 'Timeout 8s — stage='.$stage;
    if ($joined && !$sawBetting) $reason .= ' (no BETTING)';
    key_log($key, 'error', '❌ ' . $reason);
    return ['ok'=>false, 'reason'=>$reason];
}

// ═══════ WORKER ═══════
function worker_step(string $key): array {
    $actions = [];
    $s = key_load($key);
    if (!$s) return $actions;
    $cfg = $s['config'] ?? [];
    // Worker luôn đồng bộ dữ liệu + chạy phân tích kể cả khi đang TẮT CƯỢC.
    // Khi auto=false chỉ ghi nhận dự báo, tuyệt đối không gửi lệnh cược.
    $autoEnabled = !empty($cfg['auto']) && empty($cfg['paused']);

    $pTarget = (int)($cfg['profit_stop'] ?? 0);
    if ($pTarget > 0 && (int)($s['profit_total'] ?? 0) >= $pTarget && empty($s['pending_pred'])) {
        key_update($key, function($d) { $d['config']['auto'] = false; $d['config']['paused'] = true; return $d; });
        key_log($key, 'success', '🎉 ĐẠT MỤC TIÊU');
        return $actions;
    }

    $data = fetch_sessions_api();
    if (!$data || empty($data['list'])) {
        if (($s['last_api_fail_log'] ?? 0) < time() - 60) {
            key_log($key, 'warn', '⚠️ sessions API fail');
            key_update($key, fn($d) => array_merge($d, ['last_api_fail_log' => time()]));
        }
        return $actions;
    }
    $sessions = $data['list'];

    $latestId = 0;
    foreach ($sessions as $row) {
        if (map_result((string)($row['resultTruyenThong'] ?? '')) !== null) {
            $latestId = (int)$row['id']; break;
        }
    }
    if ($latestId === 0) { key_log($key, 'warn', 'Không có phiên có KQ'); return $actions; }

    $lastId = (int)($s['last_session_id'] ?? 0);
    ai_backfill_history($key, $sessions);

    // Backfill the available API history once, including accounts upgraded from older builds.
    [, $learningStatsPath] = learning_paths($key);
    if (!is_file($learningStatsPath)) {
        $bootstrap = [];
        foreach ($sessions as $row) {
            $sid = (int)($row['id'] ?? 0);
            $mapped = map_result((string)($row['resultTruyenThong'] ?? ''));
            if ($sid > 0 && $mapped !== null) $bootstrap[$sid] = $mapped === 'TAI' ? 'T' : 'X';
        }
        ksort($bootstrap, SORT_NUMERIC);
        foreach ($bootstrap as $sid => $sym) learning_record_session($key, (int)$sid, $sym, $sessions);
    }

    if ($lastId === 0) {
        // First run: import all completed sessions currently supplied by the API
        // into the permanent per-key learning archive, oldest to newest.
        $bootstrap = [];
        foreach ($sessions as $row) {
            $sid = (int)($row['id'] ?? 0);
            $mapped = map_result((string)($row['resultTruyenThong'] ?? ''));
            if ($sid > 0 && $mapped !== null) $bootstrap[$sid] = $mapped === 'TAI' ? 'T' : 'X';
        }
        ksort($bootstrap, SORT_NUMERIC);
        foreach ($bootstrap as $sid => $sym) learning_record_session($key, (int)$sid, $sym, $sessions);
        key_update($key, fn($d) => array_merge($d, ['last_session_id'=>$latestId]));
        key_log($key, 'info', '📡 Baseline #'.$latestId.' | Learning archive: '.count($bootstrap).' sessions');
        // Do not return here: the same cycle should immediately calculate the
        // first live analysis signal instead of leaving the UI at "ĐANG CHỜ".
        $s = key_load($key);
        $lastId = $latestId;
    }

    if ($latestId > $lastId) {
        for ($sid = $lastId + 1; $sid <= $latestId; $sid++) {
            $found = find_session($sessions, $sid);
            if (!$found) continue;
            $result = map_result((string)($found['resultTruyenThong'] ?? ''));
            if ($result === null) continue;
            learning_record_session($key, $sid, $result === 'TAI' ? 'T' : 'X', $sessions);
            ai_learn_result($key, $result === 'TAI' ? 'T' : 'X', $sid);
            $dices = $found['dices'] ?? [0,0,0];
            $tong = 0; foreach ($dices as $v) $tong += (int)$v;
            $jackpot = detect_jackpot($found, $dices);

            if ((int)($s['pending_session'] ?? 0) === $sid && !empty($s['pending_pred'])) {
                $pred = $s['pending_pred'];
                $betPlaced = ((int)($s['bet_session'] ?? 0) === $sid);

                if (!$betPlaced) {
                    $failedConf=(int)($s['pending_conf']??0);
                    $sessionMd5 = session_md5_value($found ?? []);
                    key_update($key,function($d)use($sid,$pred,$result,$dices,$tong,$jackpot,$failedConf,$sessionMd5){
                        $d['history']=$d['history']??[];
                        array_unshift($d['history'],['ts'=>date('H:i:s d/m'),'ts_unix'=>time(),'session'=>$sid,'session_md5'=>$sessionMd5,'pred'=>$pred,'result'=>$result,'dices'=>$dices,'tong'=>$tong,'win'=>((($pred==='Tài'||$pred==='T')&&$result==='TAI')||(($pred==='Xỉu'||$pred==='X')&&$result==='XIU')),'amount'=>0,'balance_after'=>(int)($d['balance']??0),'streak'=>0,'bet_streak'=>0,'jackpot'=>$jackpot,'conf'=>$failedConf]);
                        
                        $d['bet_history'] = get_bet_history($d);
                        $d['pending_pred']=null;$d['pending_session']=null;$d['pending_bet_amount']=null;$d['bet_session']=null;$d['bet_amount']=0;$d['pending_conf']=null;$d['pending_base']=null;$d['pending_final']=null;$d['pending_bet_allowed']=null;$d['pending_skip_reason']=null;
                        return $d;
                    });
                    key_log($key,'info','📘 #'.$sid.' kết quả — không có cược được gửi');
                    $s=key_load($key);
                    continue;
                }

                $win = (($pred==='Tài'||$pred==='T') && $result==='TAI') || (($pred==='Xỉu'||$pred==='X') && $result==='XIU');

                $actualSym = $result === 'TAI' ? 'T' : 'X';
                $baseSym = $s['pending_base'] ?? ($pred === 'Tài' ? 'T' : 'X');
                $finalSym = $s['pending_final'] ?? ($pred === 'Tài' ? 'T' : 'X');
                $pendingConf = (int)($s['pending_conf'] ?? 0);

                $sessionMd5 = session_md5_value($found ?? []);
                key_update($key, function($d) use ($sid, $pred, $result, $dices, $win, $jackpot, $tong, $actualSym, $baseSym, $finalSym, $pendingConf, $sessionMd5) {
                    $c = $d['config'];
                    $st = (int)($c['lose_streak'] ?? 0);
                    $bSt = (int)($c['bet_streak'] ?? 0);

                    if ($win) {
                        $st = 0; $bSt = 0;
                        $d['win_count_total'] = (int)($d['win_count_total'] ?? 0) + 1;
                    } else {
                        $d['loss_count_total'] = (int)($d['loss_count_total'] ?? 0) + 1;
                        $st++; $bSt++;
                    }
                    $c['lose_streak'] = $st;
                    $c['bet_streak'] = $bSt;

                    $betAmt = (int)($d['bet_amount'] ?? 0);
                    $bal = (int)($d['balance'] ?? 0);
                    $delta = $win ? intval($betAmt * 0.98) : -$betAmt;
                    $bal += $delta;
                    if ($bal < 0) $bal = 0;
                    $d['balance'] = $bal;
                    $d['profit_total'] = (int)($d['profit_total'] ?? 0) + $delta;

                    // Chỉ lưu lịch sử các phiên THỰC SỰ ĐẶT CƯỢC.
                    // Các phiên không cược vẫn được dùng cho AI nhưng không đưa vào màn hình Lịch sử cược.
                    $d['history'] = $d['history'] ?? [];
                    array_unshift($d['history'], [
                        'ts'=>date('H:i:s d/m'),
                        'ts_unix'=>time(),
                        'session'=>$sid,
                        'session_md5'=>$sessionMd5,
                        'pred'=>$pred,
                        'result'=>$result,
                        'dices'=>$dices,
                        'tong'=>$tong,
                        'win'=>$win,
                        'amount'=>$betAmt,
                        'profit'=>$delta,
                        'balance_after'=>$bal,
                        'streak'=>$st,
                        'bet_streak'=>$bSt,
                        'jackpot'=>$jackpot,
                        'conf'=>$pendingConf
                    ]);
                    
                    // Dedicated persistent wager ledger: never replaced by the live result stream.
                    $d['bet_history'] = get_bet_history($d);
                    

                    // Record prediction accuracy only; never activate a reverse-direction mode.
                    $predLog = $d['pred_log'] ?? [];
                    array_unshift($predLog, ['base'=>$baseSym, 'final'=>$finalSym, 'actual'=>$actualSym, 'ts'=>time()]);
                    $d['pred_log'] = array_slice($predLog, 0, 500);

                    $d['pending_pred']=null; $d['pending_session']=null;
                    $d['pending_bet_amount']=null; $d['bet_session']=null; $d['bet_amount']=0;
                    $d['pending_conf']=null; $d['pending_base']=null; $d['pending_final']=null; $d['pending_bet_allowed']=null; $d['pending_skip_reason']=null; $d['pending_bet_allowed']=null; $d['pending_skip_reason']=null;

                    $sym = ($result==='TAI')?'T':'X';
                    $p10 = ($d['pattern_10'] ?? '') . $sym;
                    if (strlen($p10) > 10) $p10 = substr($p10, -10);
                    $d['pattern_10'] = $p10;

                    $d['config'] = $c;
                    $pS = (int)($c['profit_stop'] ?? 0);
                    if ($pS > 0 && (int)$d['profit_total'] >= $pS) { $c['auto']=false; $c['paused']=true; $d['config']=$c; }
                    return $d;
                });
                $icon = $win ? '✅' : '❌';
                $confTxt = $pendingConf > 0 ? " ({$pendingConf}%)" : '';
                $log = "$icon #$sid: $pred$confTxt → $result (".implode('-',$dices).")".($jackpot?' 🎰':'');
                key_log($key, $win?'success':'error', $log);
                $actions[] = ['type'=>'result', 'msg'=>$log];
                $s = key_load($key);
            } else {
                $sessionMd5 = session_md5_value($found ?? []);
                key_update($key,function($d)use($sid,$result,$dices,$tong,$jackpot,$sessionMd5){
                    $d['history']=$d['history']??[];
                    array_unshift($d['history'],['ts'=>date('H:i:s d/m'),'ts_unix'=>time(),'session'=>$sid,'session_md5'=>$sessionMd5,'pred'=>'—','result'=>$result,'dices'=>$dices,'tong'=>$tong,'win'=>null,'amount'=>0,'balance_after'=>(int)($d['balance']??0),'streak'=>0,'bet_streak'=>0,'jackpot'=>$jackpot,'conf'=>0]);
                    return $d;
                });
                key_log($key,'info','📘 #'.$sid.' KẾT QUẢ · '. $result.' ('.implode('-',$dices).')');
                $s=key_load($key);
            }
        }
        key_update($key, fn($d) => array_merge($d, ['last_session_id'=>$latestId]));
        $s = key_load($key);
    }

    if (!empty($s['pending_session']) && (int)$s['pending_session'] <= $latestId) {
        key_update($key, function($d) {
            $d['pending_pred']=null; $d['pending_session']=null;
            $d['pending_bet_amount']=null; $d['bet_session']=null; $d['bet_amount']=0;
            $d['pending_conf']=null; $d['pending_base']=null; $d['pending_final']=null; $d['pending_bet_allowed']=null; $d['pending_skip_reason']=null; $d['pending_bet_allowed']=null; $d['pending_skip_reason']=null;
            return $d;
        });
        $s = key_load($key);
    }

    $cfg = $s['config'];
    // Phân tích luôn chạy ở cả 2 trạng thái: TẮT CƯỢC và BẬT CƯỢC.
    // Chỉ phần đặt cược bên dưới mới phụ thuộc vào $autoEnabled.
    if (empty($s['pending_pred'])) {
        $lastComputeId = (int)($s['last_compute_id'] ?? 0);
        $shouldLog = ($lastComputeId !== $latestId);

        $predictionInfo = engine_predict($key, $sessions);
        if ($predictionInfo === null) {
            if ($shouldLog) {
                key_log($key, 'info', '⏭ #'.($latestId+1).' — chưa đủ dữ liệu');
                key_update($key, fn($d) => array_merge($d, ['last_compute_id'=>$latestId]));
            }
            return $actions;
        }

        $predStr = ($predictionInfo['prediction'] === 'TAI') ? 'Tài' : 'Xỉu';
        $conf = (int)$predictionInfo['confidence'];

        // TẮT CƯỢC: chỉ phân tích, không tạo lệnh cược.
        if (!$autoEnabled) {
            key_update($key, function($d) use ($predStr, $latestId, $predictionInfo, $conf) {
                $d['pending_pred'] = $predStr;
                $d['pending_session'] = $latestId + 1;
                $d['pending_bet_amount'] = 0;
                $d['pending_conf'] = $conf;
                $d['pending_base'] = $predictionInfo['base'];
                $d['pending_final'] = $predictionInfo['final_sym'];
                $d['pending_bet_allowed'] = false;
                $d['pending_skip_reason'] = 'TẮT CƯỢC';
                $d['bet_session'] = null;
                $d['bet_amount'] = 0;
                $d['last_compute_id'] = $latestId;
                return $d;
            });
            if ($shouldLog) {
                key_log($key, 'info', '🔎 #'.($latestId+1).' → '.$predStr.' ('.$conf.'%) | TẮT CƯỢC');
                $actions[] = ['type'=>'predict', 'msg'=>'🔎 #'.($latestId+1).' → '.$predStr.' ('.$conf.'%) | TẮT CƯỢC'];
            }
            $s = key_load($key);
        } else {
        // GẤP THẾP: base x 2^chuỗi thua. Nếu vốn không đủ mức x2 kế tiếp
        // thì dùng toàn bộ số dư còn lại cho tay hiện tại, sau đó tự dừng khi hết vốn.
        $lossStreak = max(0, (int)($cfg['lose_streak'] ?? 0));
        $baseBet = max(1000, (int)($cfg['base_bet'] ?? 10000));
        $bal = max(0, (int)($s['balance'] ?? 0));
        if ($bal <= 0) {
            key_update($key, function($d) {
                $d['config']['auto']=false;
                $d['config']['paused']=true;
                $d['pending_bet_amount']=null;
                $d['pending_bet_allowed']=false;
                $d['last_ws_error']='Đã hết vốn — AUTO tự dừng';
                return $d;
            });
            if ($shouldLog) key_log($key, 'error', '🛑 Hết vốn — AUTO đã tự dừng');
            return $actions;
        }

        // Tính mức gấp thếp nhưng chống tràn số; mọi trường hợp thiếu vốn đều ALL-IN.
        $desired = $baseBet;
        for ($i=0; $i<$lossStreak; $i++) {
            if ($desired > intdiv(PHP_INT_MAX, 2)) { $desired = PHP_INT_MAX; break; }
            $desired *= 2;
        }
        $betAmt = min($desired, $bal);
        $isAllIn = $betAmt === $bal && $bal < $desired;

        if ($betAmt <= 0) {
            key_update($key, function($d) {
                $d['config']['auto']=false;
                $d['config']['paused']=true;
                $d['pending_bet_allowed']=false;
                return $d;
            });
            return $actions;
        }

        if ($shouldLog) {
            $label = $isAllIn ? 'ALL-IN' : 'GẤP THẾP x'.(2 ** $lossStreak);
            key_log($key, 'info', '🎯 #'.($latestId+1).' → '.$label.' = '.number_format($betAmt).'đ');
        }

        key_update($key, function($d) use ($predStr, $latestId, $betAmt, $predictionInfo, $conf) {
            $d['pending_pred'] = $predStr;
            $d['pending_session'] = $latestId + 1;
            $d['pending_bet_amount'] = $betAmt;
            $d['pending_conf'] = $conf;
            $d['pending_base'] = $predictionInfo['base'];
            $d['pending_final'] = $predictionInfo['final_sym'];
            $d['pending_bet_allowed'] = true;
            $d['pending_skip_reason'] = '';
            $d['last_compute_id'] = $latestId;
            return $d;
        });

        if ($shouldLog) {
            $label = $isAllIn ? 'ALL-IN' : 'GẤP THẾP x'.(2 ** $lossStreak);
            $log = "🌸 #".($latestId+1)." → $predStr ({$conf}%) | {$label}: ".number_format($betAmt)."đ";
            key_log($key, 'info', $log);
            $actions[] = ['type'=>'predict', 'msg'=>$log];
        }
        $s = key_load($key);
        }
    }

    $cfg = $s['config'];
    if (!empty($s['pending_pred']) && !empty($cfg['auto']) && empty($cfg['paused']) && (($s['pending_bet_allowed'] ?? true) !== false)) {
        if ((int)($s['bet_session'] ?? 0) !== (int)($s['pending_session'] ?? 0)) {
            $betResult = do_ws_bet($key, $s, $actions);
            if (!$betResult['ok']) {
                key_update($key, fn($d) => array_merge($d, ['last_ws_error' => $betResult['reason']]));
            }
        }
    }
    return $actions;
}

function worker_heartbeat(string $key, string $status = 'running'): void {
    key_update($key, function($d) use ($status) {
        $start = $d['worker']['started_at'] ?? time();
        $d['worker'] = ['last_beat'=>time(),'pid'=>getmypid(),'status'=>$status,'started_at'=>$start];
        return $d;
    });
}
function worker_alive(string $key): bool {
    global $CFG;
    $s = key_load($key);
    $w = $s['worker'] ?? [];
    if (empty($w['last_beat'])) return false;
    return (time() - (int)$w['last_beat']) < ($CFG['worker']['resume_timeout'] ?? 90);
}
function worker_lock(string $key): bool {
    $lp = KEY_DIR . '/' . hash('sha256', strtolower($key)) . '.lock';
    if (is_file($lp)) {
        $pid = (int)trim(@file_get_contents($lp));
        if ($pid > 0 && function_exists('posix_kill') && @posix_kill($pid, 0)) return false;
        @unlink($lp);
    }
    $fp = @fopen($lp, 'c+');
    if (!$fp) return false;
    if (!flock($fp, LOCK_EX | LOCK_NB)) { fclose($fp); return false; }
    ftruncate($fp, 0); rewind($fp); fwrite($fp, (string)getmypid()); fflush($fp);
    register_shutdown_function(function() use ($fp, $lp) {
        @flock($fp, LOCK_UN); @fclose($fp); @unlink($lp);
    });
    return true;
}
function run_worker_daemon(string $key, int $max): void {
    global $CFG;
    if (function_exists('fastcgi_finish_request')) @fastcgi_finish_request();
    else { @ob_end_clean(); header('Connection: close'); header('Content-Length: 0'); @flush(); @ob_end_flush(); }
    @ignore_user_abort(true); @set_time_limit(0); @ini_set('memory_limit', '256M');
    if (!worker_lock($key)) return;
    $sleep = (int)($CFG['worker']['loop_sleep'] ?? 1);
    $deadline = time() + $max; $lastBeat = 0;
    $buf = (int)($CFG['worker']['respawn_buffer'] ?? 60);
    worker_heartbeat($key, 'running');
    key_log($key, 'info', '🚀 Worker started PID='.getmypid());
    while (time() < $deadline) {
        $s = key_load($key);
        if (!$s) break;
        $licOk = license_worker_valid((string)($s['license_key'] ?? ''));
        if (!$licOk) { key_update($key, function($d){ $d['config']['auto']=false; $d['config']['paused']=true; return $d; }); break; }
        try { worker_step($key); }
        catch (Throwable $e) { key_log($key, 'error', '💥 '.$e->getMessage()); }
        if (time() - $lastBeat >= 10) { worker_heartbeat($key, 'running'); $lastBeat = time(); }
        if ((time() + $buf) >= $deadline) {
            $s2 = key_load($key);
            if (!empty($s2['config']['auto']) && empty($s2['config']['paused'])) {
                @unlink(KEY_DIR . '/' . hash('sha256', strtolower($key)) . '.lock');
                spawn_worker_async($key);
            }
            break;
        }
        sleep($sleep);
    }
    worker_heartbeat($key, 'stopped');
}
function spawn_worker_async(string $key): void {
    $lp = KEY_DIR . '/' . hash('sha256', strtolower($key)) . '.lock';
    if (is_file($lp)) {
        $pid = (int)trim(@file_get_contents($lp));
        if ($pid > 0 && function_exists('posix_kill')) {
            @posix_kill($pid, SIGTERM);
            usleep(200000);
            if (@posix_kill($pid, 0)) @posix_kill($pid, SIGKILL);
        }
        @unlink($lp);
    }
    $scheme = (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
    $path = $_SERVER['SCRIPT_NAME'] ?? '/index.php';
    $url = "$scheme://$host$path?action=worker&key=" . urlencode($key) . "&max=3600";

    $spawned = false; $method = '';
    if (function_exists('exec') && !in_array('exec', array_map('trim', explode(',',(string)ini_get('disable_functions'))))) {
        $php = PHP_BINARY ?: 'php';
        $code = 'ignore_user_abort(true);set_time_limit(0);@file_get_contents(' . var_export($url, true) . ');';
        @exec(sprintf('%s -r %s > /dev/null 2>&1 &', escapeshellarg($php), escapeshellarg($code)));
        $spawned = true; $method = 'exec';
    } elseif (function_exists('shell_exec') && !in_array('shell_exec', array_map('trim', explode(',',(string)ini_get('disable_functions'))))) {
        @shell_exec("curl -s --max-time 2 " . escapeshellarg($url) . " > /dev/null 2>&1 &");
        $spawned = true; $method = 'shell_exec';
    } elseif (function_exists('fsockopen')) {
        $parsed = parse_url($url);
        $h = $parsed['host'] ?? $host;
        $port = ($parsed['scheme'] ?? 'http') === 'https' ? 443 : 80;
        $fp = @fsockopen($h, $port, $en, $es, 1);
        if ($fp) {
            stream_set_timeout($fp, 1);
            $p = ($parsed['path'] ?? '/') . '?' . ($parsed['query'] ?? '');
            @fwrite($fp, "GET {$p} HTTP/1.1\r\nHost: {$h}\r\nConnection: Close\r\n\r\n");
            @fclose($fp);
            $spawned = true; $method = 'fsockopen';
        }
    } else {
        try {
            $ctx = stream_context_create(['http'=>['timeout'=>0.5]]);
            @file_get_contents($url, false, $ctx);
            $spawned = true; $method = 'fgc';
        } catch (Throwable $e) {}
    }
    key_log($key, $spawned ? 'info' : 'error', 'Spawn: '.($spawned ? $method : 'FAILED'));
}

// ═══════ CR7 LICENSE / ADMIN / ORDERS ═══════
const LICENSE_FILE = DATA_DIR . '/license_vault.json';
const ORDER_FILE = DATA_DIR . '/payment_orders.json';
const ADMIN_ACCESS_KEY = '8883862905@@';
const ADMIN_CREATE_PIN = '29052009';
const QR_IMAGE_URL = 'https://raw.githubusercontent.com/nguyenha783255-wq/QR-DENIUS/refs/heads/main/IMG_8347.png';
function json_store_read(string $path): array {
    if (!is_file($path)) return [];
    $v = json_decode((string)@file_get_contents($path), true);
    return is_array($v) ? $v : [];
}
function json_store_write(string $path, array $data): void {
    $tmp=$path.'.tmp';
    @file_put_contents($tmp, json_encode($data, JSON_UNESCAPED_UNICODE|JSON_PRETTY_PRINT), LOCK_EX);
    @rename($tmp,$path); @chmod($path,0600);
}
function client_ip_addr(): string {
    // Không tin X-Forwarded-For nếu server chưa cấu hình proxy tin cậy.
    return substr((string)($_SERVER['REMOTE_ADDR'] ?? 'unknown'),0,64);
}
function license_device_fingerprint(string $device): string {
    return hash('sha256',substr($device,0,180).'|'.substr((string)($_SERVER['HTTP_USER_AGENT']??''),0,300));
}
function license_cleanup_expired(): void {
    $all=json_store_read(LICENSE_FILE); $changed=false;
    foreach($all as $k=>$v) if(!empty($v['expires_at']) && (int)$v['expires_at']<=time()) { unset($all[$k]); $changed=true; }
    if($changed) json_store_write(LICENSE_FILE,$all);
}
function license_worker_valid(string $license): bool {
    if(trim($license)==='') return false; license_cleanup_expired();
    $all=json_store_read(LICENSE_FILE); $id=hash('sha256',strtoupper(trim($license)));
    if(!isset($all[$id])) return false; $v=$all[$id];
    return empty($v['revoked']) && !empty($v['activated_at']) && ((int)($v['duration_seconds']??-1)===0 || (int)($v['expires_at']??0)>time());
}
function license_check(string $license, string $device=''): array {
    license_cleanup_expired(); $all=json_store_read(LICENSE_FILE); $id=hash('sha256',strtoupper(trim($license)));
    if(!isset($all[$id])) return ['ok'=>false,'msg'=>'KEY KHÔNG HỢP LỆ HOẶC ĐÃ HẾT HẠN'];
    $v=$all[$id]; if(!empty($v['revoked'])) return ['ok'=>false,'msg'=>'KEY ĐÃ BỊ THU HỒI'];
    $fp=license_device_fingerprint($device);
    if(empty($v['device_fp'])) { $v['device_fp']=$fp; $v['device_id']=substr($device,0,80); $v['ip_first']=client_ip_addr(); $v['ip_last']=client_ip_addr(); $v['activated_at']=time(); $v['last_seen_at']=time(); $v['expires_at']=((int)($v['duration_seconds']??0)===0)?0:time()+(int)$v['duration_seconds']; $all[$id]=$v; json_store_write(LICENSE_FILE,$all); }
    elseif(!hash_equals((string)$v['device_fp'],$fp)) return ['ok'=>false,'msg'=>'KEY ĐÃ ĐƯỢC GẮN VỚI THIẾT BỊ KHÁC'];
    else { $v['ip_last']=client_ip_addr(); $v['last_seen_at']=time(); $all[$id]=$v; json_store_write(LICENSE_FILE,$all); }
    if((int)($v['duration_seconds']??-1)!==0 && (int)($v['expires_at']??0)<=time()) { unset($all[$id]); json_store_write(LICENSE_FILE,$all); return ['ok'=>false,'msg'=>'KEY ĐÃ HẾT HẠN']; }
    return ['ok'=>true,'license'=>$v,'remaining'=>((int)($v['duration_seconds']??-1)===0)?null:(int)$v['expires_at']-time()];
}
function admin_token_valid(string $token): bool {
    if(!$token) return false; $d=base64_decode($token,true); if($d===false) return false;
    $p=explode('|',$d); if(count($p)!==2) return false;
    return (int)$p[0]>=time() && hash_equals(hash_hmac('sha256',$p[0],'CR7_ADMIN_SESSION_v1'),$p[1]);
}
const ADMIN_DEVICE_FILE = DATA_DIR . '/admin_device_lock.json';
function admin_device_fingerprint(string $device): string {
    return hash('sha256', substr($device,0,180).'|'.substr((string)($_SERVER['HTTP_USER_AGENT']??''),0,300));
}
/** Bind the admin account once to the first device that successfully logs in. */
function admin_device_allowed(string $device, bool $bindFirst=false): bool {
    if (trim($device)==='') return false;
    $fp=admin_device_fingerprint($device);
    $fh=@fopen(ADMIN_DEVICE_FILE.'.lock','c+');
    if(!$fh) return false;
    if(!@flock($fh,LOCK_EX)){fclose($fh);return false;}
    $saved=json_store_read(ADMIN_DEVICE_FILE);
    if(empty($saved['device_fp']) && $bindFirst) {
        $saved=['device_fp'=>$fp,'device_id'=>substr($device,0,80),'ip_first'=>client_ip_addr(),'bound_at'=>time()];
        json_store_write(ADMIN_DEVICE_FILE,$saved);
    }
    $ok=!empty($saved['device_fp']) && hash_equals((string)$saved['device_fp'],$fp);
    @flock($fh,LOCK_UN); fclose($fh);
    return $ok;
}
function make_admin_token(): string { $exp=(string)(time()+7200); return base64_encode($exp.'|'.hash_hmac('sha256',$exp,'CR7_ADMIN_SESSION_v1')); }
function license_make_key(): string { return 'LC79-'.strtoupper(bin2hex(random_bytes(3))).'-'.strtoupper(bin2hex(random_bytes(3))).'-'.strtoupper(bin2hex(random_bytes(2))); }
function license_duration_map(): array { return ['1 giờ'=>['seconds'=>3600,'price'=>15000],'1 ngày'=>['seconds'=>86400,'price'=>35000],'3 ngày'=>['seconds'=>259200,'price'=>75000],'1 tuần'=>['seconds'=>604800,'price'=>150000],'1 tháng'=>['seconds'=>2592000,'price'=>299000],'Vĩnh Viễn'=>['seconds'=>0,'price'=>499000]]; }
function license_issue(string $duration, string $source='admin'): array {
    $map=license_duration_map();
    if(!isset($map[$duration])) {
        if(!preg_match('/^(\d{1,4})\s*giờ$/iu',trim($duration),$m) || (int)$m[1]<1 || (int)$m[1]>8760) throw new RuntimeException('Thời hạn không hợp lệ');
        $map[$duration]=['seconds'=>(int)$m[1]*3600,'price'=>0];
    }
    $key=license_make_key(); $all=json_store_read(LICENSE_FILE); $id=hash('sha256',strtoupper($key));
    $all[$id]=['key'=>$key,'name'=>$duration,'duration'=>$duration,'duration_seconds'=>$map[$duration]['seconds'],'price'=>$map[$duration]['price'],'created_at'=>time(),'activated_at'=>null,'expires_at'=>null,'device_fp'=>null,'device_id'=>null,'ip_first'=>null,'ip_last'=>null,'last_seen_at'=>null,'source'=>$source,'revoked'=>false];
    json_store_write(LICENSE_FILE,$all); return $all[$id];
}
function order_cleanup(): void {
    $orders=json_store_read(ORDER_FILE); $changed=false;
    foreach($orders as $id=>$o) { $created=(int)($o['created_at']??0); $deadline=(int)($o['expires_at']??($created>0?$created+300:0)); if($deadline<=0) continue; $status=(string)($o['status']??''); if($status==='pending' && time()>=$deadline) { $orders[$id]['status']='expired'; $orders[$id]['updated_at']=time(); $changed=true; } }
    if($changed) json_store_write(ORDER_FILE,$orders);
}
function admin_required(): bool {
    return admin_token_valid((string)($_POST['admin_token']??$_GET['admin_token']??''))
        && admin_device_allowed((string)($_POST['admin_device']??$_GET['admin_device']??''));
}

// ═══════ ROUTER ═══════
$action = $_GET['action'] ?? $_POST['action'] ?? '';
if ($action === '') { render_ui(); exit; }

if ($action === 'worker') {
    $key = trim($_GET['key'] ?? '');
    if (!$key) { http_response_code(400); echo 'missing'; exit; }
    run_worker_daemon($key, (int)($_GET['max'] ?? 3600));
    exit;
}
if ($action === 'keepalive') { header('Content-Type: application/json'); echo json_encode(['ok'=>true,'ts'=>time()]); exit; }

header('Content-Type: application/json; charset=utf-8');
try {
    switch ($action) {
        case 'license_check':
            $r=license_check((string)($_POST['license_key']??''),(string)($_POST['device']??''));
            echo json_encode($r); exit;
        case 'license_activate':
            $lk=trim((string)($_POST['license_key']??'')); $dev=(string)($_POST['device']??'');
            $r=license_check($lk,$dev); echo json_encode($r); exit;
        case 'admin_login':
            $k=(string)($_POST['admin_key']??''); $dev=(string)($_POST['device']??'');
            if(!hash_equals(ADMIN_ACCESS_KEY,$k)) { http_response_code(403); echo json_encode(['ok'=>false,'msg'=>'Mã admin không đúng']); exit; }
            if(!admin_device_allowed((string)($_POST['admin_device']??''),true)) { http_response_code(403); echo json_encode(['ok'=>false,'msg'=>'ADMIN PANEL ĐÃ KHÓA VỚI THIẾT BỊ ĐẦU TIÊN']); exit; }
            echo json_encode(['ok'=>true,'admin_token'=>make_admin_token()]); exit;
        case 'admin_list':
            if(!admin_required()){http_response_code(403);echo json_encode(['ok'=>false,'msg'=>'Admin unauthorized']);exit;}
            license_cleanup_expired(); order_cleanup(); $all=json_store_read(LICENSE_FILE); $orders=json_store_read(ORDER_FILE);
            $today=date('Y-m-d'); $earned=0; foreach($orders as $o) if(($o['status']??'')==='approved' && date('Y-m-d',(int)($o['approved_at']??0))===$today) $earned+=(int)($o['amount']??0);
            $list=[]; foreach($all as $id=>$v){$v['remaining']=!empty($v['expires_at'])?max(0,(int)$v['expires_at']-time()):null;$v['id']=$id;$list[]=$v;}
            echo json_encode(['ok'=>true,'keys'=>$list,'orders'=>array_values($orders),'earned_today'=>$earned,'qr_image'=>QR_IMAGE_URL]); exit;
        case 'admin_create_key':
            if(!admin_required() || !hash_equals(ADMIN_CREATE_PIN,(string)($_POST['pin']??''))){http_response_code(403);echo json_encode(['ok'=>false,'msg'=>'Không được phép']);exit;}
            $v=license_issue((string)($_POST['duration']??'')); echo json_encode(['ok'=>true,'key'=>$v['key'],'license'=>$v]); exit;
        case 'admin_add_key_hours':
            if(!admin_required()){http_response_code(403);echo json_encode(['ok'=>false,'msg'=>'Admin unauthorized']);exit;}
            $id=(string)($_POST['id']??''); $hours=(int)($_POST['hours']??0);
            if($hours<1 || $hours>8760){echo json_encode(['ok'=>false,'msg'=>'Số giờ phải từ 1 đến 8760']);exit;}
            $all=json_store_read(LICENSE_FILE);
            if(!isset($all[$id]) || !empty($all[$id]['revoked'])){echo json_encode(['ok'=>false,'msg'=>'Không tìm thấy key hợp lệ']);exit;}
            $v=$all[$id];
            if((int)($v['duration_seconds']??-1)===0){echo json_encode(['ok'=>false,'msg'=>'Key vĩnh viễn không cần cộng giờ']);exit;}
            $base=max(time(),(int)($v['expires_at']??0));
            if(empty($v['activated_at'])) {
                $v['duration_seconds']=(int)($v['duration_seconds']??0)+$hours*3600;
                $v['duration']=$v['duration'].' + '.$hours.' giờ';
            } else {
                $v['expires_at']=$base+$hours*3600;
                $v['duration']=$v['duration'].' (đã cộng '.$hours.' giờ)';
            }
            $v['last_extended_at']=time(); $v['last_extended_hours']=$hours;
            $all[$id]=$v; json_store_write(LICENSE_FILE,$all);
            echo json_encode(['ok'=>true,'license'=>$v,'remaining'=>empty($v['activated_at'])?null:max(0,(int)$v['expires_at']-time())]); exit;
        case 'admin_delete_key':
            if(!admin_required()){http_response_code(403);echo json_encode(['ok'=>false]);exit;}
            $all=json_store_read(LICENSE_FILE); $id=(string)($_POST['id']??''); unset($all[$id]); json_store_write(LICENSE_FILE,$all); echo json_encode(['ok'=>true]); exit;
        case 'payment_create':
            order_cleanup(); $duration=(string)($_POST['duration']??''); $map=license_duration_map(); if(!isset($map[$duration])){echo json_encode(['ok'=>false,'msg'=>'Gói không hợp lệ']);exit;}
            $orders=json_store_read(ORDER_FILE); $oid=strtoupper(bin2hex(random_bytes(5))); $code='DENIUS'.strtoupper(substr(bin2hex(random_bytes(3)),0,6)).'-'.str_replace(' ','',$duration);
            $created=time(); $orders[$oid]=['id'=>$oid,'duration'=>$duration,'amount'=>$map[$duration]['price'],'content'=>$code,'status'=>'pending','created_at'=>$created,'expires_at'=>$created+300,'approved_at'=>null,'license_key'=>null,'buyer_device'=>substr((string)($_POST['device']??''),0,80),'buyer_ip'=>client_ip_addr()];
            json_store_write(ORDER_FILE,$orders); $orders[$oid]['remaining_seconds']=300; $orders[$oid]['server_time']=$created; echo json_encode(['ok'=>true,'order'=>$orders[$oid],'qr_image'=>QR_IMAGE_URL]); exit;
        case 'payment_list':
            order_cleanup(); $orders=json_store_read(ORDER_FILE); $ids=json_decode((string)($_POST['ids']??'[]'),true); if(!is_array($ids))$ids=[]; $out=[];
            foreach($ids as $id) if(isset($orders[$id])) { $item=$orders[$id]; $item['server_time']=time(); $deadline=(int)($item['expires_at']??((int)($item['created_at']??0)+300)); $item['remaining_seconds']=($item['status']??'')==='pending'?max(0,$deadline-time()):null; $out[]=$item; } echo json_encode(['ok'=>true,'orders'=>$out,'server_time'=>time()]); exit;
        case 'payment_mark_sent':
            order_cleanup(); $orders=json_store_read(ORDER_FILE); $id=(string)($_POST['id']??''); if(!isset($orders[$id])||($orders[$id]['status']??'')!=='pending'){echo json_encode(['ok'=>false,'msg'=>'Đơn không còn hiệu lực']);exit;}
            $orders[$id]['status']='waiting_review';$orders[$id]['sent_at']=time();json_store_write(ORDER_FILE,$orders);echo json_encode(['ok'=>true]);exit;
        case 'admin_review_order':
            if(!admin_required()){http_response_code(403);echo json_encode(['ok'=>false]);exit;}
            $orders=json_store_read(ORDER_FILE);$id=(string)($_POST['id']??'');$decision=(string)($_POST['decision']??'');if(!isset($orders[$id])||!in_array($decision,['approve','reject'],true)||!in_array(($orders[$id]['status']??''),['pending','waiting_review'],true)){echo json_encode(['ok'=>false,'msg'=>'Đơn không hợp lệ hoặc đã xử lý']);exit;}
            if($decision==='approve'){$lic=license_issue((string)$orders[$id]['duration'],'payment');$orders[$id]['license_key']=$lic['key'];$orders[$id]['status']='approved';$orders[$id]['approved_at']=time();}else{$orders[$id]['status']='rejected';$orders[$id]['license_key']=null;$orders[$id]['rejected_at']=time();}
            json_store_write(ORDER_FILE,$orders);echo json_encode(['ok'=>true,'order'=>$orders[$id]]);exit;
        case 'verify':
            $u = trim($_POST['user'] ?? ''); $p = trim($_POST['pass'] ?? '');
            $dev = trim($_POST['device'] ?? 'WEB');
            $lic = license_check((string)($_POST['license_key'] ?? ''), $dev);
            if (empty($lic['ok'])) { echo json_encode(['ok'=>false,'msg'=>$lic['msg'] ?? 'License invalid']); exit; }
            if (!$u || !$p) { echo json_encode(['ok'=>false,'msg'=>'Thiếu TK/MK']); exit; }
            $key = $u;
            $existing = key_load($key);
            $canResume = !empty($existing['user']) && !empty($existing['token']);
            $gl = game_login($u, $p);
            if (isset($gl['_error'])) {
                if ($canResume) { $gl = ['nickname'=>$existing['nickname']??$u,'token'=>$existing['token'],'money'=>$existing['balance']??0];
                    key_log($key, 'info', '♻️ Resume'); }
                else { echo json_encode(['ok'=>false,'msg'=>$gl['_error']]); exit; }
            }
            $s = $existing ?: [];
            $s['user']=$u; $s['key']=$key; $s['device']=$dev; $s['license_key']=trim((string)($_POST['license_key']??''));
            $s['nickname']=$gl['nickname']??$u; $s['token']=$gl['token']??'';
            $s['balance']=$gl['money']??($s['balance']??0);
            if (!isset($s['history'])) $s['history']=[];
            $s['bet_history'] = get_bet_history($s);
            if (!isset($s['logs'])) $s['logs']=[];
            if (!isset($s['pred_log'])) $s['pred_log']=[];
            
            $s['config'] = array_merge($CFG['default_config'], $s['config']??[]);
            foreach (['win_count_total','loss_count_total','profit_total','last_session_id'] as $k) if (!isset($s[$k])) $s[$k]=0;
            foreach (['pending_pred','pending_session','pending_bet_amount','bet_session','pending_conf','pending_base','pending_final','pending_bet_allowed','pending_skip_reason'] as $k) if (!array_key_exists($k, $s)) $s[$k]=null;
            if (!isset($s['bet_amount'])) $s['bet_amount']=0;
            if (!isset($s['pattern_10'])) $s['pattern_10']='';
            key_save($key, $s); key_save_by_user($u, $key);
            key_log($key, 'info', '🔐 Login — '.$dev);
            if (!worker_alive($key)) spawn_worker_async($key);
            echo json_encode(['ok'=>true,'user'=>$u,'nickname'=>$s['nickname'],'balance'=>$s['balance'],
                'config'=>$s['config'],'history'=>$s['history'],'bet_history'=>($s['bet_history']??[]),
                'license'=>$lic['license']??null,'license_remaining'=>$lic['remaining']??null,
                'auth_token'=>issue_token($u),'worker_alive'=>worker_alive($key),'resumed'=>$canResume]);
            exit;

        case 'resume':
            $u = trim($_POST['user'] ?? ''); $tk = trim($_POST['auth_token'] ?? '');
            if (!require_auth($u, $tk)) { echo json_encode(['ok'=>false,'msg'=>'Token hoặc key không hợp lệ']); exit; }
            $key = key_resolve($u); $s = key_load($key);
            $s['bet_history'] = get_bet_history($s);
            key_update($key, fn($d) => array_merge($d, ['bet_history'=>get_bet_history($d)]));
            if (!$s || empty($s['token'])) { echo json_encode(['ok'=>false,'msg'=>'Session lost']); exit; }
            $lic=license_check((string)($s['license_key']??''),(string)($s['device']??''));
            if(empty($lic['ok'])) { echo json_encode(['ok'=>false,'msg'=>$lic['msg']??'Key hết hạn']); exit; }
            if ((!empty($s['config']['auto']) && empty($s['config']['paused'])) && !worker_alive($key)) {
                @unlink(KEY_DIR.'/'.hash('sha256',strtolower($key)).'.lock');
                spawn_worker_async($key);
            }
            $wins = (int)($s['win_count_total']??0); $losses = (int)($s['loss_count_total']??0);
            $tot = $wins+$losses; $wr = $tot>0 ? round($wins/$tot*100,1) : 0;
            $profit = (int)($s['profit_total']??0);
            echo json_encode(['ok'=>true,'user'=>$u,'nickname'=>$s['nickname']??'','balance'=>$s['balance']??0,
                'config'=>$s['config']??[],'history'=>($s['history']??[]),'bet_history'=>($s['bet_history']??[]),
                'auth_token'=>issue_token($u),'worker_alive'=>worker_alive($key),
                'pending_pred'=>$s['pending_pred']??null,'pending_session'=>$s['pending_session']??null,
                'pending_bet_amount'=>$s['pending_bet_amount']??null,'pending_conf'=>$s['pending_conf']??null,
                'ai_diagnostics'=>$s['ai_last_diagnostics']??null,'ai_training_count'=>(int)($s['ai_training_count']??0),'ai_model_stats'=>$s['ai_model_stats']??[],
                'last_session_id'=>$s['last_session_id']??0,'pattern_10'=>$s['pattern_10']??'',
                'win_count_total'=>$wins,'loss_count_total'=>$losses,'profit_total'=>$profit,
                'stats'=>['wins'=>$wins,'losses'=>$losses,'total'=>$tot,'winrate'=>$wr,'profit'=>$profit],
                'license'=>$lic['license']??null,'license_remaining'=>$lic['remaining']??null,
                'ts'=>time()]);
            exit;

        case 'setup':
            $u = trim($_POST['user'] ?? ''); $tk = trim($_POST['auth_token'] ?? '');
            if (!require_auth($u, $tk)) { echo json_encode(['ok'=>false,'msg'=>'Unauthorized']); exit; }
            $key = key_resolve($u); $s = key_load($key);
            $c = $s['config'];
            $c['base_bet'] = max(1000, (int)($_POST['base_bet']??10000));
            $c['profit_stop'] = max(0, (int)($_POST['profit_stop']??0));
            $c['onboarded'] = true; $c['auto'] = true; $c['paused'] = false;
            $c['bet_streak'] = 0; $c['lose_streak'] = 0;
            $s['config'] = $c;
            $s['pending_pred']=null; $s['pending_session']=null; $s['pending_bet_amount']=null;
            $s['bet_session']=null; $s['bet_amount']=0; $s['last_compute_id']=0;
            $s['last_ws_error']=null; $s['last_session_id'] = 0;
            $s['pending_conf']=null; $s['pending_base']=null; $s['pending_final']=null; $s['pending_bet_allowed']=null; $s['pending_skip_reason']=null;
            key_save($key, $s);
            $lp = KEY_DIR.'/'.hash('sha256',strtolower($key)).'.lock';
            if (is_file($lp)) {
                $pid = (int)trim(@file_get_contents($lp));
                if ($pid > 0 && function_exists('posix_kill')) { @posix_kill($pid, SIGTERM); usleep(200000); }
                @unlink($lp);
            }
            spawn_worker_async($key);
            key_log($key, 'success', '▶ AUTO ON — base='.number_format($c['base_bet']).' target='.number_format($c['profit_stop']));
            echo json_encode(['ok'=>true,'config'=>$c,'worker_alive'=>worker_alive($key)]);
            exit;

        case 'kill':
            $u = trim($_POST['user'] ?? ''); $tk = trim($_POST['auth_token'] ?? '');
            if (!require_auth($u, $tk)) { echo json_encode(['ok'=>false,'msg'=>'Unauthorized']); exit; }
            $key = key_resolve($u);
            key_update($key, function($d) {
                $d['config']['auto']=false; $d['config']['paused']=true;
                $d['config']['lose_streak']=0; $d['config']['bet_streak']=0;
                $d['pending_pred']=null; $d['pending_session']=null; $d['pending_bet_amount']=null;
                $d['bet_session']=null; $d['bet_amount']=0;
                $d['pending_conf']=null; $d['pending_base']=null; $d['pending_final']=null; $d['pending_bet_allowed']=null; $d['pending_skip_reason']=null;
                return $d;
            });
            $lp = KEY_DIR.'/'.hash('sha256',strtolower($key)).'.lock';
            if (is_file($lp)) {
                $pid = (int)trim(@file_get_contents($lp));
                if ($pid > 0 && function_exists('posix_kill')) @posix_kill($pid, SIGTERM);
                @unlink($lp);
            }
            key_log($key, 'warn', '🛑 KILL');
            echo json_encode(['ok'=>true]);
            exit;

        case 'reset_adaptive':
            $u = trim($_POST['user'] ?? ''); $tk = trim($_POST['auth_token'] ?? '');
            if (!require_auth($u, $tk)) { echo json_encode(['ok'=>false,'msg'=>'Unauthorized']); exit; }
            $key = key_resolve($u);
            key_update($key, function($d) {
                $d['ai_weights'] = ai_default_weights(); $d['ai_model_streaks'] = [];
                $d['pred_log'] = [];
                return $d;
            });
            key_log($key, 'info', '🔄 Reset adaptive learning');
            echo json_encode(['ok'=>true]);
            exit;

        case 'status':
            $u = trim($_GET['user'] ?? ''); $tk = trim($_GET['auth_token'] ?? '');
            if (!require_auth($u, $tk)) { echo json_encode(['ok'=>false,'msg'=>'Unauthorized hoặc key hết hạn']); exit; }
            $key = key_resolve($u); $s = key_load($key);
            $s['bet_history'] = get_bet_history($s);
            if ((!empty($s['config']['auto']) && empty($s['config']['paused'])) && !worker_alive($key)) {
                @unlink(KEY_DIR.'/'.hash('sha256',strtolower($key)).'.lock');
                spawn_worker_async($key);
            }
            $wins = (int)($s['win_count_total']??0); $losses = (int)($s['loss_count_total']??0);
            $tot = $wins+$losses; $wr = $tot>0 ? round($wins/$tot*100,1) : 0;
            $profit = (int)($s['profit_total']??0);
            echo json_encode(['ok'=>true,'nickname'=>$s['nickname']??'','balance'=>$s['balance']??0,
                'config'=>$s['config']??[],'history'=>array_slice(($s['history']??[]), 0, 20),
                'bet_history'=>compact_bet_history($s, 20),
                'pending_pred'=>$s['pending_pred']??null,'pending_session'=>$s['pending_session']??null,
                'pending_bet_amount'=>$s['pending_bet_amount']??null,'pending_conf'=>$s['pending_conf']??null,
                'ai_diagnostics'=>$s['ai_last_diagnostics']??null,'ai_training_count'=>(int)($s['ai_training_count']??0),'ai_model_stats'=>$s['ai_model_stats']??[],
                'last_session_id'=>$s['last_session_id']??0,'pattern_10'=>$s['pattern_10']??'',
                'win_count_total'=>$wins,'loss_count_total'=>$losses,'profit_total'=>$profit,
                'stats'=>['wins'=>$wins,'losses'=>$losses,'total'=>$tot,'winrate'=>$wr,'profit'=>$profit],
                'worker_alive'=>worker_alive($key),
                'last_ws_error'=>$s['last_ws_error']??null,
                'last_post_balance'=>$s['last_post_balance']??null,
                'logs'=>array_slice($s['logs']??[],0,25),
                'ts'=>time()]);
            exit;

        case 'tick':
            $u = trim($_POST['user'] ?? ''); $tk = trim($_POST['auth_token'] ?? '');
            if (!require_auth($u, $tk)) { echo json_encode(['ok'=>false,'msg'=>'Unauthorized hoặc key hết hạn']); exit; }
            $key = key_resolve($u);
            $s = key_load($key);
            if (!empty($s['config']['auto']) && empty($s['config']['paused']) && !worker_alive($key)) {
                @unlink(KEY_DIR.'/'.hash('sha256',strtolower($key)).'.lock');
                spawn_worker_async($key);
            }
            $s2 = key_load($key);
            echo json_encode(['ok'=>true,'worker_alive'=>worker_alive($key),
                'pending_pred'=>$s2['pending_pred']??null,'pending_session'=>$s2['pending_session']??null,
                'pending_conf'=>$s2['pending_conf']??null,'ai_diagnostics'=>$s2['ai_last_diagnostics']??null,
                'ai_training_count'=>(int)($s2['ai_training_count']??0),'ai_model_stats'=>$s2['ai_model_stats']??[],
                'last_ws_error'=>$s2['last_ws_error']??null]);
            exit;

        case 'logout':
            $u = trim($_POST['user'] ?? ''); $tk = trim($_POST['auth_token'] ?? '');
            if (!require_auth($u, $tk)) { echo json_encode(['ok'=>false,'msg'=>'Unauthorized hoặc key hết hạn']); exit; }
            $key = key_resolve($u);
            @unlink(key_path($key));
            $lp = KEY_DIR.'/'.hash('sha256',strtolower($key)).'.lock';
            if (is_file($lp)) {
                $pid = (int)trim(@file_get_contents($lp));
                if ($pid > 0 && function_exists('posix_kill')) @posix_kill($pid, SIGTERM);
                @unlink($lp);
            }
            echo json_encode(['ok'=>true]);
            exit;

        case 'debug':
            $u = trim($_GET['user'] ?? ''); $tk = trim($_GET['auth_token'] ?? '');
            if (!require_auth($u, $tk)) { echo json_encode(['ok'=>false,'msg'=>'Unauthorized hoặc key hết hạn']); exit; }
            $key = key_resolve($u); $s = key_load($key);
            $data = fetch_sessions_api();
            $sessInfo = ['count'=>0, 'latestId'=>0, 'sessions'=>[]];
            $prediction = null;
            if ($data && !empty($data['list'])) {
                $sessions = $data['list'];
                $sessInfo['count'] = count($sessions);
                $latestId = 0;
                foreach ($sessions as $row) {
                    if (map_result((string)($row['resultTruyenThong'] ?? '')) !== null) {
                        $latestId = (int)$row['id']; break;
                    }
                }
                $sessInfo['latestId'] = $latestId;
                $sessInfo['sessions'] = array_slice(array_map(function($r) {
                    return ['id'=>(int)$r['id'], 'result'=>$r['resultTruyenThong']??'', 'dices'=>$r['dices']??[]];
                }, $sessions), 0, 30);
                if ($latestId > 0) $prediction = engine_predict($key, $sessions);
            }
            $cfg = $s['config'] ?? [];
            $betStreak = (int)($cfg['bet_streak'] ?? 0);
            $baseBet = (int)($cfg['base_bet'] ?? 0);
            $bal = (int)($s['balance'] ?? 0);
            // Mô phỏng đúng cùng công thức gấp thếp mà worker sử dụng.
            $stakeCap = max(0, (int)($cfg['stake_cap'] ?? 0));
            $shift = min(max(0, $betStreak), 10);
            $nextMultiplier = 1 << $shift;
            $martingaleStake = max(0, $baseBet) * $nextMultiplier;
            if ($stakeCap > 0) $martingaleStake = min($martingaleStake, $stakeCap);
            $nextBetAmt = ($bal >= $martingaleStake) ? $martingaleStake : 0;

            $recentLog = array_slice($s['pred_log'] ?? [], 0, 10);
            $baseOk = 0; $totLog = 0;
            foreach ($recentLog as $r) {
                if (!isset($r['base'], $r['actual'])) continue;
                $totLog++;
                if ($r['base'] === $r['actual']) $baseOk++;
            }

            echo json_encode([
                'ok'=>true, 'table'=>'MD5',
                'ws_host'=>$CFG['game']['ws_host'],
                'config'=>$cfg,
                'state'=>[
                    'balance'=>$bal,
                    'bet_streak'=>$betStreak,
                    'lose_streak'=>(int)($cfg['lose_streak'] ?? 0),
                    'last_session_id'=>$s['last_session_id']??0,
                    'last_compute_id'=>$s['last_compute_id']??0,
                    'pending_pred'=>$s['pending_pred']??null,
                    'pending_session'=>$s['pending_session']??null,
                    'pending_bet_amount'=>$s['pending_bet_amount']??null,
                    'pending_conf'=>$s['pending_conf']??null,
                    'bet_session'=>$s['bet_session']??null,
                    'last_ws_error'=>$s['last_ws_error']??null,
                    'worker'=>['alive'=>worker_alive($key), 'info'=>$s['worker']??null],
                ],
                'next_bet_simulation'=>[
                    'base_bet'=>$baseBet,
                    'bet_streak'=>$betStreak,
                    'stake_mode'=>$cfg['stake_mode'] ?? 'flat',
                    'stake_cap'=>$stakeCap,
                    'multiplier'=>$nextMultiplier,
                    'bet_amount'=>$nextBetAmt,
                    'balance_cap'=>$bal,
                ],
                'learning'=>[
                    'samples'=>count($s['pred_log'] ?? []),
                    'recent_base_accuracy'=> $totLog > 0 ? round($baseOk/$totLog*100, 1) : null,
                ],
                'sessions_api_result'=>$sessInfo,
                'prediction'=>$prediction,
            ]);
            exit;
    }
    echo json_encode(['ok'=>false,'msg'=>'Action lạ']);
} catch (Throwable $e) {
    echo json_encode(['ok'=>false,'msg'=>'Lỗi: '.$e->getMessage()]);
}
exit;

// ═══════ UI ═══════
function render_ui(): void { ?>
<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
<meta name="theme-color" content="#07111f">
<title>THANHAN LC79VIP · NOVA UI</title>
<style>
:root{
  --bg-1:#ffe4f0;--bg-2:#ffd0e6;--bg-3:#ffc0dd;
  --pink-1:#ff6ba8;--pink-2:#ff4d94;--pink-3:#ff8fc3;
  --rose:#e63980;--rose-deep:#c2185b;
  --gold:#ffb84d;--gold-bright:#ffd966;
  --mint:#4ecca3;--cyan:#5ec8ff;--violet:#a78bfa;
  --aurora:#7ee8c7;
  --text:#3d1e2e;--text-dim:#8a5a72;--muted:#b890a5;
  --white:#ffffff;
  --glass-bg:rgba(255,255,255,0.72);
  --glass-border:rgba(255,109,168,0.35);
}
*{margin:0;padding:0;box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html{height:100dvh;overflow:hidden;font-size:16px}
body{
  height:100dvh;overflow:hidden;position:fixed;inset:0;
  background:linear-gradient(135deg,var(--bg-1) 0%,var(--bg-2) 50%,var(--bg-3) 100%);
  background-attachment:fixed;color:var(--text);
  font-family:-apple-system,BlinkMacSystemFont,"Noto Sans JP","Segoe UI",system-ui,sans-serif;
  user-select:none;touch-action:manipulation;overscroll-behavior:none;
}
.bg-layer{position:fixed;inset:-20%;z-index:0;pointer-events:none;
  background:
    radial-gradient(circle at 20% 30%,rgba(255,109,168,0.55),transparent 40%),
    radial-gradient(circle at 80% 20%,rgba(255,180,220,0.6),transparent 45%),
    radial-gradient(circle at 60% 80%,rgba(167,139,250,0.35),transparent 40%),
    radial-gradient(circle at 30% 90%,rgba(255,217,102,0.35),transparent 45%),
    radial-gradient(circle at 50% 50%,rgba(126,232,199,0.25),transparent 50%);
  animation:meshRotate 30s linear infinite;filter:blur(40px);opacity:0.9;}
@keyframes meshRotate{to{transform:rotate(360deg)}}
.aurora{position:fixed;inset:0;z-index:0;pointer-events:none;opacity:0.55;
  background:linear-gradient(115deg,transparent 30%,rgba(126,232,199,0.35) 45%,transparent 60%);
  background-size:300% 100%;
  animation:auroraSlide 8s linear infinite;filter:blur(30px);mix-blend-mode:screen;}
@keyframes auroraSlide{0%{background-position:0% 0}100%{background-position:300% 0}}
#particles{position:fixed;inset:0;z-index:1;pointer-events:none;opacity:0.9}
.petal{position:fixed;width:14px;height:14px;z-index:1;pointer-events:none;
  background:radial-gradient(ellipse at 30% 30%,#fff,#ff9dcc 60%,#ff6ba8 90%);
  border-radius:50% 0 50% 50%;opacity:0.6;
  animation:petalFall linear infinite;
  filter:drop-shadow(0 0 6px rgba(255,109,168,0.7));}
@keyframes petalFall{0%{transform:translateY(-30px) translateX(0) rotate(0);opacity:0}
  10%{opacity:0.7}90%{opacity:0.6}100%{transform:translateY(105vh) translateX(80px) rotate(540deg);opacity:0}}
.orb{position:fixed;border-radius:50%;pointer-events:none;z-index:0;
  filter:blur(60px);opacity:0.55;animation:orbFloat 20s ease-in-out infinite;}
.orb-1{width:340px;height:340px;top:-10%;left:-8%;background:radial-gradient(circle,#ff6ba8,transparent 70%);animation-delay:0s}
.orb-2{width:380px;height:380px;bottom:-12%;right:-10%;background:radial-gradient(circle,#a78bfa,transparent 70%);animation-delay:-7s}
.orb-3{width:300px;height:300px;top:40%;right:20%;background:radial-gradient(circle,#ffd966,transparent 70%);animation-delay:-14s}
.orb-4{width:280px;height:280px;top:60%;left:15%;background:radial-gradient(circle,#7ee8c7,transparent 70%);animation-delay:-3s}
@keyframes orbFloat{0%,100%{transform:translate(0,0) scale(1)}
  25%{transform:translate(40px,-50px) scale(1.12)}
  50%{transform:translate(-30px,40px) scale(0.94)}
  75%{transform:translate(50px,30px) scale(1.08)}}
#app{position:absolute;inset:0;z-index:2;display:flex;flex-direction:column;overflow:hidden}
.screen{flex:1;display:flex;flex-direction:column;overflow:hidden;min-height:0}
.glass{background:var(--glass-bg);
  backdrop-filter:blur(26px) saturate(190%);
  -webkit-backdrop-filter:blur(26px) saturate(190%);
  border:1.5px solid var(--glass-border);border-radius:24px;
  box-shadow:0 12px 44px rgba(255,77,148,0.22),
    0 0 0 1px rgba(255,255,255,0.55) inset,
    0 0 42px -10px rgba(255,109,168,0.42);
  position:relative;overflow:hidden;}
.glass::before{content:'';position:absolute;top:0;left:0;right:0;height:1.5px;
  background:linear-gradient(90deg,transparent,rgba(255,255,255,0.95),transparent);opacity:0.75}
@property --angle{syntax:'<angle>';initial-value:0deg;inherits:false}
.neon::after{content:'';position:absolute;inset:-2px;border-radius:inherit;padding:2px;
  background:conic-gradient(from var(--angle),transparent 0%,var(--pink-1) 25%,var(--gold) 50%,var(--violet) 75%,transparent 100%);
  -webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);
  -webkit-mask-composite:xor;mask-composite:exclude;
  animation:spin 5s linear infinite;pointer-events:none;opacity:0.85;}
@keyframes spin{to{--angle:360deg}}
.wrap{flex:1;display:flex;align-items:center;justify-content:center;padding:20px;overflow-y:auto;position:relative;z-index:1}
.card{width:100%;max-width:400px;padding:34px 26px 30px;position:relative;
  animation:popIn 0.7s cubic-bezier(0.34,1.56,0.64,1)}
@keyframes popIn{from{opacity:0;transform:scale(0.9) translateY(40px);filter:blur(10px)}
  to{opacity:1;transform:scale(1) translateY(0);filter:blur(0)}}
.logo{width:110px;height:110px;border-radius:50%;object-fit:cover;
  border:3px solid #fff;background:#fff;
  box-shadow:0 0 0 4px rgba(255,109,168,0.3),0 8px 32px rgba(255,77,148,0.5),0 0 60px rgba(255,109,168,0.5);
  margin:0 auto 16px;display:block;animation:logoFloat 3.5s ease-in-out infinite;}
@keyframes logoFloat{0%,100%{transform:translateY(0) rotate(-2deg)}50%{transform:translateY(-10px) rotate(2deg)}}
.brand{font-size:28px;font-weight:900;letter-spacing:6px;text-align:center;
  background:linear-gradient(90deg,#ff4d94,#ff8fc3,#ffb84d,#ff4d94);
  background-size:300% 100%;
  -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;
  margin-bottom:6px;animation:shimmerText 4s linear infinite;
  filter:drop-shadow(0 2px 8px rgba(255,77,148,0.4));}
@keyframes shimmerText{to{background-position:300% 0}}
.brand-sub{text-align:center;font-size:12px;letter-spacing:3px;color:var(--text-dim);font-weight:700;margin-bottom:26px}
.brand-sub b{color:var(--pink-2);text-shadow:0 0 8px rgba(255,77,148,0.4)}
.field{margin-bottom:16px}
.field label{display:block;font-size:11px;font-weight:800;color:var(--text-dim);
  text-transform:uppercase;letter-spacing:1.5px;margin-bottom:8px;}
.field input{width:100%;padding:15px 18px;background:rgba(255,255,255,0.85);
  border:2px solid rgba(255,109,168,0.25);border-radius:16px;
  color:var(--text);font-size:16px;outline:none;font-family:inherit;
  transition:all 0.3s;box-shadow:inset 0 1px 4px rgba(255,109,168,0.08);}
.field input:focus{border-color:var(--pink-2);background:#fff;
  box-shadow:0 0 0 4px rgba(255,77,148,0.15),0 4px 20px rgba(255,77,148,0.2);}
.field input::placeholder{color:var(--muted)}
.btn{width:100%;padding:16px;border:none;border-radius:16px;
  font-size:14px;font-weight:900;letter-spacing:2px;text-transform:uppercase;
  cursor:pointer;transition:all 0.3s;font-family:inherit;
  margin-top:10px;position:relative;overflow:hidden;
  background:linear-gradient(135deg,#ff4d94,#ff6ba8,#ff8fc3);color:#fff;
  box-shadow:0 10px 32px rgba(255,77,148,0.4),inset 0 1px 0 rgba(255,255,255,0.4);}
.btn::before{content:'';position:absolute;top:0;left:-100%;width:100%;height:100%;
  background:linear-gradient(90deg,transparent,rgba(255,255,255,0.5),transparent);
  transition:left 0.6s;}
.btn:hover:not(:disabled)::before{left:100%}
.btn:hover:not(:disabled){transform:translateY(-2px);
  box-shadow:0 14px 40px rgba(255,77,148,0.6),inset 0 1px 0 rgba(255,255,255,0.4);}
.btn:active{transform:scale(0.98)}
.btn:disabled{opacity:0.5;cursor:not-allowed}
.msg{margin-top:14px;padding:13px 16px;border-radius:14px;font-size:12px;
  font-weight:600;display:flex;align-items:center;gap:8px;animation:fadeIn 0.4s;}
@keyframes fadeIn{from{opacity:0;transform:translateY(-6px)}to{opacity:1;transform:translateY(0)}}
.msg.err{background:rgba(230,57,128,0.12);border:1.5px solid rgba(230,57,128,0.4);color:var(--rose)}
.msg.warn{background:rgba(255,184,77,0.15);border:1.5px solid rgba(255,184,77,0.4);color:#b87500}
.msg.stuck{background:rgba(94,200,255,0.15);border:1.5px solid rgba(94,200,255,0.45);color:#0b6fa0}
.msg.success{background:rgba(78,204,163,0.15);border:1.5px solid rgba(78,204,163,0.45);color:#0d7a5c}
.foot{margin-top:22px;text-align:center;font-size:10px;color:var(--muted);line-height:1.8;letter-spacing:0.5px}
.foot b{color:var(--pink-2)}
.avatar{width:86px;height:86px;border-radius:50%;margin:0 auto 16px;
  background:linear-gradient(135deg,#ff6ba8,#ffb84d);
  display:flex;align-items:center;justify-content:center;
  font-size:38px;font-weight:900;color:#fff;
  box-shadow:0 0 0 4px rgba(255,255,255,0.8),0 8px 32px rgba(255,77,148,0.5),0 0 60px rgba(255,109,168,0.5);
  animation:avatarPop 0.7s cubic-bezier(0.34,1.56,0.64,1) 0.2s both;}
@keyframes avatarPop{from{transform:scale(0);opacity:0}to{transform:scale(1);opacity:1}}
.greet{font-size:15px;color:var(--pink-2);font-weight:800;text-align:center;margin-bottom:6px;letter-spacing:1px}
.name{font-size:24px;font-weight:900;color:var(--text);text-align:center;margin-bottom:6px}
.tag{font-size:10px;color:var(--text-dim);letter-spacing:2.5px;text-transform:uppercase;font-weight:700;text-align:center;margin-bottom:8px}
.stat{display:flex;justify-content:space-between;padding:15px 18px;
  background:rgba(255,255,255,0.75);border:1.5px solid rgba(255,109,168,0.2);
  border-radius:16px;margin-top:11px;transition:all 0.25s;}
.stat:hover{transform:translateY(-2px);box-shadow:0 6px 20px rgba(255,77,148,0.15)}
.stat .lbl{font-size:12px;color:var(--text-dim);font-weight:700}
.stat .val{font-size:15px;font-weight:900;color:var(--rose);font-family:monospace;text-align:right;overflow-wrap:anywhere}
.step{font-size:11px;letter-spacing:2.5px;color:var(--pink-2);font-weight:900;text-align:center;margin-bottom:10px}
.title{font-size:22px;font-weight:900;text-align:center;margin-bottom:8px;color:var(--text)}
.sub{font-size:12px;text-align:center;color:var(--text-dim);line-height:1.7;margin-bottom:22px}
.hint{font-size:11px;color:var(--text-dim);background:rgba(255,255,255,0.62);
  border:1.5px solid rgba(255,109,168,0.2);border-radius:14px;padding:14px 16px;
  margin-top:16px;line-height:1.7;text-align:left;}
.hint b{color:var(--pink-2);font-weight:800}
.close-btn{position:absolute;top:14px;right:14px;width:36px;height:36px;
  border-radius:50%;background:rgba(230,57,128,0.12);
  border:1.5px solid rgba(230,57,128,0.35);
  color:var(--rose);font-size:17px;font-weight:900;cursor:pointer;
  display:flex;align-items:center;justify-content:center;font-family:inherit;
  transition:all 0.25s;z-index:2;}
.close-btn:hover{background:rgba(230,57,128,0.25);transform:rotate(90deg)}
.back-btn{position:absolute;top:14px;left:14px;padding:7px 14px;
  border-radius:20px;background:rgba(255,109,168,0.15);
  border:1.5px solid rgba(255,109,168,0.3);
  color:var(--pink-2);font-size:11px;font-weight:800;cursor:pointer;
  font-family:inherit;letter-spacing:0.5px;transition:all 0.25s;z-index:2;}
.back-btn:hover{background:rgba(255,109,168,0.25);transform:translateY(-1px)}
.header{display:flex;align-items:center;gap:12px;padding:14px 16px;margin:12px 12px 0}
.hlogo{width:46px;height:46px;border-radius:50%;object-fit:cover;
  border:2px solid #fff;background:#fff;flex-shrink:0;
  box-shadow:0 0 0 3px rgba(255,109,168,0.3),0 4px 16px rgba(255,77,148,0.4);}
.hbrand{flex:1;min-width:0}
.hbrand h1{font-size:14px;font-weight:900;letter-spacing:2.5px;
  background:linear-gradient(90deg,#ff4d94,#ffb84d);
  -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;}
.hbrand small{display:block;font-size:10px;color:var(--pink-2);letter-spacing:1px;margin-top:2px;
  font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.hact{display:flex;gap:8px;align-items:center}
.pulse-dot{width:8px;height:8px;border-radius:50%;background:var(--mint);
  box-shadow:0 0 10px var(--mint);animation:pulseDot 1.5s ease-in-out infinite}
.pulse-dot.off{background:var(--muted);box-shadow:0 0 10px var(--muted);animation:none}
@keyframes pulseDot{0%,100%{opacity:1;transform:scale(1)}50%{opacity:0.5;transform:scale(0.7)}}
.act{width:38px;height:38px;border-radius:50%;border:1.5px solid rgba(255,109,168,0.35);
  background:rgba(255,255,255,0.7);color:var(--text-dim);font-size:16px;cursor:pointer;
  display:flex;align-items:center;justify-content:center;font-family:inherit;
  transition:all 0.25s;backdrop-filter:blur(10px);}
.act.kill{color:var(--rose);border-color:rgba(230,57,128,0.4);background:rgba(230,57,128,0.12)}
.act.kill:hover{background:rgba(230,57,128,0.25);transform:scale(1.1)}
.act.logout{color:#b87500;border-color:rgba(255,184,77,0.4);background:rgba(255,184,77,0.15)}
.act.logout:hover{background:rgba(255,184,77,0.3);transform:scale(1.1)}
.scroll{flex:1;overflow-y:auto;padding:14px 12px 100px;position:relative;z-index:1}
.bal-card{padding:22px 22px;margin-bottom:14px;position:relative;overflow:visible}
.bal-lbl{font-size:10px;letter-spacing:2.5px;color:var(--text-dim);font-weight:900;
  text-transform:uppercase;margin-bottom:10px;display:flex;align-items:center;gap:6px}
.bal-lbl::before{content:'💎';font-size:14px}
.bal-val{font-size:36px;font-weight:900;color:var(--rose-deep);
  font-family:"SF Mono","Consolas",monospace;line-height:1;
  text-shadow:0 2px 16px rgba(255,77,148,0.4),0 0 32px rgba(255,109,168,0.3);
  transition:all 0.4s;display:inline-block;}
.bal-val.upd{color:var(--mint);transform:scale(1.06);text-shadow:0 2px 16px rgba(78,204,163,0.5)}
.bal-suf{font-size:20px;color:var(--text-dim);margin-left:8px;font-weight:700}
.res-card{padding:30px 22px;margin-bottom:14px;text-align:center;
  min-height:290px;display:flex;flex-direction:column;
  align-items:center;justify-content:center;position:relative;}
.res-sess{font-size:11px;letter-spacing:2.5px;color:var(--text-dim);font-weight:900;
  text-transform:uppercase;margin-bottom:16px}
.res-lbl{font-size:12px;color:var(--text-dim);letter-spacing:3px;font-weight:800;
  text-transform:uppercase;margin-bottom:14px}
.res-val{font-size:64px;font-weight:900;letter-spacing:5px;margin-bottom:10px;position:relative;
  transition:all 0.4s;}
.res-val.tai{background:linear-gradient(135deg,#5ec8ff,#3aa3ff,#5ec8ff);
  background-size:200% 100%;
  -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;
  animation:shimmerText 2.5s linear infinite;
  filter:drop-shadow(0 4px 20px rgba(94,200,255,0.7)) drop-shadow(0 0 40px rgba(94,200,255,0.5));}
.res-val.xiu{background:linear-gradient(135deg,#ff4d94,#e63980,#ff4d94);
  background-size:200% 100%;
  -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;
  animation:shimmerText 2.5s linear infinite;
  filter:drop-shadow(0 4px 20px rgba(255,77,148,0.7)) drop-shadow(0 0 40px rgba(255,77,148,0.5));}
.res-val.wait{color:var(--muted);font-size:40px;letter-spacing:4px}
.res-val.pop{animation:resPop 0.6s cubic-bezier(0.34,1.56,0.64,1)}
@keyframes resPop{0%{transform:scale(0.7);opacity:0.3}60%{transform:scale(1.08)}100%{transform:scale(1);opacity:1}}
.conf-badge{margin-top:6px;display:inline-flex;align-items:center;gap:6px;
  padding:6px 14px;border-radius:20px;
  background:linear-gradient(135deg,rgba(126,232,199,0.2),rgba(94,200,255,0.2));
  border:1.5px solid rgba(126,232,199,0.5);
  font-size:11px;font-weight:800;color:#0d7a5c;letter-spacing:1px;
  animation:fadeIn 0.5s;}
.rev-badge{position:absolute;top:14px;left:14px;
  padding:6px 12px;background:linear-gradient(135deg,rgba(167,139,250,0.2),rgba(167,139,250,0.3));
  border:1.5px solid rgba(167,139,250,0.6);
  color:#6d4fd6;border-radius:24px;font-size:10px;font-weight:900;letter-spacing:1px;
  display:flex;align-items:center;gap:4px;}
.cheat-badge{position:absolute;top:14px;right:14px;
  padding:6px 12px;background:linear-gradient(135deg,rgba(94,200,255,0.2),rgba(94,200,255,0.3));
  border:1.5px solid rgba(94,200,255,0.6);
  color:#0b6fa0;border-radius:24px;font-size:10px;font-weight:900;letter-spacing:1px;
  animation:pulseStuck 2s infinite;}
@keyframes pulseStuck{0%,100%{box-shadow:0 0 0 rgba(94,200,255,0.4)}50%{box-shadow:0 0 20px rgba(94,200,255,0.8)}}
.out{margin-top:20px;padding-top:20px;border-top:1.5px dashed rgba(255,109,168,0.3);
  width:100%;display:none}
.out.show{display:block;animation:fadeIn 0.5s}
.out .big{font-size:28px;font-weight:900;letter-spacing:2px;margin-bottom:8px}
.out .big.win{color:var(--mint);text-shadow:0 2px 20px rgba(78,204,163,0.5)}
.out .big.lose{color:var(--rose);text-shadow:0 2px 20px rgba(230,57,128,0.5)}
.out .big.jp{background:linear-gradient(90deg,#ff4d94,#ffb84d,#ff4d94);
  background-size:200% 100%;
  -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;
  animation:shimmerText 2s linear infinite;
  filter:drop-shadow(0 4px 20px rgba(255,184,77,0.8));}
.out .det{font-size:13px;color:var(--text-dim);font-family:monospace;line-height:1.8;font-weight:600}
.out .det b{color:var(--rose);font-weight:900}
.bet-card{padding:18px 22px;margin-bottom:14px;
  display:flex;align-items:center;justify-content:space-between;gap:14px;
  background:linear-gradient(135deg,rgba(255,109,168,0.15),rgba(255,255,255,0.72));}
.bet-lbl{font-size:10px;letter-spacing:2px;color:var(--text-dim);font-weight:900;
  text-transform:uppercase;margin-bottom:6px;display:flex;align-items:center;gap:6px}
.bet-lbl::before{content:'🎰';font-size:12px}
.bet-val{font-size:24px;font-weight:900;color:var(--rose-deep);font-family:monospace;
  text-shadow:0 2px 12px rgba(255,77,148,0.4);transition:all 0.3s}
.bet-val.pulse{animation:bpulse 0.6s}
@keyframes bpulse{50%{transform:scale(1.12);color:var(--pink-2)}}
.bet-str{text-align:right}
.bet-str small{font-size:9px;color:var(--text-dim);letter-spacing:1.5px;font-weight:900;
  text-transform:uppercase;display:block}
.bet-str b{font-size:16px;font-weight:900;color:var(--pink-2);font-family:monospace;
  display:block;margin-top:2px;text-shadow:0 2px 8px rgba(255,77,148,0.3)}
.prog{padding:16px 22px;margin-bottom:14px}
.prog-lbl{display:flex;justify-content:space-between;font-size:11px;font-weight:900;
  margin-bottom:10px;color:var(--text-dim);letter-spacing:0.5px}
.prog-lbl b{color:var(--rose);font-family:monospace}
.prog-bar{height:12px;background:rgba(255,109,168,0.15);border-radius:6px;
  overflow:hidden;border:1.5px solid rgba(255,109,168,0.25);}
.prog-fill{height:100%;background:linear-gradient(90deg,#ff4d94,#ff8fc3,#ffb84d,#ffd966);
  background-size:200% 100%;border-radius:6px;transition:width 0.6s;
  box-shadow:0 0 16px rgba(255,77,148,0.7);animation:shimmerBg 2s linear infinite;}
@keyframes shimmerBg{to{background-position:200% 0}}
.nav{position:absolute;bottom:0;left:0;right:0;padding:12px 20px 16px;
  display:flex;justify-content:center;gap:10px;
  background:linear-gradient(180deg,rgba(255,228,240,0.4),rgba(255,208,230,0.98) 40%);
  backdrop-filter:blur(20px);
  border-top:1.5px solid rgba(255,109,168,0.2);z-index:10;}
.nav-btn{flex:1;max-width:180px;padding:13px 18px;background:rgba(255,255,255,0.7);
  border:1.5px solid rgba(255,109,168,0.25);color:var(--text-dim);
  font-size:12px;font-weight:900;letter-spacing:1px;border-radius:16px;
  cursor:pointer;font-family:inherit;text-transform:uppercase;
  transition:all 0.25s;backdrop-filter:blur(10px);}
.nav-btn.on{background:linear-gradient(135deg,#ff4d94,#ff6ba8);color:#fff;
  border-color:transparent;box-shadow:0 6px 24px rgba(255,77,148,0.5);}
.nav-btn:not(.on):hover{background:rgba(255,255,255,0.9);color:var(--pink-2)}
.h-head{display:flex;align-items:center;justify-content:space-between;padding:16px 20px;margin:12px 12px 0}
.h-title{font-size:15px;font-weight:900;color:var(--pink-2);letter-spacing:2px;text-transform:uppercase}
.h-count{font-size:11px;color:var(--text-dim);font-weight:800;padding:5px 12px;
  background:rgba(255,109,168,0.15);border-radius:20px;border:1.5px solid rgba(255,109,168,0.3)}
.h-scroll{flex:1;overflow-y:auto;padding:14px 12px 100px}
.h-row{padding:15px 18px;margin-bottom:10px;background:rgba(255,255,255,0.75);
  backdrop-filter:blur(10px);border:1.5px solid rgba(255,109,168,0.2);
  border-radius:16px;display:flex;align-items:center;gap:12px;
  border-left:4px solid var(--muted);transition:all 0.2s;}
.h-row:hover{transform:translateX(4px)}
.h-row.win{border-left-color:var(--mint);
  background:linear-gradient(90deg,rgba(78,204,163,0.1),rgba(255,255,255,0.85))}
.h-row.lose{border-left-color:var(--rose);
  background:linear-gradient(90deg,rgba(230,57,128,0.08),rgba(255,255,255,0.85))}
.h-row.jp{border-left-color:var(--gold);
  background:linear-gradient(90deg,rgba(255,184,77,0.15),rgba(255,255,255,0.9));
  box-shadow:0 4px 20px rgba(255,184,77,0.2)}
.h-sid{font-family:monospace;color:var(--pink-2);font-weight:900;font-size:12px;min-width:64px}
.h-mid{flex:1;min-width:0}
.h-mid .r1{font-size:13px;font-weight:900;margin-bottom:4px;white-space:nowrap;
  overflow:hidden;text-overflow:ellipsis;color:var(--text)}
.h-mid .r2{font-size:11px;color:var(--text-dim);font-family:monospace;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-weight:600}
.h-amt{font-family:monospace;font-weight:900;font-size:14px;min-width:80px;text-align:right}
.h-amt.win{color:var(--mint)}
.h-amt.lose{color:var(--rose)}
.empty{padding:60px 20px;text-align:center;color:var(--text-dim);font-size:13px}
.empty .icon{font-size:56px;margin-bottom:18px;opacity:0.6;display:block}
.empty .title{font-size:16px;font-weight:900;color:var(--text);margin-bottom:8px}
.empty .sub{font-size:12px;color:var(--muted)}
#toast{position:fixed;top:20px;right:20px;z-index:9999;display:flex;flex-direction:column;gap:10px;
  pointer-events:none;max-width:340px;}
.toast{padding:14px 20px;border-radius:16px;font-size:13px;font-weight:800;
  color:var(--text);background:rgba(255,255,255,0.98);
  border:1.5px solid var(--glass-border);
  box-shadow:0 12px 40px rgba(255,77,148,0.3);
  backdrop-filter:blur(20px);position:relative;overflow:hidden;
  animation:toastIn 0.4s cubic-bezier(0.34,1.56,0.64,1);}
.toast::after{content:'';position:absolute;bottom:0;left:0;height:3px;width:100%;
  background:linear-gradient(90deg,var(--pink-2),var(--gold));
  transform-origin:left;animation:toastBar 3s linear forwards;}
@keyframes toastBar{from{transform:scaleX(1)}to{transform:scaleX(0)}}
.toast.success{border-color:rgba(78,204,163,0.6);
  background:linear-gradient(135deg,rgba(78,204,163,0.15),#fff)}
.toast.error{border-color:rgba(230,57,128,0.6);
  background:linear-gradient(135deg,rgba(230,57,128,0.15),#fff)}
.toast.gold{border-color:rgba(255,184,77,0.6);
  background:linear-gradient(135deg,rgba(255,184,77,0.15),#fff)}
.toast.stuck{border-color:rgba(94,200,255,0.6);
  background:linear-gradient(135deg,rgba(94,200,255,0.15),#fff)}
@keyframes toastIn{from{opacity:0;transform:translateX(100px)}to{opacity:1;transform:translateX(0)}}
.sparkle{position:fixed;width:8px;height:8px;border-radius:50%;pointer-events:none;z-index:9998;
  animation:sparkleAnim 1s ease-out forwards;
  box-shadow:0 0 12px currentColor,0 0 24px currentColor;}
@keyframes sparkleAnim{0%{transform:translate(0,0) scale(1);opacity:1}
  100%{transform:translate(var(--dx),var(--dy)) scale(0);opacity:0}}
@media (max-width:360px){
  .card{padding:28px 20px}
  .logo{width:94px;height:94px}
  .brand{font-size:24px;letter-spacing:4px}
  .res-val{font-size:54px}
  .bal-val{font-size:30px}
}
@media (prefers-reduced-motion:reduce){
  .petal,.logo,.brand,.res-val,.orb,.bg-layer,.aurora,.prog-fill{animation:none!important}
}

/* THANHAN LC79VIP — stadium-night black / championship gold */
:root{
 --bg-1:#05070c;--bg-2:#090d16;--bg-3:#111827;
 --pink-1:#f4c75e;--pink-2:#e7b83f;--pink-3:#fff0ad;
 --rose:#d8a52d;--rose-deep:#f4ca63;--text:#f7f4e9;--text-dim:#c6b98f;--muted:#7f7868;
 --mint:#71e6b4;
}
body{background:radial-gradient(ellipse at 50% -10%,#34301d 0%,#10131c 38%,#05070c 78%)!important;color:#f7f4e9}
.bg-layer{background:radial-gradient(circle at 15% 18%,rgba(255,207,91,.12),transparent 30%),radial-gradient(circle at 85% 70%,rgba(35,91,150,.12),transparent 32%)!important}
.aurora{background:linear-gradient(120deg,transparent,rgba(240,190,65,.08),transparent,rgba(57,120,190,.08),transparent)!important;animation:cr7Aurora 12s ease-in-out infinite alternate}
@keyframes cr7Aurora{from{transform:translateX(-8%) rotate(-4deg)}to{transform:translateX(8%) rotate(4deg)}}
.card,.glass{background:linear-gradient(145deg,rgba(25,29,38,.91),rgba(8,11,17,.94))!important;border:1px solid rgba(235,190,78,.25)!important;box-shadow:0 18px 55px rgba(0,0,0,.48),inset 0 1px rgba(255,255,255,.05)!important;backdrop-filter:blur(18px)}
.brand,.hbrand h1{background:linear-gradient(90deg,#fff0ad,#e4b63f,#fff8d8,#b88925)!important;background-size:250% 100%!important;-webkit-background-clip:text!important;background-clip:text!important;animation:cr7Gold 5s linear infinite!important;filter:drop-shadow(0 0 12px rgba(239,190,66,.32))}
@keyframes cr7Gold{to{background-position:250% 0}}
.brand{letter-spacing:3px!important;text-shadow:0 0 25px rgba(231,184,63,.22)}
.brand-sub b,.greet,.step,.hbrand small{color:#e8bf56!important}
.logo,.hlogo{border:2px solid #e8bf56!important;box-shadow:0 0 0 3px rgba(232,191,86,.16),0 0 28px rgba(232,191,86,.24)!important}
.field input{background:rgba(5,8,13,.86)!important;color:#fff!important;border:1px solid rgba(232,191,86,.3)!important}
.field input:focus{border-color:#f0c85d!important;box-shadow:0 0 0 3px rgba(232,191,86,.14)!important}
.btn{background:linear-gradient(110deg,#9a6c17,#e4b63f,#fff0ad,#bd8b25)!important;color:#17130a!important;box-shadow:0 10px 30px rgba(220,171,53,.22)!important}
.stat,.hint,.act{background:rgba(255,255,255,.045)!important;border-color:rgba(232,191,86,.18)!important;color:#e9dfc5!important}
.stat .val,.bal-val,.name,.title{color:#f2d27b!important}
.res-val.tai{filter:drop-shadow(0 0 18px rgba(75,174,255,.45))}
.res-val.xiu{filter:drop-shadow(0 0 18px rgba(239,88,88,.45))}
.res-card:after{content:"CR7  •  SIUUU";position:absolute;bottom:13px;right:18px;font-size:9px;letter-spacing:3px;font-weight:900;color:rgba(236,194,83,.26);pointer-events:none}
.screen:before{content:"";position:fixed;inset:0;pointer-events:none;opacity:.16;background:repeating-linear-gradient(115deg,transparent 0 70px,rgba(255,220,130,.035) 71px 72px);z-index:0}
.act{color:#e8bf56!important}
.petal{background:radial-gradient(ellipse at 30% 30%,#fff7d8,#e8bf56 60%,#9b711c 90%)!important;filter:drop-shadow(0 0 7px rgba(232,191,86,.65))!important}
.orb-1{background:radial-gradient(circle,rgba(201,151,42,.48),transparent 70%)!important}
.orb-2{background:radial-gradient(circle,rgba(40,87,137,.35),transparent 70%)!important}
.orb-3{background:radial-gradient(circle,rgba(255,226,140,.35),transparent 70%)!important}
.orb-4{background:radial-gradient(circle,rgba(161,119,36,.25),transparent 70%)!important}



/* ═══ THANHAN LC79VIP SIGNATURE UI · LIGHT CHAMPIONSHIP EDITION ═══ */
:root{--bg-1:#f4f7fc;--bg-2:#e9eff8;--bg-3:#dce6f3;--pink-1:#d5a43a;--pink-2:#b98722;--pink-3:#ffe8a3;--rose:#c28b28;--rose-deep:#a97519;--text:#18263b;--text-dim:#63748c;--muted:#8796aa;--mint:#159b73;--glass-border:rgba(190,151,69,.28)}
html,body{background:#edf2f9!important;color:#18263b!important}
body{background:radial-gradient(ellipse at 50% 0%,#fff 0%,#edf3fb 50%,#dce6f2 100%)!important}
.bg-layer{background:radial-gradient(circle at 12% 18%,rgba(221,180,91,.22),transparent 30%),radial-gradient(circle at 88% 68%,rgba(91,142,207,.18),transparent 34%)!important}
.aurora{background:linear-gradient(120deg,transparent,rgba(225,185,94,.18),transparent,rgba(89,143,211,.14),transparent)!important}
.card,.glass{background:linear-gradient(145deg,rgba(255,255,255,.96),rgba(245,248,253,.94))!important;border:1px solid rgba(190,151,69,.28)!important;box-shadow:0 20px 60px rgba(48,73,111,.13),inset 0 1px 0 #fff!important;color:#1d2c43!important}
.brand{background:linear-gradient(100deg,#9b6b17,#e0b74e,#876018,#d8aa3c)!important;background-size:220% 100%!important;-webkit-background-clip:text!important;background-clip:text!important;filter:drop-shadow(0 5px 14px rgba(189,143,47,.18))!important}
.brand-sub{color:#71819a!important}
.logo,.hlogo{border:2px solid #d6ad54!important;box-shadow:0 0 0 5px rgba(217,177,89,.12),0 12px 30px rgba(74,98,135,.16)!important}
.field input,.adminSelect{background:#fff!important;color:#1b2a40!important;border:1px solid #d8e1ed!important;box-shadow:inset 0 1px 3px rgba(28,52,84,.04)!important}
.field input:focus{border-color:#c99b3d!important;box-shadow:0 0 0 4px rgba(201,155,61,.13)!important}
.field label,.lbl{color:#63748c!important}
.btn{background:linear-gradient(110deg,#b78428,#e2bd63,#f5dda0,#c18d2d)!important;color:#273044!important;box-shadow:0 9px 24px rgba(185,137,43,.2)!important;border:1px solid rgba(255,255,255,.72)!important}
.btn-soft,.back-btn{background:rgba(255,255,255,.88)!important;color:#344760!important;border:1px solid #d9e2ed!important}
.stat,.hint,.act{background:rgba(255,255,255,.82)!important;border:1px solid #e0e7f0!important;color:#35465e!important;box-shadow:0 8px 24px rgba(55,78,111,.055)!important}
.stat .val,.bal-val,.name,.title{color:#9b711f!important}
.h-row{background:rgba(255,255,255,.9)!important;border-color:#e1e8f1!important}
.h-mid .r1{color:#24344c!important}.h-mid .r2{color:#7b8ba1!important}
.nav{background:rgba(248,250,254,.92)!important;border-color:#e0e7f0!important}
.nav-btn{background:#fff!important;color:#687991!important;border-color:#dce4ef!important}
.nav-btn.on{background:linear-gradient(120deg,#b9852d,#e4c16f)!important;color:#fff!important}
.screen:before{opacity:.22;background:repeating-linear-gradient(115deg,transparent 0 90px,rgba(182,143,56,.035) 91px 92px)!important}
#particles{opacity:.45!important}
.petal{background:radial-gradient(ellipse at 30% 30%,#fff8df,#dcb65c 60%,#b98b2d 90%)!important;filter:drop-shadow(0 0 4px rgba(206,167,82,.28))!important}
.toast{background:#fff!important;color:#263750!important;border-color:#e1e8f0!important}
.admin-screen .wrap{width:min(1120px,100%);padding:18px}
.admin-shell{width:100%;max-height:94vh;overflow:auto;padding:clamp(18px,3vw,34px);border-radius:30px;background:linear-gradient(145deg,rgba(255,255,255,.98),rgba(239,244,251,.97));border:1px solid rgba(197,157,69,.35);box-shadow:0 26px 80px rgba(40,65,104,.16),inset 0 1px #fff;position:relative}
.admin-shell:before{content:"";position:absolute;inset:0 0 auto;height:5px;border-radius:30px 30px 0 0;background:linear-gradient(90deg,#9e741e,#f1d78e,#8faed7,#c79a3c)}
.admin-top{display:flex;justify-content:space-between;align-items:center;gap:18px;padding:10px 4px 22px;border-bottom:1px solid #e5eaf1}
.admin-kicker{font-size:10px;letter-spacing:2.8px;font-weight:900;color:#9a762d}
.admin-brand{font-size:clamp(25px,5vw,40px);cursor:pointer;user-select:none;margin:7px 0}
.admin-mark{width:62px;height:62px;display:grid;place-items:center;border-radius:20px;background:linear-gradient(145deg,#f7e5ad,#c18e2e);color:white;font-size:38px;font-weight:1000;font-style:italic;box-shadow:0 12px 28px rgba(182,134,39,.22);transform:skew(-5deg)}
.admin-actions{display:flex;gap:10px;flex-wrap:wrap;padding:18px 0}
.admin-actions .btn{min-width:145px}
.admin-revenue{padding:22px 24px;border-radius:22px;background:linear-gradient(115deg,#263d60,#41638d 58%,#c39a4a);color:#fff;display:flex;flex-direction:column;gap:5px;box-shadow:0 14px 34px rgba(46,74,113,.18);position:relative;overflow:hidden}
.admin-revenue:after{content:"CR7";position:absolute;right:20px;top:-25px;font-size:105px;font-weight:1000;font-style:italic;color:rgba(255,255,255,.1)}
.admin-revenue span{font-size:10px;letter-spacing:2px;font-weight:900;color:#f4e7c4}
.admin-revenue strong{font-size:clamp(26px,5vw,38px);font-weight:1000;color:#fff}
.admin-revenue small{font-size:11px;color:rgba(255,255,255,.72)}
.admin-create-lock{margin:18px 0;padding:14px 17px;border-radius:15px;background:#fff9e9;border:1px dashed #d6b66b;color:#8d6820;font-size:11px;font-weight:900;letter-spacing:.5px;text-align:center}
.admin-create{padding:18px;border-radius:20px;background:#fff;border:1px solid #e6dfca;margin:15px 0}
.admin-create-row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.adminSelect{flex:1;min-width:150px;padding:13px;border-radius:13px}
.admin-grid{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-top:20px}
.admin-section{min-width:0;padding:18px;border-radius:21px;background:rgba(255,255,255,.78);border:1px solid #e3e9f1}
.admin-section-title{font-size:12px;font-weight:1000;letter-spacing:1.2px;color:#9a762d;margin-bottom:14px}
.admin-list{display:flex;flex-direction:column;gap:11px}
.admin-item{padding:15px;border-radius:16px;background:linear-gradient(145deg,#fff,#f7f9fc);border:1px solid #e3e9f1;box-shadow:0 5px 18px rgba(47,70,105,.05);min-width:0}
.admin-item-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.admin-item-head>b{font:900 12px ui-monospace,monospace;color:#243a5b;overflow-wrap:anywhere}
.admin-status{font-size:9px;font-weight:1000;letter-spacing:.7px;padding:6px 9px;border-radius:20px;background:#edf2f8;color:#66758b}
.admin-status.active{background:#e4f7ef;color:#13845d}.admin-status.unused{background:#fff4d9;color:#98701e}.admin-status.inactive{background:#fce9e9;color:#b64b4b}
.admin-meta{display:grid;gap:6px;margin:12px 0;color:#687991;font-size:11px;overflow-wrap:anywhere}
.admin-delete,.admin-approve{padding:9px 13px;border-radius:10px;border:1px solid #f0caca;background:#fff1f1;color:#b94a4a;font-weight:900;font-size:10px}
.admin-approve{border-color:#bde5d2;background:#e9f8f0;color:#13845d}
.admin-order-actions{display:flex;gap:8px;flex-wrap:wrap}
.admin-issued{margin-top:10px;padding:10px;border-radius:10px;background:#edf7f2;color:#267052;font-size:11px;overflow-wrap:anywhere}
.admin-empty{padding:28px 10px;text-align:center;color:#8a98aa;font-size:12px}
.admin-foot{text-align:center;padding:20px 0 2px;color:#9aa6b7;font-size:9px;letter-spacing:2px;font-weight:900}
.admin-quick-return{position:fixed;right:14px;bottom:calc(18px + env(safe-area-inset-bottom));z-index:9990;border:1px solid rgba(194,148,52,.35);border-radius:999px;padding:12px 16px;background:linear-gradient(110deg,#b9852d,#e8c977);color:#fff;font-weight:1000;font-size:10px;letter-spacing:1px;box-shadow:0 9px 25px rgba(119,91,36,.22)}
@media(max-width:760px){.admin-grid{grid-template-columns:1fr}.admin-shell{border-radius:22px;padding:17px}.admin-screen .wrap{padding:9px}.admin-mark{width:48px;height:48px;font-size:30px}.admin-section{padding:13px}}

/* CR7 PURCHASE EXPERIENCE · responsive, fixed-scale mobile layout */
.purchase-screen{position:relative;isolation:isolate}
.purchase-screen:before{content:"";position:absolute;inset:0;pointer-events:none;z-index:-1;
 background:radial-gradient(ellipse at 12% 12%,rgba(255,219,128,.42),transparent 42%),
 radial-gradient(ellipse at 88% 20%,rgba(103,166,255,.28),transparent 40%),
 radial-gradient(ellipse at 50% 100%,rgba(255,255,255,.78),transparent 58%)}
.purchase-wrap{width:100%;max-width:760px;margin:0 auto;min-height:0;align-items:stretch;justify-content:flex-start;padding:clamp(10px,3vw,24px);overflow-y:auto;overscroll-behavior:contain}
.purchase-card{width:100%;max-width:620px;margin:auto;padding:clamp(17px,4vw,30px);border-radius:28px;
 background:linear-gradient(145deg,rgba(255,255,255,.94),rgba(246,249,255,.91) 48%,rgba(255,248,229,.94));
 border:1px solid rgba(203,164,82,.46);box-shadow:0 24px 70px rgba(34,55,91,.16),0 0 34px rgba(226,187,98,.15),inset 0 1px 0 #fff;
 backdrop-filter:blur(24px) saturate(160%);-webkit-backdrop-filter:blur(24px) saturate(160%);
 animation:purchaseEnter .42s ease both}
@keyframes purchaseEnter{from{opacity:0;transform:translateY(12px) scale(.99)}to{opacity:1;transform:none}}
.purchase-head{display:flex;align-items:center;gap:14px;margin:8px 0 20px}
.purchase-emblem{width:56px;height:56px;flex:0 0 56px;display:grid;place-items:center;border-radius:18px;
 background:linear-gradient(145deg,#fff0bd,#d6aa4d 58%,#8e6727);color:#fff;font-size:27px;font-weight:1000;font-style:italic;
 box-shadow:0 10px 24px rgba(168,123,39,.26),inset 0 1px 0 rgba(255,255,255,.8)}
.purchase-title{font-size:clamp(19px,5vw,27px);font-weight:1000;letter-spacing:1.3px;color:#233958;line-height:1.15}
.purchase-sub{margin-top:5px;font-size:10px;font-weight:900;letter-spacing:1.5px;color:#9b7939}
.purchase-back{display:inline-flex;align-items:center;gap:8px;border:1px solid #dce4ef;border-radius:14px;padding:10px 14px;
 background:linear-gradient(180deg,#fff,#f1f5fb);color:#425875;font-size:11px;font-weight:1000;letter-spacing:.6px;
 box-shadow:0 5px 14px rgba(38,62,98,.08);transition:transform .2s,box-shadow .2s}
.purchase-back:active{transform:scale(.97)}
.purchase-plans{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.purchase-plan{position:relative;min-width:0;padding:18px 15px 15px;border-radius:20px;text-align:left;overflow:hidden;font:inherit;cursor:pointer;
 border:1px solid rgba(191,159,95,.36);background:linear-gradient(145deg,#fff,#f5f8fd);
 box-shadow:0 9px 22px rgba(45,67,100,.075);transition:transform .22s,box-shadow .22s,border-color .22s}
.purchase-plan:before{content:"";position:absolute;inset:0 auto 0 0;width:3px;background:linear-gradient(#e9ce88,#a6c2e9)}
.purchase-plan:after{content:"";position:absolute;width:110px;height:110px;right:-55px;top:-60px;border-radius:50%;background:rgba(238,205,131,.18);filter:blur(2px)}
.purchase-plan:active{transform:scale(.975)}
.purchase-plan:disabled{opacity:.58;cursor:wait;transform:none}
.purchase-plan.featured{background:linear-gradient(145deg,#fff9e9,#edf4ff);border-color:rgba(190,145,53,.72);box-shadow:0 12px 30px rgba(172,132,54,.15),0 0 0 1px rgba(255,255,255,.9) inset}
.plan-duration{display:block;color:#526681;font-size:12px;font-weight:900;letter-spacing:.7px}
.plan-price{display:block;margin:9px 0 12px;color:#203858;font-size:clamp(20px,5vw,26px);font-weight:1000;letter-spacing:-.5px}
.plan-buy{display:flex;align-items:center;justify-content:center;gap:7px;width:100%;padding:11px 8px;border-radius:12px;
 background:linear-gradient(115deg,#263f64,#426b9c 56%,#b68b3d);color:#fff;font-size:10px;font-weight:1000;letter-spacing:1px;
 box-shadow:0 8px 18px rgba(40,65,101,.2),inset 0 1px 0 rgba(255,255,255,.32)}
.purchase-note{margin-top:16px;padding:13px 14px;border-radius:15px;background:rgba(234,241,250,.75);border:1px solid #e1e8f1;color:#718198;font-size:10px;line-height:1.65;text-align:center}
.payment-summary{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:14px 16px;margin:14px 0;border-radius:17px;
 background:linear-gradient(110deg,#243d61,#42658e 62%,#b78c43);color:#fff;box-shadow:0 12px 26px rgba(37,61,96,.2)}
.payment-summary span{font-size:10px;font-weight:900;letter-spacing:1px;color:#f8e9bf}
.payment-summary strong{font-size:clamp(20px,5vw,27px);font-weight:1000;white-space:nowrap}
.payment-details{display:grid;gap:9px;margin:14px 0}
.payment-line{display:flex;align-items:center;justify-content:space-between;gap:9px;min-width:0;padding:12px 13px;border-radius:14px;background:#fff;border:1px solid #e3e9f1}
.payment-line>div{min-width:0}
.payment-label{display:block;margin-bottom:4px;color:#8a98aa;font-size:9px;font-weight:900;letter-spacing:1px}
.payment-value{display:block;color:#263e60;font-size:12px;font-weight:900;overflow-wrap:anywhere}
.payment-copy{flex:0 0 auto;border:1px solid #d9e3f0;border-radius:10px;padding:8px 10px;background:linear-gradient(#fff,#edf3fa);color:#3f5d83;font-size:9px;font-weight:1000}
.payment-qr{display:grid;place-items:center;margin:13px auto;padding:12px;width:min(100%,260px);border-radius:20px;background:#fff;border:1px solid #e4e9f1;box-shadow:0 10px 28px rgba(39,61,94,.09)}
.payment-qr img{display:block;width:100%;max-width:230px;height:auto;object-fit:contain;border-radius:10px}
.payment-instruction{padding:13px 14px;border-radius:15px;background:linear-gradient(145deg,#fff9e9,#f0f5fc);border:1px solid #ead9b0;color:#6d624b;font-size:10px;line-height:1.7}
.payment-timer{margin:12px 0;text-align:center;color:#9b742e;font-size:12px;font-weight:1000;letter-spacing:.5px}
.purchase-primary{width:100%;padding:15px 16px;border:0;border-radius:15px;background:linear-gradient(110deg,#20395d,#416a9d 55%,#bd9349);
 color:#fff;font-size:12px;font-weight:1000;letter-spacing:1.3px;box-shadow:0 12px 26px rgba(38,63,99,.24),inset 0 1px 0 rgba(255,255,255,.3);transition:transform .2s,filter .2s}
.purchase-primary:active{transform:scale(.98);filter:brightness(1.08)}
.purchase-primary:disabled{opacity:.48;box-shadow:none}
.purchase-alt{width:100%;margin-top:9px;padding:12px;border:1px solid #dce4ef;border-radius:14px;background:#fff;color:#506681;font-size:10px;font-weight:1000;letter-spacing:.8px}
#adminSecretLogo{cursor:pointer;touch-action:manipulation}
@media(max-width:480px){
 .purchase-wrap{padding:9px;padding-bottom:calc(12px + env(safe-area-inset-bottom))}
 .purchase-card{padding:16px 13px;border-radius:23px}
 .purchase-head{gap:11px;margin:8px 0 16px}
 .purchase-emblem{width:48px;height:48px;flex-basis:48px;border-radius:15px;font-size:23px}
 .purchase-plans{gap:9px}
 .purchase-plan{padding:15px 11px 12px;border-radius:17px}
 .plan-price{font-size:21px}
 .payment-line{padding:11px 10px}
}
@media(prefers-reduced-motion:reduce){.purchase-card{animation:none!important}.purchase-plan,.purchase-primary{transition:none!important}}

/* ═══ CR7 DARK FANTASY · LUMINOUS CHAMPIONSHIP UI ═══ */
:root{--bg-1:#050812;--bg-2:#091426;--bg-3:#101c31;--pink-1:#f4c65e;--pink-2:#dcae42;--pink-3:#fff0b0;--rose:#f0c45b;--rose-deep:#a97822;--text:#f4f7ff;--text-dim:#b9c7dc;--muted:#8293ad;--mint:#52e5b5;--glass-border:rgba(242,198,94,.34)}
html,body{background:#050812!important;color:#f4f7ff!important}body{background:radial-gradient(ellipse at 50% -12%,#203a5c 0%,#0b172b 38%,#050812 76%)!important}
.bg-layer{background:radial-gradient(circle at 12% 16%,rgba(35,126,194,.25),transparent 30%),radial-gradient(circle at 88% 62%,rgba(199,147,43,.20),transparent 34%),radial-gradient(circle at 50% 100%,rgba(38,70,122,.20),transparent 42%)!important}
.aurora{opacity:.55!important;background:linear-gradient(120deg,transparent,rgba(65,174,255,.13),transparent,rgba(255,211,111,.12),transparent)!important}
.card,.glass{background:linear-gradient(145deg,rgba(17,29,49,.97),rgba(6,12,24,.97))!important;border:1px solid rgba(232,190,87,.28)!important;box-shadow:0 22px 65px rgba(0,0,0,.55),0 0 34px rgba(45,139,211,.10),inset 0 1px rgba(255,255,255,.08)!important;color:#f5f7fc!important}
.brand{background:linear-gradient(100deg,#fff0b0,#e9bd50,#fff9d9,#b9872c)!important;background-size:220% 100%!important;-webkit-background-clip:text!important;background-clip:text!important;filter:drop-shadow(0 0 16px rgba(239,194,83,.30))!important}
.brand-sub{color:#a9bdd8!important}.logo,.hlogo{border:2px solid #f0cb69!important;box-shadow:0 0 0 4px rgba(237,194,82,.15),0 0 30px rgba(61,161,232,.28)!important}
.field input,.adminSelect{background:rgba(3,9,19,.92)!important;color:#f7faff!important;border:1px solid rgba(109,178,231,.38)!important;box-shadow:inset 0 2px 10px rgba(0,0,0,.3)!important}
.field input::placeholder{color:#7386a2!important}.field input:focus{border-color:#f1cb68!important;box-shadow:0 0 0 3px rgba(241,203,104,.14),0 0 22px rgba(58,158,224,.14)!important}
.field label,.lbl{color:#c2d1e7!important}.btn{background:linear-gradient(110deg,#a87922,#f0c65d 42%,#fff0b1 58%,#b17b20)!important;color:#111a2a!important;box-shadow:0 10px 30px rgba(226,177,65,.24),0 0 22px rgba(229,188,85,.13)!important;border:1px solid rgba(255,244,197,.68)!important}
.btn-soft,.back-btn{background:linear-gradient(145deg,#14243a,#0a1425)!important;color:#dceaff!important;border:1px solid rgba(113,177,222,.32)!important}
.stat,.hint,.act{background:rgba(9,20,36,.88)!important;border:1px solid rgba(100,158,207,.24)!important;color:#d5e1f2!important;box-shadow:0 8px 24px rgba(0,0,0,.22)!important}
.stat .val,.bal-val,.name,.title{color:#ffdc83!important}.h-row{background:rgba(9,20,36,.92)!important;border-color:rgba(108,161,207,.2)!important}.h-mid .r1{color:#f4f7ff!important}.h-mid .r2{color:#a8bbd4!important}
.nav{background:rgba(6,15,29,.95)!important;border-color:rgba(111,170,219,.25)!important}.nav-btn{background:#101e32!important;color:#aabbd2!important;border-color:rgba(112,170,216,.24)!important}.nav-btn.on{background:linear-gradient(120deg,#c28d2e,#f2d17b)!important;color:#10192a!important;box-shadow:0 0 22px rgba(232,188,78,.24)!important}
.screen:before{opacity:.35!important;background:repeating-linear-gradient(115deg,transparent 0 86px,rgba(112,190,255,.055) 87px 88px)!important}#particles{opacity:.7!important}.petal{background:radial-gradient(ellipse at 30% 30%,#fffbdc,#e9bd50 60%,#986b1e 90%)!important;filter:drop-shadow(0 0 9px rgba(239,194,83,.72))!important}
.toast{background:rgba(9,20,36,.97)!important;color:#f3f7ff!important;border-color:rgba(232,190,87,.4)!important}.msg{background:rgba(8,19,35,.92)!important;color:#dce8f8!important}
.admin-screen .wrap{width:min(1120px,100%);padding:18px}.admin-shell{background:linear-gradient(145deg,#101f35,#07111f)!important;border:1px solid rgba(232,190,87,.34)!important;box-shadow:0 26px 80px rgba(0,0,0,.55),0 0 36px rgba(55,143,206,.12)!important;color:#edf4ff!important}.admin-shell:before{background:linear-gradient(90deg,#92661c,#f3d27a,#55b9ee,#c18b2b)!important}.admin-top{border-color:rgba(143,181,216,.2)!important}.admin-kicker,.admin-section-title{color:#f0ca6d!important}.admin-mark{background:linear-gradient(145deg,#fff0b3,#c18d2d)!important;color:#152039!important}.admin-section{background:rgba(6,16,30,.72)!important;border-color:rgba(111,168,213,.23)!important}.admin-item{background:linear-gradient(145deg,#13243a,#0a1526)!important;border-color:rgba(112,170,216,.22)!important}.admin-item-head>b{color:#f2f6ff!important}.admin-meta{color:#b4c4d9!important}.admin-status{background:#1b2c43!important;color:#c9d7e9!important}.admin-empty,.admin-foot{color:#91a4be!important}.admin-create{background:#0d1b2e!important;border-color:rgba(231,190,89,.3)!important}.admin-create-lock{background:#282113!important;color:#f0d48b!important;border-color:#9a762f!important}
/* Payment and purchase pages share the same cinematic dark palette. */
.purchase-screen:before{background:radial-gradient(ellipse at 12% 12%,rgba(237,193,81,.19),transparent 42%),radial-gradient(ellipse at 88% 20%,rgba(65,166,236,.20),transparent 40%),radial-gradient(ellipse at 50% 100%,rgba(23,51,86,.65),transparent 58%)!important}
.purchase-card{background:linear-gradient(145deg,rgba(18,33,54,.98),rgba(6,14,27,.98) 58%,rgba(20,27,39,.98))!important;border:1px solid rgba(232,190,87,.38)!important;box-shadow:0 24px 70px rgba(0,0,0,.58),0 0 38px rgba(54,157,220,.13),inset 0 1px rgba(255,255,255,.08)!important;color:#eff5ff!important}
.purchase-title{color:#fff0b3!important;text-shadow:0 0 20px rgba(235,193,83,.18)!important}.purchase-sub{color:#9fc8e8!important}.purchase-back{background:#12243a!important;color:#dceaff!important;border-color:rgba(111,178,224,.3)!important}
.purchase-plan{background:linear-gradient(145deg,#142941,#0a1729)!important;border-color:rgba(116,177,222,.28)!important;box-shadow:0 10px 25px rgba(0,0,0,.3)!important}.purchase-plan.featured{background:linear-gradient(145deg,#28344a,#14243a)!important;border-color:rgba(239,198,99,.65)!important;box-shadow:0 0 25px rgba(222,177,65,.12)!important}.plan-duration{color:#d2deef!important}.plan-price{color:#ffe49a!important}.purchase-note{background:rgba(10,24,42,.85)!important;border-color:rgba(112,172,215,.22)!important;color:#afc1d9!important}
.payment-summary{background:linear-gradient(110deg,#142b48,#234b70 62%,#8d6829)!important}.payment-line{background:#0c1b2e!important;border-color:rgba(113,170,215,.22)!important}.payment-label{color:#9eb2cb!important}.payment-value{color:#f4f7ff!important}.payment-copy{background:#172a42!important;color:#ffe49a!important;border-color:rgba(233,193,91,.32)!important}.payment-qr{background:#fff!important;border:2px solid #f0cc6c!important;box-shadow:0 0 28px rgba(237,194,84,.17)!important}.payment-instruction{background:linear-gradient(145deg,#172b42,#101d30)!important;border-color:rgba(231,190,88,.28)!important;color:#d2deed!important}.payment-timer{color:#ffe08a!important;text-shadow:0 0 14px rgba(240,199,94,.22)!important}.purchase-primary{background:linear-gradient(110deg,#a87922,#edc45b 48%,#fff0b0 60%,#a87922)!important;color:#111a2a!important;box-shadow:0 12px 28px rgba(222,177,65,.22),0 0 22px rgba(230,186,80,.13)!important}.purchase-alt{background:#102139!important;color:#d8e8fa!important;border-color:rgba(112,176,223,.28)!important}
@media(max-width:760px){.admin-screen .wrap{padding:9px}.admin-shell{border-radius:22px;padding:15px}.admin-section{padding:13px}}


/* CR7 live intelligence dashboard */
.analysis-card{margin:12px 0 18px;padding:16px;border-radius:20px;border:1px solid rgba(93,174,232,.28)!important;background:linear-gradient(145deg,rgba(15,31,51,.97),rgba(6,14,27,.98))!important;box-shadow:0 15px 38px rgba(0,0,0,.34),0 0 24px rgba(52,151,216,.09)!important}
.analysis-head{display:flex;justify-content:space-between;align-items:center;gap:10px;padding-bottom:12px;border-bottom:1px solid rgba(142,184,220,.16)}.analysis-head>div{display:grid;gap:5px}.analysis-head small,.analysis-ranking>small{font-size:9px;letter-spacing:1.7px;color:#83bde5;font-weight:1000}.analysis-head b{font-size:12px;letter-spacing:.8px;color:#fff0b2}.analysis-live{font-size:9px;color:#66e8bd;font-weight:1000;letter-spacing:1px}
.analysis-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:7px;margin:13px 0}.analysis-grid>div{padding:10px 8px;border-radius:12px;background:rgba(94,154,203,.09);border:1px solid rgba(113,174,218,.15);min-width:0}.analysis-grid small{display:block;font-size:8px;line-height:1.35;color:#9eb2ca;min-height:22px}.analysis-grid b{display:block;margin-top:5px;color:#ffdf8a;font-size:15px;overflow-wrap:anywhere}
.analysis-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:7px}.analysis-metrics>div{display:flex;flex-direction:column;gap:5px;padding:9px;border-radius:11px;background:rgba(4,12,23,.55)}.analysis-metrics span,.analysis-compare span{font-size:9px;color:#9db0c8}.analysis-metrics b,.analysis-compare b{font-size:12px;color:#e9f4ff}.analysis-compare{display:grid;grid-template-columns:1fr auto;align-items:center;gap:7px 12px;margin:13px 0;padding:11px;border-radius:13px;background:rgba(3,10,20,.45)}.analysis-compare>div:nth-child(1),.analysis-compare>div:nth-child(3){display:flex;justify-content:space-between;gap:10px}.analysis-track{height:5px;border-radius:10px;background:#23364d;overflow:hidden;grid-column:1/-1}.analysis-track i{display:block;height:100%;border-radius:10px;background:linear-gradient(90deg,#299be5,#f2ce73);box-shadow:0 0 12px rgba(70,174,232,.4)}.analysis-track.muted i{background:linear-gradient(90deg,#647d9b,#c2a45b)}.analysis-ranking{padding:10px;border-radius:13px;background:rgba(8,19,34,.7);border:1px solid rgba(110,169,212,.16)}.analysis-leader{display:flex;justify-content:space-between;gap:10px;padding:7px 0;border-bottom:1px solid rgba(143,179,211,.1);font-size:9px;color:#b8cbe1}.analysis-leader:last-child{border-bottom:0}.analysis-leader b{color:#ffe39a}.analysis-muted{padding:9px 0;color:#8fa5c0;font-size:10px}.analysis-foot{margin-top:10px;color:#849ab5;font-size:9px;line-height:1.55}
@media(max-width:420px){.analysis-card{padding:12px}.analysis-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.analysis-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.analysis-head b{font-size:10px}}


/* DARK FANTASY · celestial citadel atmosphere (GPU-light, no external assets) */
:root{--df-night:#030612;--df-blue:#1738c7;--df-cyan:#62d7ff;--df-violet:#7448ff;--df-gold:#ffd77a}
html,body{background:#02040d!important;color:#edf4ff!important}
body:before{content:"";position:fixed;inset:0;z-index:-3;pointer-events:none;background:radial-gradient(ellipse at 50% 24%,rgba(26,57,197,.28),transparent 42%),radial-gradient(ellipse at 10% 76%,rgba(92,41,185,.2),transparent 38%),radial-gradient(ellipse at 92% 12%,rgba(0,148,255,.2),transparent 35%),linear-gradient(180deg,#02040d 0%,#070b22 46%,#030611 100%)}
/* User-provided fantasy scene art, embedded for single-file deployment */
.bg-layer{background-image:linear-gradient(180deg,rgba(2,5,20,.48),rgba(2,5,20,.70)),url("data:image/jpeg;base64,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"),url("data:image/jpeg;base64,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")!important;background-position:center,center top,center bottom!important;background-size:cover,100% 62%,100% 48%!important;background-repeat:no-repeat!important;opacity:.46!important;filter:saturate(1.28) contrast(1.08)!important}
body:after{content:"✦     ·        ✧       ·   ✦          ·       ✧      ·      ✦";position:fixed;inset:0;z-index:-2;pointer-events:none;white-space:pre-wrap;word-spacing:20px;line-height:4.2;font-size:15px;color:rgba(174,198,255,.32);text-shadow:0 0 9px #447dff,0 0 22px #5a3cff;animation:df-stars 18s linear infinite}
@keyframes df-stars{0%{transform:translateY(0);opacity:.45}50%{opacity:.9}100%{transform:translateY(-35px);opacity:.45}}
.bg-layer{background:radial-gradient(ellipse at 50% 72%,rgba(23,48,156,.25),transparent 45%),radial-gradient(ellipse at 15% 15%,rgba(75,43,177,.19),transparent 35%),radial-gradient(ellipse at 85% 35%,rgba(0,130,255,.18),transparent 35%)!important;opacity:1!important}
.aurora{opacity:.42!important;filter:blur(28px);background:linear-gradient(115deg,transparent 8%,rgba(41,91,255,.22) 28%,transparent 48%,rgba(119,65,255,.18) 70%,transparent 92%)!important;animation:df-aurora 20s ease-in-out infinite alternate}
@keyframes df-aurora{from{transform:translate3d(-2%,0,0) scale(1)}to{transform:translate3d(2%,1%,0) scale(1.04)}}
.screen{background:transparent!important}.header.glass,.bal-card,.res-card,.bet-card,.analysis-card,.prog{backdrop-filter:blur(18px) saturate(145%)!important;background:linear-gradient(145deg,rgba(10,19,55,.88),rgba(5,8,25,.94) 55%,rgba(20,13,56,.88))!important;border:1px solid rgba(111,151,255,.35)!important;box-shadow:0 18px 52px rgba(0,0,0,.5),0 0 25px rgba(45,93,255,.18),inset 0 1px rgba(210,225,255,.12)!important}
.header{border-color:rgba(134,169,255,.48)!important}.hbrand h1,.brand{color:#f1eaff!important;text-shadow:0 0 10px rgba(109,117,255,.8),0 0 28px rgba(60,111,255,.5)!important;letter-spacing:1.6px}
.hbrand small,.bal-lbl,.res-lbl,.bet-lbl{color:#9fbaff!important;letter-spacing:1.7px}.bal-val{color:#eaf6ff!important;text-shadow:0 0 12px #258cff,0 0 26px rgba(57,126,255,.8)!important}.res-val.tai{color:#71e4ff!important;text-shadow:0 0 16px rgba(37,180,255,.9),0 0 35px rgba(37,90,255,.65)!important}.res-val.xiu{color:#d19bff!important;text-shadow:0 0 16px rgba(156,80,255,.9),0 0 35px rgba(104,45,255,.65)!important}
.res-sess{color:#ffe3a1!important;text-shadow:0 0 14px rgba(255,202,104,.42)}.analysis-card{border-color:rgba(129,111,255,.42)!important;box-shadow:0 18px 60px rgba(0,0,0,.5),0 0 28px rgba(94,65,255,.18)!important}.analysis-head b{color:#f5eaff!important;text-shadow:0 0 13px rgba(137,101,255,.55)}.analysis-head small{color:#82caff!important}.analysis-grid>div,.analysis-metrics>div,.analysis-ranking{background:linear-gradient(145deg,rgba(19,31,83,.62),rgba(7,13,39,.8))!important;border-color:rgba(108,140,255,.22)!important}.analysis-grid b,.analysis-leader b{color:#ffe4a1!important;text-shadow:0 0 9px rgba(255,203,111,.28)}.analysis-track{background:#18275d!important}.analysis-track i{background:linear-gradient(90deg,#23c5ff,#745cff,#f6ce75)!important;box-shadow:0 0 13px rgba(73,139,255,.65)}
.nav{background:rgba(3,7,24,.94)!important;border-color:rgba(105,135,255,.35)!important;box-shadow:0 -8px 35px rgba(0,0,0,.3),0 0 20px rgba(53,86,255,.13)!important}.nav-btn{background:rgba(15,24,65,.9)!important;color:#a9baff!important;border-color:rgba(110,139,255,.25)!important}.nav-btn.on{background:linear-gradient(115deg,#234bd4,#6347e8 60%,#9a63ed)!important;color:white!important;box-shadow:0 0 22px rgba(83,100,255,.52)!important}
.btn,.purchase-primary{background:linear-gradient(110deg,#2549d5,#7653ec 52%,#b17bff)!important;color:#fff!important;border:1px solid rgba(205,197,255,.55)!important;box-shadow:0 9px 28px rgba(74,77,255,.34),0 0 20px rgba(93,114,255,.22)!important}.btn-soft,.back-btn,.purchase-alt{background:linear-gradient(145deg,#111d55,#080f2d)!important;color:#dce7ff!important;border:1px solid rgba(113,146,255,.35)!important}
.pulse-dot{box-shadow:0 0 12px #4effd2,0 0 24px rgba(78,255,210,.55)!important}.hlogo,.logo{box-shadow:0 0 0 3px rgba(107,127,255,.2),0 0 26px rgba(72,111,255,.5)!important;border-color:#b5c6ff!important}
.purchase-screen:before{background:radial-gradient(ellipse at 18% 12%,rgba(68,80,255,.28),transparent 42%),radial-gradient(ellipse at 82% 22%,rgba(125,54,255,.24),transparent 40%),radial-gradient(ellipse at 50% 100%,rgba(11,42,123,.55),transparent 58%)!important}.purchase-card{background:linear-gradient(145deg,rgba(10,18,55,.98),rgba(4,8,27,.98) 58%,rgba(25,12,57,.98))!important;border-color:rgba(129,142,255,.42)!important}.purchase-title{color:#f3eaff!important;text-shadow:0 0 18px rgba(117,113,255,.5)!important}.purchase-plan{background:linear-gradient(145deg,#111e59,#080f2e)!important;border-color:rgba(119,144,255,.32)!important}.purchase-plan.featured{border-color:rgba(255,216,137,.62)!important;box-shadow:0 0 26px rgba(111,94,255,.22)!important}.plan-price{color:#ffe5a7!important}.payment-summary{background:linear-gradient(110deg,#172d83,#4934a4 62%,#7d4cbd)!important}.payment-line{background:#0a1237!important;border-color:rgba(121,148,255,.25)!important}.payment-value{color:#f3f6ff!important}.payment-instruction{background:linear-gradient(145deg,#101c4b,#080f2b)!important;border-color:rgba(121,148,255,.3)!important;color:#d6e2ff!important}.payment-timer{color:#ffe29b!important;text-shadow:0 0 13px rgba(255,213,126,.3)!important}
@media(prefers-reduced-motion:reduce){body:after,.aurora{animation:none!important}}


/* LC79 PREMIUM UI OVERRIDE */
:root{
  --lc79-black:#07090d;
  --lc79-black2:#0d1118;
  --lc79-gold:#d8b15a;
  --lc79-gold2:#f2d48b;
  --lc79-line:rgba(216,177,90,.30);
}
.purchase-screen{
  background:
    radial-gradient(circle at 12% 8%,rgba(216,177,90,.16),transparent 30%),
    radial-gradient(circle at 88% 18%,rgba(255,226,145,.10),transparent 28%),
    linear-gradient(145deg,#040507,#0b0f16 55%,#05070b)!important;
}
.purchase-card{
  background:linear-gradient(145deg,rgba(15,18,24,.98),rgba(6,8,12,.99))!important;
  border:1px solid var(--lc79-line)!important;
  box-shadow:0 24px 70px rgba(0,0,0,.55),inset 0 1px 0 rgba(255,255,255,.04)!important;
  border-radius:24px!important;
}
.purchase-head{border-bottom:1px solid rgba(216,177,90,.16)!important}
.purchase-title{
  color:#f6e7bc!important;
  letter-spacing:.08em!important;
  text-shadow:0 0 22px rgba(216,177,90,.22)!important;
}
.purchase-sub{color:#a99b7d!important}
.purchase-emblem{
  background:linear-gradient(145deg,#f2d48b,#b88932)!important;
  color:#17120a!important;
  box-shadow:0 0 28px rgba(216,177,90,.22)!important;
}
.purchase-plan{
  background:linear-gradient(145deg,#11151d,#080a0e)!important;
  border:1px solid rgba(216,177,90,.20)!important;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.03)!important;
  transition:transform .2s ease,box-shadow .2s ease,border-color .2s ease!important;
}
.purchase-plan:hover{
  transform:translateY(-2px)!important;
  border-color:rgba(242,212,139,.58)!important;
  box-shadow:0 12px 34px rgba(0,0,0,.35),0 0 20px rgba(216,177,90,.10)!important;
}
.purchase-plan.featured{
  border-color:rgba(242,212,139,.72)!important;
  box-shadow:0 0 28px rgba(216,177,90,.13)!important;
}
.plan-duration{color:#e9dcc0!important}
.plan-price{color:#f2d48b!important}
.plan-buy{color:#9f9277!important}
.purchase-note{
  background:rgba(216,177,90,.045)!important;
  border-color:rgba(216,177,90,.14)!important;
  color:#aaa18f!important;
}
.payment-summary{
  background:linear-gradient(120deg,#19150d,#3a2b12 55%,#151109)!important;
  border:1px solid rgba(216,177,90,.28)!important;
  box-shadow:0 12px 34px rgba(0,0,0,.28)!important;
}
.payment-summary strong{color:#f2d48b!important}
.payment-line{
  background:linear-gradient(145deg,#11151b,#090b10)!important;
  border-color:rgba(216,177,90,.18)!important;
}
.payment-value{color:#f3eee2!important}
.payment-copy{
  border-color:rgba(216,177,90,.28)!important;
  color:#e4c879!important;
  background:rgba(216,177,90,.06)!important;
}
.payment-qr{
  background:#fff!important;
  border:6px solid #d8b15a!important;
  box-shadow:0 18px 45px rgba(0,0,0,.35)!important;
}
.payment-instruction{
  background:linear-gradient(145deg,#11151b,#090b10)!important;
  border-color:rgba(216,177,90,.18)!important;
  color:#c9c0ae!important;
}
.payment-timer{
  color:#f2d48b!important;
  text-shadow:0 0 16px rgba(216,177,90,.20)!important;
}
.purchase-primary{
  background:linear-gradient(135deg,#f2d48b,#b88932)!important;
  color:#17120a!important;
  box-shadow:0 12px 30px rgba(216,177,90,.18)!important;
}
.purchase-alt{
  border-color:rgba(216,177,90,.25)!important;
  color:#dbc88f!important;
  background:rgba(216,177,90,.04)!important;
}


/* LC79 modern premium refresh */
.license-mini{display:flex;align-items:center;gap:10px;margin:10px 0;padding:10px 12px;border:1px solid rgba(201,164,78,.32)!important;background:linear-gradient(135deg,rgba(20,20,24,.96),rgba(39,31,18,.92))!important;border-radius:14px}
.license-mini>div:first-child{flex:1;min-width:0}.license-mini small{display:block;color:#bda86a;font-size:9px;letter-spacing:1px}.license-mini b{display:block;color:#fff;font-size:11px;margin-top:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.license-remain{color:#f2d17a;font-size:10px;font-weight:900;white-space:nowrap}.mini-buy{border:1px solid #caa85d;background:rgba(202,168,93,.12);color:#f3d47e;border-radius:9px;padding:7px 9px;font-size:9px;font-weight:900}

.deep-wrap{display:grid;gap:12px;padding-bottom:92px}
.deep-hero{padding:18px;border:1px solid rgba(212,170,74,.24);background:linear-gradient(145deg,rgba(255,255,255,.07),rgba(212,170,74,.035))}
.deep-hero small,.deep-card small{letter-spacing:.12em;color:#b99a5b;font-weight:800;font-size:9px}
.deep-hero h2{margin:6px 0 4px;font-size:22px;letter-spacing:.03em}
.deep-hero p{margin:0;color:#a9a9b2;font-size:11px;line-height:1.55}
.deep-badge{display:inline-block;margin-top:10px;padding:6px 9px;border-radius:999px;border:1px solid rgba(212,170,74,.35);font-size:9px;font-weight:900;color:#e5c77b}
.deep-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.deep-card{padding:14px}
.deep-card b{display:block;margin-top:6px;font-size:20px}
.deep-card span{display:block;margin-top:4px;color:#8e8e98;font-size:10px}
.deep-card.wide{min-width:0}
.deep-title{display:flex;justify-content:space-between;gap:10px;align-items:center;margin-bottom:12px}
.deep-title b{font-size:11px;margin:0}
.deep-title span{font-size:9px;color:#8d8d96}
.deep-window-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:7px}
.deep-stat{padding:9px;border-radius:12px;background:rgba(255,255,255,.035);border:1px solid rgba(255,255,255,.06)}
.deep-stat small{font-size:8px}
.deep-stat b{font-size:11px;margin-top:5px}
.deep-stat span{font-size:9px}
.deep-seq{display:flex;gap:5px;flex-wrap:wrap}
.deep-seq i{font-style:normal;width:26px;height:26px;border-radius:8px;display:grid;place-items:center;font-size:10px;font-weight:900;background:rgba(255,255,255,.06)}
.deep-seq i.t{border:1px solid rgba(86,190,126,.28)}
.deep-seq i.x{border:1px solid rgba(106,145,220,.28)}
.deep-check{display:flex;justify-content:space-between;padding:10px 0;border-bottom:1px solid rgba(255,255,255,.06);font-size:11px}
.deep-check b{font-size:11px}
.deep-note{margin-top:10px;padding:10px;border-radius:12px;background:rgba(212,170,74,.06);color:#aaa4a0;font-size:10px;line-height:1.5}
@media(max-width:420px){.deep-window-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.deep-hero h2{font-size:19px}}


/* LC79 MODERN RESULT + HISTORY UI */
.result-hero{padding:18px;border-radius:24px;position:relative;overflow:hidden;background:linear-gradient(145deg,rgba(255,255,255,.08),rgba(255,255,255,.025));border:1px solid rgba(255,255,255,.10);box-shadow:0 18px 50px rgba(0,0,0,.24)}
.result-topline,.result-mainline,.result-stats,.bet-card-head,.bet-metrics,.out-head,.history-head,.history-result,.history-meta{display:flex;align-items:center}
.result-topline{justify-content:space-between;gap:10px}.live-pill,.session-pill,.safe-chip{font-size:10px;font-weight:800;letter-spacing:.08em;padding:7px 10px;border-radius:999px;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.09)}.live-pill{color:#d7b56d}.session-pill{color:#aaa}
.result-mainline{justify-content:space-between;padding:20px 0 14px}.result-kicker,.bet-lbl,.history-headbar .eyebrow{font-size:10px;letter-spacing:.16em;color:#888;font-weight:800}.result-mainline .res-val{font-size:40px;line-height:1;font-weight:900;margin-top:7px}.result-orb{width:72px;height:72px;border-radius:22px;display:grid;place-items:center;font-size:14px;font-weight:900;border:1px solid rgba(255,255,255,.10);background:rgba(255,255,255,.045)}.result-orb.tai{box-shadow:0 0 35px rgba(87,160,255,.12)}.result-orb.xiu{box-shadow:0 0 35px rgba(255,90,110,.12)}
.result-stats{gap:8px}.result-stats>div,.bet-metrics>div{flex:1;padding:10px 11px;border-radius:16px;background:rgba(0,0,0,.16);border:1px solid rgba(255,255,255,.06)}.result-stats small,.bet-metrics small,.out-grid small,.history-meta{display:block;font-size:9px;color:#777;letter-spacing:.07em}.result-stats b{display:block;margin-top:4px;font-size:12px;color:#eee}
.out-placeholder{padding:14px;text-align:center;color:#777;font-size:11px}.out-modern.observe{border-color:rgba(93,177,210,.32);background:rgba(20,53,76,.28)}.out-modern{margin-top:13px;padding:13px;border-radius:18px;background:rgba(0,0,0,.18);border:1px solid rgba(255,255,255,.07)}.out-head{justify-content:space-between}.out-status{font-size:11px;font-weight:900;letter-spacing:.1em}.out-session{font-size:10px;color:#777}.dice-row{display:flex;gap:8px;margin:12px 0}.dice{width:38px;height:38px;display:grid;place-items:center;border-radius:11px;background:rgba(255,255,255,.06);font-weight:900}.out-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:7px}.out-grid>div{padding:8px;border-radius:12px;background:rgba(255,255,255,.035)}.out-grid b{display:block;margin-top:3px;font-size:11px}.out-time{font-size:9px;color:#666;margin-top:9px}
.modern-bet{padding:15px 17px;border-radius:22px}.bet-card-head{justify-content:space-between;gap:10px}.bet-note{font-size:10px;color:#777;margin-top:4px}.safe-chip{color:#b8a070}.bet-metrics{gap:8px;margin-top:12px}.bet-metrics strong{display:block;font-size:12px;margin-top:4px;color:#eee}
.history-screen .h-scroll{padding:14px 14px 90px}.history-headbar{margin:14px 14px 8px;padding:18px;border-radius:22px;display:flex;justify-content:space-between;align-items:center}.history-headbar h2{margin:5px 0 2px;font-size:22px}.history-headbar p{margin:0;color:#777;font-size:10px}.history-count{min-width:64px;height:64px;border-radius:19px;display:grid;place-items:center;background:rgba(255,255,255,.05);font-size:22px;font-weight:900}.history-count small{font-size:8px;color:#777;margin-top:-16px;letter-spacing:.1em}.history-summary{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;padding:0 14px 10px}.history-summary>div{padding:11px;border-radius:17px;background:rgba(255,255,255,.035);border:1px solid rgba(255,255,255,.06)}.history-summary small{display:block;color:#777;font-size:8px;letter-spacing:.06em}.history-summary b{display:block;margin-top:5px;font-size:13px}.history-list{display:grid;gap:9px}.history-card{display:grid;grid-template-columns:28px 1fr auto;gap:10px;padding:12px;border-radius:19px;background:rgba(255,255,255,.035);border:1px solid rgba(255,255,255,.065);transition:transform .2s,background .2s}.history-card:hover{transform:translateY(-1px);background:rgba(255,255,255,.05)}.history-index{font-size:9px;color:#555;padding-top:3px}.history-head{justify-content:space-between;gap:8px}.history-head b{font-size:11px}.history-head span{font-size:9px;color:#666}.history-result{gap:7px;margin:9px 0}.tag{padding:4px 7px;border-radius:7px;font-size:9px;font-weight:900}.tag.pred{background:rgba(120,150,255,.10);color:#9db0ff}.tag.real{background:rgba(255,255,255,.07);color:#ddd}.arrow{color:#555}.dice-mini{font-size:9px;color:#777}.history-meta{display:flex;gap:10px}.history-delta{text-align:right;display:flex;flex-direction:column;align-items:flex-end;justify-content:center;min-width:70px}.history-delta strong{font-size:11px}.delta-icon{width:24px;height:24px;display:grid;place-items:center;border-radius:8px;background:rgba(255,255,255,.06);font-weight:900;margin-bottom:4px}.history-card.win .history-delta{color:#8ed6a5}.history-card.lose .history-delta{color:#e98b95}.history-card.jp .history-delta{color:#d7b56d}.history-card .history-status{font-weight:900}.history-card.win .history-status{color:#63e6a6}.history-card.lose .history-status{color:#ff8792}.empty-modern{margin:35px 5px;padding:35px 20px;text-align:center;border:1px dashed rgba(255,255,255,.10);border-radius:24px}.empty-icon{font-size:30px;color:#555}.empty-modern .title{font-weight:900;margin-top:10px}.empty-modern .sub{font-size:10px;color:#777;margin-top:5px}
@media(max-width:520px){.out-grid{grid-template-columns:repeat(2,1fr)}.history-card{grid-template-columns:22px 1fr}.history-delta{grid-column:2;flex-direction:row;gap:7px;justify-content:flex-start;align-items:center}.delta-icon{margin:0}.history-summary{grid-template-columns:1fr 1fr}.history-summary>div:last-child{grid-column:1/-1}.result-mainline .res-val{font-size:34px}}

/* History: exact Vietnam time + net profit/loss card */
.history-summary .pl-card{display:flex;flex-direction:column;gap:5px;min-height:86px}
.history-summary .pl-card b{font-size:24px;letter-spacing:.2px}
.history-summary .pl-card em{font-size:10px;opacity:.58;font-style:normal;font-weight:600}
.history-summary .pl-card.profit b{color:#63e6a6}
.history-summary .pl-card.loss b{color:#ff8792}
.history-summary .pl-card.neutral b{color:#d9def8}

/* Refined readable theme: softer contrast, calmer surfaces, clearer signal hierarchy */
.result-hero{background:linear-gradient(155deg,rgba(21,34,65,.94),rgba(9,16,35,.96));border:1px solid rgba(147,170,255,.20);box-shadow:0 14px 36px rgba(0,0,0,.22)}
.bal-card,.modern-bet,.history-headbar,.out-modern{backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px)}
.result-kicker,.bet-lbl,.history-headbar .eyebrow{color:#aab7d4}
.result-stats>div,.bet-metrics>div,.out-grid>div{background:rgba(255,255,255,.045);border-color:rgba(173,190,235,.10)}
.conf-badge{display:inline-flex;align-items:center;gap:7px;margin:3px 0 12px;padding:9px 13px;border-radius:999px;background:rgba(73,164,145,.13);border:1px solid rgba(107,211,184,.34);color:#8ce0c2;font-size:11px;font-weight:850;letter-spacing:.045em}
.signal-note{margin:-2px 0 12px;color:#8e9ab5;font-size:9px;line-height:1.45}
.out-status{letter-spacing:.08em}
.out-modern.win{border-color:rgba(90,218,164,.28);background:linear-gradient(145deg,rgba(29,112,82,.16),rgba(0,0,0,.17))}
.out-modern.lose{border-color:rgba(255,117,133,.24);background:linear-gradient(145deg,rgba(130,48,66,.13),rgba(0,0,0,.17))}
.history-card.win{border-color:rgba(90,218,164,.22)}
.history-card.lose{border-color:rgba(255,117,133,.20)}
.live-pill{color:#e4c987;background:rgba(226,195,125,.09)}
.session-pill{color:#c3cbe0}
@media(max-width:520px){.result-hero{padding:16px}.result-mainline .res-val{font-size:36px}.conf-badge{font-size:10px}.signal-note{font-size:9px}}


/* Compact bottom navigation for smaller mobile controls */
.nav{padding:8px 12px calc(9px + env(safe-area-inset-bottom))!important;gap:7px!important;min-height:0!important}
.nav-btn{flex:1 1 0!important;min-width:0!important;max-width:150px!important;padding:9px 7px!important;min-height:48px!important;border-radius:13px!important;font-size:10px!important;line-height:1.15!important;letter-spacing:.55px!important;font-weight:850!important;box-shadow:0 3px 12px rgba(0,0,0,.18)!important}
.nav-btn.on{box-shadow:0 4px 14px rgba(83,100,255,.28)!important}
@media(max-width:520px){.nav{padding-left:10px!important;padding-right:10px!important;gap:6px!important}.nav-btn{padding:8px 5px!important;min-height:44px!important;font-size:9px!important;border-radius:11px!important;letter-spacing:.35px!important}}


/* LC79 polished history + explicit two-sided model analysis */
.history-headbar{background:linear-gradient(135deg,rgba(18,30,61,.96),rgba(10,17,39,.94));border:1px solid rgba(150,174,255,.22);box-shadow:0 12px 30px rgba(0,0,0,.20)}
.history-headbar h2{font-size:24px;letter-spacing:-.4px;color:#f1f4ff}
.history-headbar p{font-size:11px;color:#9ba8c6;margin-top:5px}
.accuracy-summary{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;padding:4px 14px 12px}
.accuracy-summary>div{padding:14px 15px;border-radius:19px;background:linear-gradient(145deg,rgba(27,43,76,.76),rgba(12,22,46,.82));border:1px solid rgba(165,184,235,.13);box-shadow:0 8px 20px rgba(0,0,0,.12)}
.accuracy-summary .accuracy-good{border-color:rgba(91,224,170,.28)}
.accuracy-summary .accuracy-bad{border-color:rgba(255,122,145,.27)}
.accuracy-summary .accuracy-good b{color:#6ce6b1;font-size:27px}
.accuracy-summary .accuracy-bad b{color:#ff879a;font-size:27px}
.accuracy-summary small{font-size:9px;letter-spacing:.11em;color:#aeb9d2}
.accuracy-summary .pl-card{grid-column:1/-1;min-height:96px;background:linear-gradient(135deg,rgba(23,38,70,.88),rgba(15,23,48,.92))}
.accuracy-summary .pl-card b{font-size:27px}
.history-card{grid-template-columns:25px minmax(0,1fr) auto;padding:15px;border-radius:21px;background:linear-gradient(145deg,rgba(22,34,64,.76),rgba(12,20,43,.82));border-color:rgba(156,177,232,.14);box-shadow:0 8px 22px rgba(0,0,0,.13)}
.history-card.win{border-color:rgba(91,224,170,.34);box-shadow:inset 0 0 0 1px rgba(91,224,170,.04),0 8px 22px rgba(0,0,0,.12)}
.history-card.lose{border-color:rgba(255,122,145,.32);box-shadow:inset 0 0 0 1px rgba(255,122,145,.04),0 8px 22px rgba(0,0,0,.12)}
.history-card.observe{border-color:rgba(133,177,231,.22)}
.history-head b{font-size:12px;color:#edf1ff}.history-head span{font-size:10px;color:#8c9ab9}
.history-result{margin:12px 0}.tag{padding:6px 10px;border-radius:9px;font-size:10px}.tag.pred{background:rgba(102,139,255,.16);color:#b8c7ff}.tag.real{background:rgba(255,255,255,.09);color:#f0f2fa}
.history-meta{flex-wrap:wrap;gap:8px;font-size:9px;color:#a1acc7;letter-spacing:0}
.history-verdict{font-weight:900;color:#8ee6c0}.history-card.lose .history-verdict{color:#ff9aa9}
.history-delta{min-width:96px;max-width:125px}.history-delta strong{font-size:10px;line-height:1.35;text-align:right;white-space:normal}.history-card.observe .history-delta{color:#a9b9d8}
.two-side-votes{margin:12px 0;padding:14px;border-radius:18px;background:linear-gradient(145deg,rgba(21,36,68,.88),rgba(11,20,43,.92));border:1px solid rgba(144,170,235,.18)}
.two-side-title{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:11px}.two-side-title span{font-size:10px;font-weight:950;letter-spacing:.13em;color:#dce5ff}.two-side-title small{font-size:9px;color:#91a0c0}
.two-side-grid{display:grid;grid-template-columns:1fr 1fr;gap:9px}.side-vote{padding:12px;border-radius:14px;background:rgba(255,255,255,.035);border:1px solid rgba(255,255,255,.07)}.side-vote small{display:block;font-size:8px;letter-spacing:.08em;color:#aab6d2}.side-vote b{display:block;font-size:25px;margin:5px 0 1px}.side-vote span{font-size:9px;color:#8492b0}.tai-vote b{color:#75baff}.xiu-vote b{color:#c4a0ff}
.two-side-bar{height:7px;border-radius:99px;background:rgba(196,160,255,.65);overflow:hidden;margin-top:12px}.two-side-bar i{display:block;height:100%;background:linear-gradient(90deg,#5bb9ff,#7a8cff);border-radius:99px;box-shadow:0 0 12px rgba(91,185,255,.4)}
.two-side-foot{display:flex;justify-content:space-between;gap:8px;margin-top:8px;font-size:9px;color:#aab7d2}
@media(max-width:520px){.accuracy-summary{grid-template-columns:1fr 1fr}.history-card{grid-template-columns:20px minmax(0,1fr) auto}.history-delta{grid-column:auto;flex-direction:column;align-items:flex-end;min-width:82px}.delta-icon{margin:0 0 5px}.history-delta strong{font-size:9px}.two-side-foot{font-size:8px}}

/* LC79 V7: refined mobile dashboard skin */
.analysis-card{position:relative;overflow:hidden;border-radius:24px!important;padding:18px!important;background:radial-gradient(ellipse at 100% 0%,rgba(103,83,255,.20),transparent 42%),linear-gradient(155deg,rgba(12,23,53,.98),rgba(5,10,28,.98))!important;border:1px solid rgba(143,160,255,.30)!important;box-shadow:0 20px 55px rgba(0,0,0,.42),inset 0 1px rgba(255,255,255,.10)!important}
.analysis-card:before{content:"";position:absolute;inset:0;pointer-events:none;background:linear-gradient(115deg,transparent 15%,rgba(255,255,255,.035) 48%,transparent 72%);opacity:.8}
.analysis-head{position:relative;display:flex;align-items:center;justify-content:space-between;gap:12px;padding-bottom:14px;border-bottom:1px solid rgba(157,174,255,.13)}
.analysis-head b{display:block;font-size:12px;letter-spacing:.08em;line-height:1.5;color:#f4f0ff!important}
.analysis-live{white-space:nowrap;padding:7px 10px;border-radius:999px;background:rgba(73,220,166,.10);border:1px solid rgba(73,220,166,.25);color:#70e8bb;font-size:9px;font-weight:900;letter-spacing:.1em}
.analysis-grid>div,.analysis-metrics>div,.analysis-ranking{border-radius:16px!important;background:linear-gradient(145deg,rgba(29,43,91,.62),rgba(10,17,44,.82))!important;border:1px solid rgba(145,164,255,.16)!important;box-shadow:inset 0 1px rgba(255,255,255,.035)}
.analysis-grid b{font-size:19px!important;color:#f5dca0!important}.analysis-grid small,.analysis-metrics span,.analysis-ranking>small{color:#98a9d0!important;letter-spacing:.08em}
.analysis-leader{padding:9px 0;border-bottom:1px solid rgba(150,166,220,.09)}.analysis-leader:last-child{border-bottom:0}
.analysis-leader b{color:#f5dca0!important;text-align:right;max-width:58%;overflow-wrap:anywhere}
.analysis-track{height:8px!important;border-radius:99px!important;background:rgba(111,129,196,.18)!important;overflow:hidden}.analysis-track i{border-radius:99px!important;background:linear-gradient(90deg,#36c5ff,#8b72ff,#f4ce7c)!important;box-shadow:0 0 15px rgba(111,127,255,.42)}
.analysis-foot{padding:12px 13px!important;border-radius:14px;background:rgba(255,255,255,.035);border:1px solid rgba(160,174,230,.10);line-height:1.65!important;color:#9eaccb!important}
.history-headbar{background:radial-gradient(circle at 100% 0%,rgba(103,83,255,.18),transparent 45%),linear-gradient(145deg,rgba(12,23,53,.96),rgba(5,10,28,.98))!important;border:1px solid rgba(143,160,255,.28)!important;box-shadow:0 16px 42px rgba(0,0,0,.3)}
.history-card{background:linear-gradient(145deg,rgba(24,37,77,.78),rgba(8,15,38,.88))!important;border:1px solid rgba(145,164,255,.15)!important;box-shadow:0 9px 24px rgba(0,0,0,.16)}
.history-card.win{border-color:rgba(74,224,164,.34)!important}.history-card.lose{border-color:rgba(255,111,139,.32)!important}
.history-summary>div{background:linear-gradient(145deg,rgba(25,38,79,.78),rgba(8,15,38,.88))!important;border-color:rgba(145,164,255,.14)!important}
.nav{background:rgba(4,8,24,.94)!important;backdrop-filter:blur(18px);border-top:1px solid rgba(133,151,255,.18)!important}
.nav-btn{border-radius:15px!important;border:1px solid rgba(122,145,255,.22)!important;letter-spacing:.04em}
.nav-btn.on{background:linear-gradient(120deg,#315ce9,#8951ec)!important;box-shadow:0 8px 24px rgba(93,87,255,.32)!important}
@media(max-width:420px){.analysis-card{padding:13px!important}.analysis-head b{font-size:10px}.analysis-grid{gap:8px}.analysis-metrics{gap:7px}.analysis-ranking{padding:12px!important}.history-headbar{border-radius:20px}}

/* LC79 lobby quick insight */
.lobby-insight{margin:0 0 14px;padding:16px 17px;border-radius:22px;background:linear-gradient(135deg,rgba(18,34,72,.94),rgba(22,16,57,.94));border:1px solid rgba(139,157,255,.24);box-shadow:0 14px 36px rgba(0,0,0,.22),inset 0 1px rgba(255,255,255,.07)}
.lobby-insight-head{display:flex;align-items:center;justify-content:space-between;gap:10px}
.lobby-insight-head small{display:block;color:#91a4d8;font-size:9px;letter-spacing:.16em;font-weight:900}
.lobby-insight-head b{display:block;color:#f4f5ff;font-size:15px;margin-top:4px}
.lobby-live{font-size:9px;color:#78e6bd;padding:7px 10px;border-radius:20px;background:rgba(58,205,157,.10);border:1px solid rgba(91,225,180,.20)}
.lobby-insight-grid{display:grid;grid-template-columns:1fr 1fr 1.35fr;gap:8px;margin-top:14px}
.lobby-insight-grid>div{min-width:0;padding:10px;border-radius:14px;background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.055)}
.lobby-insight-grid small{display:block;color:#8793b6;font-size:8px;letter-spacing:.07em}
.lobby-insight-grid strong{display:block;color:#f4f6ff;font-size:21px;margin-top:5px}
.lobby-insight-grid em{font-style:normal;font-size:11px;color:#9ba8cb;margin-left:2px}
.lobby-insight-grid .streak-text{font-size:12px;white-space:nowrap}
.lobby-dots{display:flex;gap:6px;align-items:center;min-height:13px;margin-top:12px}
.lobby-dots i{display:block;width:100%;height:6px;border-radius:8px;background:#65708e}
.lobby-dots i.hit{background:linear-gradient(90deg,#28bd8a,#83efc1);box-shadow:0 0 10px rgba(72,220,165,.25)}
.lobby-dots i.miss{background:linear-gradient(90deg,#b94c68,#f28ca0)}
.lobby-dots span{font-size:10px;color:#9aa7c8}
.lobby-foot{font-size:9px;color:#8793b6;margin-top:9px;line-height:1.45}
@media(max-width:380px){.lobby-insight-grid{grid-template-columns:1fr 1fr}.lobby-insight-grid>div:last-child{grid-column:1/-1}}

/* LC79 lobby plus control center */
.lobby-control{margin:0 0 15px;padding:16px;border-radius:22px;background:linear-gradient(145deg,rgba(12,27,57,.97),rgba(27,20,66,.96));border:1px solid rgba(128,151,255,.25);box-shadow:0 15px 34px rgba(0,0,0,.24),inset 0 1px rgba(255,255,255,.065)}
.lobby-control-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:13px}
.lobby-control-head small{display:block;color:#91a4d8;font-size:9px;font-weight:900;letter-spacing:.16em}
.lobby-control-head b{display:block;color:#f4f5ff;font-size:15px;margin-top:4px}
.control-state{font-size:8px;font-weight:900;letter-spacing:.04em;padding:7px 9px;border-radius:20px;white-space:nowrap}
.control-state.online{color:#7be6bd;background:rgba(51,206,153,.10);border:1px solid rgba(83,226,177,.2)}
.control-state.offline{color:#ffb1bd;background:rgba(226,86,112,.10);border:1px solid rgba(226,86,112,.2)}
.lobby-control-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.lobby-control-item{display:flex;align-items:center;gap:9px;min-width:0;padding:11px 9px;border-radius:14px;background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.055)}
.control-icon{width:30px;height:30px;flex:0 0 30px;display:grid;place-items:center;border-radius:10px;color:#b8c5ff;font-size:17px;background:linear-gradient(145deg,rgba(80,106,230,.24),rgba(143,75,235,.18))}
.lobby-control-item small{display:block;color:#8998bd;font-size:8px;letter-spacing:.055em;white-space:nowrap}
.lobby-control-item b{display:block;color:#f2f4ff;font-size:11px;margin-top:4px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.lobby-shortcuts{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:12px}
.lobby-shortcuts button{min-height:40px;border:1px solid rgba(133,151,255,.24);border-radius:12px;background:linear-gradient(135deg,rgba(48,75,175,.34),rgba(112,61,190,.28));color:#e7eaff;font-size:9px;font-weight:900;letter-spacing:.035em;padding:8px 6px}
.lobby-shortcuts button:last-child{grid-column:1/-1;background:linear-gradient(135deg,rgba(24,132,100,.28),rgba(29,95,121,.28));border-color:rgba(83,220,177,.22);color:#a7f1d4}
.lobby-shortcuts button:active{transform:scale(.985);filter:brightness(1.2)}
.lobby-control-note{margin-top:10px;color:#8291b5;font-size:9px;line-height:1.5}
@media(max-width:360px){.lobby-control{padding:13px}.lobby-control-item{gap:6px;padding:9px 7px}.lobby-control-item small{font-size:7px}.lobby-shortcuts button{font-size:8px}}

/* ===== THANHAN LC79VIP — PREMIUM UI V2 ===== */
:root{--bg:#070912;--panel:rgba(13,18,32,.82);--panel2:rgba(18,25,43,.9);--line:rgba(112,139,190,.22);--cyan:#55e7ff;--blue:#5b8cff;--violet:#9b6cff;--green:#48e0a4;--red:#ff5f7a;--gold:#ffc857;--txt:#eef5ff;--dim:#91a0bb;--shadow:0 18px 55px rgba(0,0,0,.38)}
html,body{background:#070912;color:var(--txt)}
body{font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display","Segoe UI",system-ui,sans-serif;background:radial-gradient(circle at 15% 10%,rgba(91,140,255,.14),transparent 30%),radial-gradient(circle at 85% 15%,rgba(155,108,255,.13),transparent 32%),linear-gradient(135deg,#060812,#0a0e19 55%,#070b14);color:var(--txt)}
.bg-layer{background:radial-gradient(circle at 18% 20%,rgba(85,231,255,.13),transparent 30%),radial-gradient(circle at 80% 25%,rgba(155,108,255,.14),transparent 34%),radial-gradient(circle at 55% 90%,rgba(72,224,164,.08),transparent 34%);filter:blur(55px);opacity:1}
.aurora{opacity:.18;filter:blur(50px);background:linear-gradient(115deg,transparent 25%,rgba(85,231,255,.3) 45%,transparent 65%)}
.orb-1{background:radial-gradient(circle,rgba(85,231,255,.18),transparent 70%)}.orb-2{background:radial-gradient(circle,rgba(155,108,255,.2),transparent 70%)}.orb-3{background:radial-gradient(circle,rgba(91,140,255,.16),transparent 70%)}.orb-4{background:radial-gradient(circle,rgba(72,224,164,.12),transparent 70%)}
#particles{opacity:.35}
.glass{background:linear-gradient(145deg,rgba(18,25,43,.9),rgba(9,13,24,.84));backdrop-filter:blur(22px) saturate(145%);-webkit-backdrop-filter:blur(22px) saturate(145%);border:1px solid var(--line);border-radius:20px;box-shadow:var(--shadow),0 0 0 1px rgba(255,255,255,.025) inset,0 0 35px rgba(85,231,255,.035)}
.glass::before{height:1px;background:linear-gradient(90deg,transparent,rgba(85,231,255,.65),rgba(155,108,255,.45),transparent);opacity:.8}
.neon::after{background:conic-gradient(from var(--angle),transparent 0%,rgba(85,231,255,.85) 25%,transparent 42%,rgba(155,108,255,.8) 70%,transparent 100%);animation:spin 7s linear infinite;opacity:.55}
.header{padding:12px 14px;margin:10px 10px 0;border-radius:18px}
.hlogo{width:44px;height:44px;border-color:rgba(255,255,255,.75);box-shadow:0 0 0 2px rgba(85,231,255,.22),0 5px 22px rgba(0,0,0,.35)}
.hbrand h1,.brand{background:linear-gradient(90deg,#fff,#8cefff 42%,#9b8cff 78%,#fff);background-size:250% 100%;-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;filter:none}
.hbrand small{color:#70dff3}.pulse-dot{background:var(--green);box-shadow:0 0 12px rgba(72,224,164,.8)}
.card{max-width:430px;padding:32px 24px 26px}.logo{border:2px solid rgba(255,255,255,.8);box-shadow:0 0 0 4px rgba(85,231,255,.1),0 12px 35px rgba(0,0,0,.45),0 0 35px rgba(85,231,255,.12)}
.brand{font-size:27px;letter-spacing:5px}.brand-sub{color:var(--dim)}.brand-sub b,.step,.greet{color:var(--cyan)}
.title,.name{color:#f4f8ff}.sub,.tag,.foot{color:var(--dim)}
.field label,.stat .lbl{color:#8fa2c1}.field input{background:rgba(5,9,18,.7);border:1px solid rgba(112,139,190,.25);color:#f3f7ff;box-shadow:inset 0 1px 8px rgba(0,0,0,.18)}
.field input:focus{border-color:rgba(85,231,255,.75);background:rgba(7,12,23,.92);box-shadow:0 0 0 3px rgba(85,231,255,.1),0 0 25px rgba(85,231,255,.08)}.field input::placeholder{color:#596780}
.btn{background:linear-gradient(135deg,#27cfe8,#4d7cff 55%,#845cff);box-shadow:0 10px 30px rgba(54,126,255,.28),inset 0 1px 0 rgba(255,255,255,.25);border:1px solid rgba(255,255,255,.12)}
.btn:hover:not(:disabled){box-shadow:0 14px 38px rgba(54,126,255,.4),0 0 22px rgba(85,231,255,.12);transform:translateY(-2px)}
.stat,.hint{background:rgba(8,13,24,.62);border:1px solid rgba(112,139,190,.18);box-shadow:none}.stat:hover{box-shadow:0 8px 25px rgba(0,0,0,.25)}.stat .val{color:#78e8ff}
.close-btn{background:rgba(255,95,122,.08);border-color:rgba(255,95,122,.28);color:#ff7d94}.back-btn{background:rgba(85,231,255,.08);border-color:rgba(85,231,255,.2);color:#74eaff}
.msg.err{background:rgba(255,95,122,.08);border-color:rgba(255,95,122,.25);color:#ff8297}.msg.warn{background:rgba(255,200,87,.08);border-color:rgba(255,200,87,.25);color:#ffd36f}.msg.success{background:rgba(72,224,164,.08);border-color:rgba(72,224,164,.25);color:#70edbb}.msg.stuck{background:rgba(85,231,255,.08);border-color:rgba(85,231,255,.25);color:#73eaff}
.avatar{background:linear-gradient(135deg,#23cce6,#536fff 60%,#966bff);box-shadow:0 0 0 3px rgba(255,255,255,.12),0 12px 35px rgba(0,0,0,.45),0 0 35px rgba(85,231,255,.15)}
/* dashboard cards */
.panel,.box,.result-card,.analysis-card,.history-card,.control-card,.dashboard-card,.stats-card{background:linear-gradient(145deg,rgba(17,24,40,.92),rgba(8,12,22,.9));border:1px solid rgba(112,139,190,.2);box-shadow:0 14px 45px rgba(0,0,0,.3),0 0 0 1px rgba(255,255,255,.02) inset;border-radius:18px}
button{font-family:inherit}.admin-item{background:rgba(9,14,25,.7)!important;border-color:rgba(112,139,190,.2)!important}.admin-status.active{color:#6cebb7}.admin-status.unused{color:#72ddf5}
/* common data accents */
[class*="win"],.win{color:#65e7ad!important}.loss,.lose,[class*="loss"]{color:#ff7188!important}.tai,[class*="tai"]{color:#62dcff}.xiu,[class*="xiu"]{color:#a98cff}
/* scrollbars */
*{scrollbar-width:thin;scrollbar-color:rgba(112,139,190,.35) transparent}*::-webkit-scrollbar{width:5px;height:5px}*::-webkit-scrollbar-thumb{background:rgba(112,139,190,.35);border-radius:99px}
@media(max-width:480px){.header{margin:8px 8px 0;padding:10px 11px}.card{padding:28px 18px 22px}.brand{font-size:24px;letter-spacing:4px}.glass{border-radius:18px}}

/* V2: layout completely refreshed for signal + betting panels */
.result-terminal-v2{border-radius:14px!important;background:linear-gradient(120deg,#111827 0%,#172b3c 48%,#101b2a 100%)!important;border:1px solid rgba(83,214,190,.34)!important;box-shadow:0 16px 38px rgba(0,0,0,.34)!important;padding:17px!important}
.result-terminal-v2 .result-topline{border-bottom:1px solid rgba(150,210,205,.16);padding-bottom:12px}
.result-terminal-v2 .live-pill{background:#123d3b;color:#80e4d2;border:1px solid rgba(100,220,196,.3);border-radius:5px}
.result-terminal-v2 .session-pill{background:#202e3b;color:#c0d0dc;border-radius:5px}
.result-terminal-v2 .result-mainline{padding:18px 2px 12px}
.result-terminal-v2 .result-kicker{color:#80b6b3;letter-spacing:.12em}
.result-terminal-v2 .result-mainline .res-val{font-size:43px;letter-spacing:-1.5px}
.result-terminal-v2 .result-orb{width:86px;height:64px;border-radius:10px;background:#203848;border:1px solid rgba(129,205,195,.28);font-size:16px}
.result-terminal-v2 .result-stats>div{border-radius:7px;background:#142635;border:1px solid rgba(135,190,190,.14)}
.result-terminal-v2 .out-modern{border-radius:9px;background:#0d1b28;border-color:rgba(115,188,181,.18)}
.bet-console-v2{border-radius:12px!important;background:linear-gradient(110deg,#20202a,#302638 55%,#20212d)!important;border:1px solid rgba(204,154,219,.30)!important;padding:16px!important}
.bet-console-v2 .bet-card-head{padding-bottom:12px;border-bottom:1px solid rgba(220,190,230,.14)}
.bet-console-v2 .bet-lbl{color:#d8a7e5;letter-spacing:.14em}
.bet-console-v2 .safe-chip{border-radius:5px;background:#3c2946;color:#e9c7f1;border-color:rgba(220,170,230,.25)}
.bet-console-v2 .bet-metrics{display:grid;grid-template-columns:1.2fr 1fr 1fr;gap:8px}
.bet-console-v2 .bet-metrics>div{border-radius:8px;background:#171923;border:1px solid rgba(220,180,230,.13);padding:12px 10px}
.bet-console-v2 .bet-metrics small{color:#a99caf;font-size:8px}
.bet-console-v2 .bet-metrics strong{color:#f4e8f7;font-size:12px}
.history-screen{min-height:0!important;height:100%!important}
.history-screen .history-scroll-v2{flex:1 1 0!important;min-height:0!important;max-height:none!important;overflow-y:auto!important;overflow-x:hidden!important;-webkit-overflow-scrolling:touch!important;overscroll-behavior:contain;padding:14px 14px 110px!important}
.history-screen .history-list{padding-bottom:24px}
.history-screen .history-headbar,.history-screen .history-summary{flex-shrink:0}
@media(max-width:520px){.result-terminal-v2 .result-mainline .res-val{font-size:37px}.bet-console-v2 .bet-metrics{grid-template-columns:1fr 1fr}.bet-console-v2 .bet-metrics>div:first-child{grid-column:1/-1}}

/* Compact history/outcome refresh */
.history-card.compact{grid-template-columns:24px 1fr auto;padding:10px 11px;border-radius:16px}
.history-card.compact .history-result{margin:6px 0}
.history-card.compact .history-meta{align-items:center;gap:10px}
.history-card.compact .history-delta{min-width:62px}
.mini-status{font-weight:900;font-size:9px;letter-spacing:.06em}
.mini-status.good{color:#63e6a6}.mini-status.bad{color:#ff8792}
.out-compact-main{display:grid;grid-template-columns:auto 16px auto 1fr 1fr;align-items:center;gap:7px;margin-top:10px}
.out-compact-main>div{padding:7px 8px;border-radius:11px;background:rgba(255,255,255,.035)}
.out-compact-main small{display:block;font-size:8px;color:#777;letter-spacing:.06em}
.out-compact-main b{display:block;margin-top:2px;font-size:11px}
.out-arrow{color:#777;text-align:center}
.out-dice-mini{margin-top:7px;font-size:9px;color:#777}
@media(max-width:520px){
  .out-compact-main{grid-template-columns:1fr 14px 1fr}
  .out-compact-main>div:nth-of-type(3),.out-compact-main>div:nth-of-type(4){grid-column:span 1}
  .history-card.compact{grid-template-columns:20px 1fr}
  .history-card.compact .history-delta{grid-column:2;justify-content:flex-start}
}
</style>

<style id="zenith-ui">
/* ZENITH — completely different visual language: warm editorial / premium finance app */
:root{
 --z-bg:#f4f1ea; --z-paper:#fffdf8; --z-ink:#17231f; --z-muted:#7b847f;
 --z-line:#dfe3dd; --z-green:#176b4b; --z-green2:#2c8b66; --z-lime:#c8df76;
 --z-red:#b94b45; --z-gold:#b18a45; --z-shadow:0 14px 34px rgba(30,45,38,.08);
}
html,body{background:var(--z-bg)!important;color:var(--z-ink)!important;font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"SF Pro Display",sans-serif!important}
body{overflow-x:hidden!important}
.bg-layer,.aurora,.orb,#particles{display:none!important}
*{box-shadow:none!important;text-shadow:none!important}
#app{min-height:100vh!important;background:var(--z-bg)!important}
.screen{min-height:100vh!important;background:var(--z-bg)!important;padding:0!important}
.wrap{width:min(100%,980px)!important;margin:0 auto!important;padding:18px 16px 120px!important}

/* universal shell */
.header{position:sticky!important;top:12px!important;z-index:50!important;margin:0 0 18px!important;padding:14px 16px!important;border:1px solid #d9ded8!important;border-radius:20px!important;background:rgba(255,253,248,.94)!important;backdrop-filter:blur(14px)!important;display:flex!important;align-items:center!important;gap:12px!important}
.hlogo,.avatar{width:48px!important;height:48px!important;border-radius:15px!important;border:1px solid #d8ddd7!important;background:#eef2eb!important;object-fit:cover!important}
.hbrand h1,.brand{font-family:Georgia,"Times New Roman",serif!important;letter-spacing:-.02em!important;background:none!important;-webkit-text-fill-color:initial!important;color:var(--z-ink)!important;filter:none!important}
.hbrand h1{font-size:22px!important;font-weight:800!important}
.hbrand small,.brand-sub{color:var(--z-muted)!important;letter-spacing:.08em!important}
.pulse-dot{background:var(--z-green)!important;box-shadow:none!important}
.header .btn,.header button{border-radius:12px!important;background:#edf2ed!important;color:var(--z-green)!important;border:1px solid #d6ded8!important}

/* login */
.card,.glass,.neon{max-width:470px!important;padding:34px!important;border-radius:28px!important;background:var(--z-paper)!important;border:1px solid #dfe4dd!important;box-shadow:var(--z-shadow)!important}
.card::before,.card::after,.glass::before,.glass::after,.neon::before,.neon::after{display:none!important}
.logo{width:74px!important;height:74px!important;border-radius:22px!important;border:1px solid #d7ded7!important;background:#eef2eb!important}
.brand{font-size:30px!important;font-weight:850!important;margin-top:18px!important}
.brand-sub{font-size:11px!important}
.field{margin-top:24px!important}
.field label,.stat .lbl{font-size:10px!important;letter-spacing:.14em!important;color:#77827c!important}
.field input{height:52px!important;border-radius:14px!important;background:#f7f5ef!important;color:var(--z-ink)!important;border:1px solid #dce2db!important}
.field input:focus{border-color:var(--z-green)!important;background:#fff!important;box-shadow:0 0 0 3px rgba(23,107,75,.08)!important}
.btn{border-radius:14px!important;min-height:48px!important;background:var(--z-green)!important;color:#fff!important;border:1px solid var(--z-green)!important;font-weight:800!important}
.btn:hover:not(:disabled){background:#125c40!important;transform:translateY(-1px)!important}
.btn-soft{background:#f1f3ee!important;color:var(--z-green)!important;border-color:#d9e0d9!important}
.foot{color:#8b938e!important}
.msg.err{background:#fff2f0!important;color:var(--z-red)!important;border-color:#f0d2cd!important}
.msg.success{background:#edf8f1!important;color:var(--z-green)!important;border-color:#cfe5d7!important}
.msg.warn{background:#fff8e8!important;color:#9a762f!important;border-color:#ead9ae!important}

/* dashboard */
.panel,.box,.result-card,.analysis-card,.history-card,.control-card,.dashboard-card,.stats-card,
.result-terminal-v2,.bet-console-v2,.purchase-card,.admin-shell{background:var(--z-paper)!important;color:var(--z-ink)!important;border:1px solid #dce2db!important;border-radius:24px!important;box-shadow:var(--z-shadow)!important}
.result-terminal-v2,.bet-console-v2{padding:18px!important}
.result-terminal-v2 .result-topline,.bet-console-v2 .bet-card-head{border-color:#e3e7e1!important}
.result-terminal-v2 .live-pill{background:#edf7f1!important;color:var(--z-green)!important;border:1px solid #cfe5d7!important;border-radius:999px!important}
.result-terminal-v2 .session-pill{background:#f0f2ed!important;color:#6f7973!important;border:1px solid #dfe4de!important;border-radius:999px!important}
.result-terminal-v2 .result-kicker,.result-terminal-v2 .bet-lbl{color:#7a857f!important}
.result-terminal-v2 .result-mainline .res-val{font-family:Georgia,"Times New Roman",serif!important;font-size:52px!important;color:var(--z-green)!important}
.result-terminal-v2 .result-orb{width:94px!important;height:68px!important;border-radius:18px!important;background:#f1f5ed!important;border:1px solid #d9e3d8!important;color:var(--z-green)!important}
.result-terminal-v2 .result-stats>div,.bet-console-v2 .bet-metrics>div{background:#f7f6f1!important;border:1px solid #e1e5df!important;border-radius:14px!important;color:var(--z-ink)!important}
.result-terminal-v2 .out-modern{background:#f8f7f3!important;border-color:#e0e4de!important}
.bet-console-v2{background:#17352b!important;color:#fff!important;border-color:#17352b!important}
.bet-console-v2 .bet-lbl{color:#bcd7c9!important}
.bet-console-v2 .safe-chip{background:#28513f!important;color:#d9efe1!important;border-color:#3b6d57!important}
.bet-console-v2 .bet-metrics>div{background:rgba(255,255,255,.08)!important;border-color:rgba(255,255,255,.1)!important}
.bet-console-v2 .bet-metrics small{color:#a9c3b5!important}.bet-console-v2 .bet-metrics strong{color:#fff!important}

/* tabs / bottom navigation */
.nav,.bottom-nav,.tabbar,.dock{position:fixed!important;left:50%!important;bottom:18px!important;transform:translateX(-50%)!important;width:min(calc(100% - 28px),640px)!important;z-index:100!important;padding:7px!important;border:1px solid #d8ded8!important;border-radius:22px!important;background:rgba(255,253,248,.96)!important;backdrop-filter:blur(18px)!important}
.nav button,.bottom-nav button,.tabbar button,.dock button{border-radius:16px!important;color:#7c8580!important;background:transparent!important;border:0!important}
.nav button.active,.bottom-nav button.active,.tabbar button.active,.dock button.active{background:#e8f0e9!important;color:var(--z-green)!important}

/* history */
.history-screen{background:var(--z-bg)!important}
.history-screen .history-headbar,.history-screen .history-summary{background:transparent!important;border:0!important;box-shadow:none!important}
.history-card.compact{grid-template-columns:28px 1fr auto!important;padding:13px 14px!important;border-radius:17px!important;background:var(--z-paper)!important;border:1px solid #dfe4de!important;margin-bottom:9px!important}
.history-card.compact .history-result{color:var(--z-ink)!important}
.history-card.compact .history-delta{color:var(--z-green)!important}
.mini-status.good{color:var(--z-green)!important}.mini-status.bad{color:var(--z-red)!important}
.history-screen .history-scroll-v2{padding:12px 0 120px!important}

/* stats */
.stat,.hint{background:#faf9f5!important;border:1px solid #e0e4de!important;color:var(--z-ink)!important;border-radius:17px!important}
.stat .val{color:var(--z-green)!important}
[class*="win"],.win{color:var(--z-green)!important}.loss,.lose,[class*="loss"]{color:var(--z-red)!important}.tai,[class*="tai"]{color:#9a6b27!important}.xiu,[class*="xiu"]{color:#536e65!important}

/* purchase */
.purchase-wrap{padding-top:28px!important}.purchase-card{padding:28px!important}
.purchase-emblem{background:#eaf1ea!important;color:var(--z-green)!important;border:1px solid #d7e2d8!important;border-radius:18px!important}
.purchase-title{font-family:Georgia,"Times New Roman",serif!important;color:var(--z-ink)!important}
.purchase-sub,.purchase-note{color:#7d8781!important}
.purchase-plan{background:#fbfaf6!important;border:1px solid #dfe4de!important;color:var(--z-ink)!important;border-radius:18px!important}
.purchase-plan.featured{background:#17352b!important;color:#fff!important;border-color:#17352b!important}
.plan-price{color:var(--z-green)!important}.featured .plan-price{color:#d6e89a!important}
.purchase-primary{background:var(--z-green)!important;color:#fff!important;border-radius:14px!important}
.purchase-alt,.purchase-back,.payment-copy{background:#f0f2ed!important;color:var(--z-green)!important;border:1px solid #d9e0d9!important;border-radius:12px!important}
.payment-summary,.payment-line,.payment-qr{background:#faf9f5!important;border-color:#e0e4de!important;color:var(--z-ink)!important;border-radius:16px!important}
.payment-value{color:var(--z-ink)!important}.payment-label{color:#818b85!important}
.payment-timer{color:#9a762f!important;background:#fff8e8!important;border-color:#ead9ae!important}

/* admin */
.admin-top,.admin-actions,.admin-revenue,.admin-create,.admin-section{background:var(--z-paper)!important;color:var(--z-ink)!important;border-color:#dfe4de!important}
.admin-kicker,.admin-section-title{color:var(--z-green)!important}.admin-brand{color:var(--z-ink)!important}
.admin-item{background:#faf9f5!important;border-color:#dfe4de!important;color:var(--z-ink)!important;border-radius:17px!important}
.admin-status.active{color:var(--z-green)!important}.admin-status.unused{color:#9a762f!important}
.admin-delete{background:#fff2f0!important;color:var(--z-red)!important;border-color:#efd1cc!important}
.admin-approve{background:#edf8f1!important;color:var(--z-green)!important;border-color:#cfe5d7!important}
.adminSelect{background:#faf9f5!important;color:var(--z-ink)!important;border-color:#dfe4de!important}

/* floating action */
.fab,.air-button,.float-btn{background:var(--z-green)!important;color:#fff!important;border:5px solid #fff!important;box-shadow:0 10px 28px rgba(23,107,75,.2)!important}

/* remove old decorative effects */
.neon,.glass{backdrop-filter:none!important}
.petal,.spark,.star,.glow,.scanline{display:none!important}
@media(max-width:520px){
 .wrap{padding:10px 12px 112px!important}.card{padding:25px 18px!important;border-radius:22px!important}
 .header{top:8px!important;border-radius:17px!important}.hbrand h1{font-size:19px!important}
 .result-terminal-v2 .result-mainline .res-val{font-size:44px!important}
 .purchase-card{padding:20px!important}.nav,.bottom-nav,.tabbar,.dock{bottom:10px!important;width:calc(100% - 20px)!important}
}
</style>

</head>
<body>
<div class="bg-layer"></div>
<div class="aurora"></div>
<div class="orb orb-1"></div>
<div class="orb orb-2"></div>
<div class="orb orb-3"></div>
<div class="orb orb-4"></div>
<canvas id="particles"></canvas>
<div id="app"></div>
<div id="toast"></div>
<script>
const LOGO_URL = 'https://raw.githubusercontent.com/nguyenha783255-wq/LOGO-LC79/main/IMG_20260901_094944_094.jpg';
const LS_KEY = 'cr7_denius_elite_v3';
const app = document.getElementById('app');
const toastBox = document.getElementById('toast');

const S = {
  step: 'license', tab: 'main', user: '', nickname: '', balance: 0, authToken: '', device: '', adminDevice:'', licenseKey:'', licenseInfo:null, licenseRemaining:null, adminToken:'', adminClicks:0, adminCreatePin:'', currentOrder:null,
  loading: false, error: '',
  config: {base_bet:0,profit_stop:0,auto:false,paused:false,lose_streak:0,bet_streak:0},
  history: [], betHistory: [], stats: {wins:0,losses:0,total:0,winrate:0,profit:0},
  pendingPred: null, pendingSession: null, pendingBetAmount: null, pendingConf: null,
  aiDiagnostics: null, aiTrainingCount: 0, aiModelStats: {},
  workerAlive: false, lastWsError: null,
  setupBaseBet: 0, setupTarget: 0, lastBalance: 0,
};

(function initAdminDevice() {
  const k='cr7_admin_device_v1';
  try {
    let id=localStorage.getItem(k);
    if(!id){
      const bytes=new Uint8Array(18);
      if(window.crypto && crypto.getRandomValues) crypto.getRandomValues(bytes);
      else for(let i=0;i<bytes.length;i++) bytes[i]=(Date.now()+i*37)&255;
      id=Array.from(bytes,x=>x.toString(16).padStart(2,'0')).join('');
      localStorage.setItem(k,id);
    }
    S.adminDevice=id;
  } catch(e) { S.adminDevice='volatile-'+String(Date.now()); }
})();
(function() {
  const d = [navigator.userAgent, navigator.language, screen.width+'x'+screen.height].join('|');
  let h = 0; for (let i = 0; i < d.length; i++) h = ((h << 5) - h) + d.charCodeAt(i), h |= 0;
  S.device = 'ONI-' + Math.abs(h).toString(16).toUpperCase().slice(0, 8);
})();

(function initPetals() {
  const count = window.innerWidth < 600 ? 5 : 9;
  for (let i = 0; i < count; i++) {
    const p = document.createElement('div');
    p.className = 'petal';
    p.style.left = Math.random() * 100 + '%';
    const dur = 9 + Math.random() * 10;
    p.style.animationDuration = dur + 's';
    p.style.animationDelay = (Math.random() * dur) + 's';
    const sz = 10 + Math.random() * 10;
    p.style.width = sz + 'px'; p.style.height = sz + 'px';
    document.body.appendChild(p);
  }
})();

(function initParticles() {
  const canvas = document.getElementById('particles');
  const ctx = canvas.getContext('2d');
  let particles = [];
  const colors = ['#d9ad48', '#f5d98b', '#7ca8df', '#a9c7ed'];
  function resize() {
    canvas.width = window.innerWidth; canvas.height = window.innerHeight;
    particles = [];
    const count = window.innerWidth < 600 ? 12 : 22;
    for (let i = 0; i < count; i++) {
      particles.push({
        x: Math.random() * canvas.width, y: Math.random() * canvas.height,
        vx: (Math.random() - 0.5) * 0.4, vy: (Math.random() - 0.5) * 0.4,
        r: Math.random() * 3 + 1, color: colors[Math.floor(Math.random() * colors.length)],
        alpha: Math.random() * 0.5 + 0.3,
      });
    }
  }
  let lastFrame = 0;
  function animate(now) {
    if (document.hidden) { requestAnimationFrame(animate); return; }
    if (now - lastFrame < 33) { requestAnimationFrame(animate); return; }
    lastFrame = now;
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    for (const p of particles) {
      p.x += p.vx; p.y += p.vy;
      if (p.x < 0 || p.x > canvas.width) p.vx *= -1;
      if (p.y < 0 || p.y > canvas.height) p.vy *= -1;
      ctx.globalAlpha = p.alpha; ctx.fillStyle = p.color;
      ctx.shadowBlur = 0;
      ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2); ctx.fill();
    }
    ctx.shadowBlur = 0; ctx.globalAlpha = 1;
    requestAnimationFrame(animate);
  }
  resize(); window.addEventListener('resize', resize, {passive: true}); animate();
})();

const fmt = n => (n || 0).toLocaleString('vi-VN');
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

function toast(msg, type) {
  const el = document.createElement('div');
  el.className = 'toast ' + (type || 'info');
  el.textContent = msg;
  toastBox.appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transform = 'translateX(100px)'; el.style.transition = 'all 0.3s'; }, 2800);
  setTimeout(() => el.remove(), 3200);
}

function sparkleAround(el) {
  if (!el) return;
  const rect = el.getBoundingClientRect();
  const cx = rect.left + rect.width / 2, cy = rect.top + rect.height / 2;
  const colors = ['#ff4d94', '#ff8fc3', '#ffb84d', '#5ec8ff', '#4ecca3', '#a78bfa'];
  for (let i = 0; i < 16; i++) {
    const s = document.createElement('div');
    s.className = 'sparkle';
    s.style.left = cx + 'px'; s.style.top = cy + 'px';
    s.style.background = colors[i % colors.length];
    s.style.color = colors[i % colors.length];
    const angle = (Math.PI * 2 * i) / 16;
    const dist = 70 + Math.random() * 70;
    s.style.setProperty('--dx', Math.cos(angle) * dist + 'px');
    s.style.setProperty('--dy', Math.sin(angle) * dist + 'px');
    document.body.appendChild(s);
    setTimeout(() => s.remove(), 1000);
  }
}

function animateBalance(el, from, to, dur = 700) {
  if (!el) return;
  const start = performance.now();
  function tick(now) {
    const t = Math.min(1, (now - start) / dur);
    const eased = 1 - Math.pow(1 - t, 3);
    const val = Math.round(from + (to - from) * eased);
    el.textContent = fmt(val);
    if (t < 1) requestAnimationFrame(tick);
    else el.textContent = fmt(to);
  }
  requestAnimationFrame(tick);
}

function saveAuth(u, t, n) { try { localStorage.setItem(LS_KEY, JSON.stringify({u,t,n,ts:Date.now()})); } catch(e) {} }
function loadAuth() { try { const j = localStorage.getItem(LS_KEY); return j ? JSON.parse(j) : null; } catch(e) { return null; } }
function clearAuth() { try { localStorage.removeItem(LS_KEY); } catch(e) {} }

function render() {
  if (S.step === 'license') renderLicense();
  else if (S.step === 'login') renderLogin();
  else if (S.step === 'admin') renderAdmin();
  else if (S.step === 'buy') renderBuy();
  else if (S.step === 'payment') renderPayment();
  else if (S.step === 'notifications') renderNotifications();
  else if (S.step === 'info') renderInfo();
  else if (S.step === 'base_bet') renderBaseBet();
  else if (S.step === 'target') renderTarget();
  else if (S.step === 'main') { if (S.tab === 'history') renderHistory(); else if (S.tab === 'analytics') renderAnalytics(); else renderMain(); }
  mountTelegramBubble();
}

function mountTelegramBubble(){
  let b=document.getElementById('telegramAdminBubble');
  if(!b){
    b=document.createElement('a'); b.id='telegramAdminBubble'; b.href='https://t.me/Minhhoang881';
    b.target='_blank'; b.rel='noopener noreferrer'; b.setAttribute('aria-label','Mở Telegram @Minhhoang881');
    b.textContent='✈';
    b.style.cssText='position:fixed;right:12px;bottom:calc(82px + env(safe-area-inset-bottom));z-index:9999;width:36px;height:36px;border-radius:50%;display:grid;place-items:center;text-decoration:none;color:#fff;font-size:18px;font-weight:900;background:linear-gradient(135deg,#229ed9,#1767a5);border:2px solid rgba(255,255,255,.75);box-shadow:0 7px 24px rgba(0,0,0,.38),0 0 18px rgba(34,158,217,.45)';
    document.body.appendChild(b);
  }
}

async function toggleBetting(){
  const isOn=!!(S.config.auto && !S.config.paused);
  const btn=document.getElementById('btn_bet_toggle'); if(btn)btn.disabled=true;
  try{
    if(isOn){
      await api('kill',{user:S.user});
      S.config.auto=false;S.config.paused=true;
      S.pendingPred=null;S.pendingSession=null;S.pendingBetAmount=null;S.pendingConf=null;
      toast('🛑 ĐÃ DỪNG AUTO','error');
    }else{
      const base=Math.max(1000,Number(S.config.base_bet||S.setupBaseBet||10000));
      const target=Math.max(0,Number(S.config.profit_stop||S.setupTarget||0));
      const r=await api('setup',{user:S.user,base_bet:base,profit_stop:target});
      if(!r.ok)throw new Error(r.msg||'Không bật được AUTO');
      S.config=r.config||Object.assign({},S.config,{auto:true,paused:false,base_bet:base,profit_stop:target});
      toast('🌸 AUTO đã bật','success');
    }
    render();startTick();
  }catch(e){toast('Lỗi: '+e.message,'error');if(btn)btn.disabled=false;}
}

function saveLicense(k){try{localStorage.setItem('cr7_license_v1',k)}catch(e){}}
function loadLicense(){try{return localStorage.getItem('cr7_license_v1')||''}catch(e){return ''}}
function clearLicense(){try{localStorage.removeItem('cr7_license_v1')}catch(e){}}
function renderLicense(){
  app.innerHTML='<div class="screen"><div class="wrap"><div class="card glass neon"><img src="'+LOGO_URL+'" class="logo" id="adminSecretLogo" alt="LC79 logo"><div class="brand" id="adminSecretTitle">THANHAN LC79VIP</div><div class="brand-sub">THANHAN LC79VIP · <a href="https://t.me/Thanhan8668" target="_blank" rel="noopener noreferrer">Telegram @Thanhan8668</a></div><div class="field"><label>🔑 NHẬP KEY KÍCH HOẠT</label><input id="licenseInput" autocomplete="off" placeholder="LC79-XXXXXX-XXXXXX-XXXX"></div><button class="btn" id="licenseEnter">KÍCH HOẠT / TIẾP TỤC</button><button class="btn btn-soft" id="buyOpen">💎 MUA KEY</button><button class="btn btn-soft" id="noticeOpen">🔔 HÒM THÔNG BÁO <span id="noticeCount"></span></button><div class="foot"><a href="https://t.me/Thanhan8668" target="_blank" rel="noopener noreferrer">LIÊN HỆ ADMIN TELEGRAM @Thanhan8668</a></div><div class="msg" id="licenseMsg"></div></div></div></div>';
  // Cách 1: chạm tên CR7 để nhập mã admin trực tiếp.
  document.getElementById('adminSecretTitle').onclick=()=>{adminLoginPrompt(prompt('NHẬP KEY ADMIN')||'')};
  // Cách 2: chạm logo LC79 đủ 10 lần để mở hộp nhập mã admin.
  let logoTaps=0,logoTapReset=null;
  document.getElementById('adminSecretLogo').addEventListener('click',()=>{
    logoTaps++;
    clearTimeout(logoTapReset);
    logoTapReset=setTimeout(()=>{logoTaps=0},2600);
    if(logoTaps>=10){logoTaps=0;adminLoginPrompt(prompt('LC79 ADMIN ACCESS · NHẬP KEY ADMIN')||'');}
  });
  document.getElementById('licenseEnter').onclick=async()=>{const k=document.getElementById('licenseInput').value.trim();if(!k){toast('Vui lòng nhập key','err');return;}const r=await api('license_activate',{license_key:k,device:S.device});if(!r.ok){document.getElementById('licenseMsg').textContent=r.msg||'Key không hợp lệ';return;}S.licenseKey=k;saveLicense(k);S.step='login';render();};
  document.getElementById('buyOpen').onclick=()=>{S.step='buy';render()};
  document.getElementById('noticeOpen').onclick=()=>{S.step='notifications';renderNotifications()};
  const saved=loadLicense(); if(saved){document.getElementById('licenseInput').value=saved; api('license_check',{license_key:saved,device:S.device}).then(r=>{if(r.ok){S.licenseKey=saved;S.step='login';render();}else clearLicense()}).catch(()=>{});}
  refreshNoticeCount();
}
async function adminLoginPrompt(adminKey){const r=await api('admin_login',{admin_key:adminKey||'',admin_device:S.adminDevice});if(!r.ok){toast(r.msg||'Admin denied','err');return;}S.adminToken=r.admin_token;S.step='admin';renderAdmin();}
function adminApi(action,data={}){data.admin_token=S.adminToken;data.admin_device=S.adminDevice;return api(action,data)}
async function renderAdmin(){
  app.innerHTML='<div class="screen admin-screen"><div class="wrap admin-wrap"><section class="admin-shell"><header class="admin-top"><div><div class="admin-kicker">THANHAN LC79VIP · CONTROL CENTER</div><div class="brand admin-brand" id="adminSecretTitleAdmin">ADMIN PANEL</div><div class="brand-sub">LICENSE COMMAND · SECURE DEVICE LOCK</div></div><div class="admin-mark">7</div></header><div class="admin-actions"><button class="btn btn-soft" id="adminToTool">⚽ MỞ TOOL</button><button class="btn btn-soft" id="adminExit">ĐĂNG XUẤT</button></div><div class="admin-revenue"><span>DOANH THU HÔM NAY</span><strong id="adminEarn">Đang tải...</strong><small>Đơn đã được admin duyệt</small></div><div class="admin-create-lock" id="createAccessHint">🔐 KHU VỰC ADMIN · DUYỆT ĐƠN VÀ QUẢN LÝ KEY</div><section class="admin-create" id="createPanel"><div class="admin-section-title">TẠO LICENSE MỚI</div><div class="admin-create-row"><select id="newDuration" class="adminSelect"><option>1 giờ</option><option>1 ngày</option><option>3 ngày</option><option>1 tuần</option><option>1 tháng</option><option>Vĩnh Viễn</option><option>Tùy chỉnh số giờ</option></select><button class="btn" id="createKeyBtn">＋ TẠO KEY</button></div><div id="createdKey" class="msg"></div></section><div class="admin-grid"><section class="admin-section"><div class="admin-section-title">01 / DANH SÁCH LICENSE</div><div id="adminKeys" class="admin-list">Đang tải...</div></section><section class="admin-section"><div class="admin-section-title">02 / DUYỆT THANH TOÁN</div><div id="adminOrders" class="admin-list">Đang tải...</div></section></div><footer class="admin-foot">THANHAN LC79VIP ELITE · AUTHORIZED DEVICE ONLY</footer></section></div></div>';
  document.getElementById('adminToTool').onclick=()=>{S.step=(S.user&&S.authToken)?'main':(S.licenseKey?'login':'license');S.tab='main';render();};
  document.getElementById('adminExit').onclick=()=>{S.adminToken='';S.step='license';render();};
  document.getElementById('createKeyBtn').onclick=async()=>{
    if(!S.adminCreatePin){const pin=prompt('NHẬP MẬT KHẨU TẠO KEY');if(pin===null)return;S.adminCreatePin=pin;}
    let duration=document.getElementById('newDuration').value;
    if(duration==='Tùy chỉnh số giờ'){const hours=prompt('TẠO KEY CÓ THỜI HẠN BAO NHIÊU GIỜ? (1–8760)');if(hours===null)return;const n=parseInt(hours,10);if(!Number.isInteger(n)||n<1||n>8760){toast('Số giờ không hợp lệ','err');return;}duration=n+' giờ';}
    const r=await adminApi('admin_create_key',{duration,pin:S.adminCreatePin});
    if(r.ok){document.getElementById('createdKey').innerHTML='KEY MỚI: <b>'+esc(r.key)+'</b> <button data-copy="'+esc(r.key)+'">SAO CHÉP</button>';document.querySelector('#createdKey [data-copy]').onclick=()=>copyText(r.key);loadAdminData();}
    else {S.adminCreatePin='';toast(r.msg||'Lỗi tạo key','error');}
  };
  loadAdminData();
}
async function loadAdminData(){const r=await adminApi('admin_list');if(!r.ok){toast('Phiên admin hết hạn','err');S.step='license';render();return;}document.getElementById('adminEarn').textContent=fmt(r.earned_today)+'đ';
  document.getElementById('adminKeys').innerHTML=(r.keys||[]).map(k=>'<article class="admin-item"><div class="admin-item-head"><b>'+esc(k.key)+'</b><span class="admin-status '+(k.activated_at?'active':'unused')+'">'+(k.activated_at?'ĐÃ KÍCH HOẠT':'CHƯA KÍCH HOẠT')+'</span></div><div class="admin-meta"><span>Gói: '+esc(k.name)+'</span><span>Thời hạn: '+esc(k.duration||k.name)+'</span><span>Còn lại: '+(k.remaining===null?(k.activated_at?'Vĩnh viễn':'Chưa kích hoạt'):fmtTime(k.remaining))+'</span><span>Thiết bị: '+esc(k.device_id||'Chưa gắn')+'</span><span>IP: '+esc(k.ip_first||'—')+'</span></div><button class="admin-delete" data-del="'+k.id+'">XÓA KEY</button></article>').join('')||'<div class="admin-empty">Chưa có key nào</div>';
  document.querySelectorAll('[data-add-hours]').forEach(b=>b.onclick=async()=>{const raw=prompt('CỘNG BAO NHIÊU GIỜ? (1–8760)');if(raw===null)return;const hours=parseInt(raw,10);if(!Number.isInteger(hours)||hours<1||hours>8760){toast('Số giờ không hợp lệ','err');return;}const x=await adminApi('admin_add_key_hours',{id:b.dataset.addHours,hours});if(!x.ok){toast(x.msg||'Không thể cộng giờ','err');return;}toast('Đã cộng '+hours+' giờ','success');loadAdminData()});
  document.querySelectorAll('[data-del]').forEach(b=>b.onclick=async()=>{if(confirm('Xóa key này?')){await adminApi('admin_delete_key',{id:b.dataset.del});loadAdminData()}});
  document.getElementById('adminOrders').innerHTML=(r.orders||[]).map(o=>'<article class="admin-item"><div class="admin-item-head"><b>ĐƠN '+esc(o.id)+'</b><span class="admin-status '+(o.status==='approved'?'active':(o.status==='rejected'||o.status==='expired'?'inactive':'unused'))+'">'+esc(o.status)+'</span></div><div class="admin-meta"><span>Gói: '+esc(o.duration)+'</span><span>Thanh toán: '+fmt(o.amount)+'đ</span><span>Nội dung: '+esc(o.content)+'</span><span>IP: '+esc(o.buyer_ip||'—')+'</span></div>'+((o.status==='waiting_review'||o.status==='pending')?'<div class="admin-order-actions"><button class="admin-approve" data-approve="'+o.id+'">DUYỆT ĐƠN</button><button class="admin-delete" data-reject="'+o.id+'">TỪ CHỐI</button></div>':'')+(o.license_key?'<div class="admin-issued">KEY ĐÃ CẤP: <b>'+esc(o.license_key)+'</b></div>':'')+'</article>').join('')||'<div class="admin-empty">Chưa có đơn thanh toán</div>';
  document.querySelectorAll('[data-approve]').forEach(b=>b.onclick=async()=>{await adminApi('admin_review_order',{id:b.dataset.approve,decision:'approve'});loadAdminData()});document.querySelectorAll('[data-reject]').forEach(b=>b.onclick=async()=>{await adminApi('admin_review_order',{id:b.dataset.reject,decision:'reject'});loadAdminData()});
}
function fmtTime(sec){sec=Math.max(0,sec|0);const d=Math.floor(sec/86400),h=Math.floor(sec%86400/3600),m=Math.floor(sec%3600/60);return (d?d+' ngày ':'')+h+' giờ '+m+' phút';}
function copyText(t){if(navigator.clipboard)navigator.clipboard.writeText(t).then(()=>toast('Đã copy','success'));else{const x=document.createElement('textarea');x.value=t;document.body.appendChild(x);x.select();document.execCommand('copy');x.remove();toast('Đã copy','success')}}
async function renderBuy(){
  const plans=[['1 giờ',15000],['1 ngày',35000],['3 ngày',75000],['1 tuần',150000],['1 tháng',299000],['Vĩnh Viễn',499000]];
  app.innerHTML='<div class="screen purchase-screen"><div class="wrap purchase-wrap"><section class="purchase-card"><button class="purchase-back" id="buyBack">← QUAY LẠI</button><header class="purchase-head"><div class="purchase-emblem">7</div><div><div class="purchase-title">THANHAN LC79VIP</div><div class="purchase-sub">BẢNG GIÁ LICENSE · SIUUU EDITION</div></div></header><div class="purchase-plans">'+plans.map((p,i)=>'<button class="purchase-plan '+(i===2?'featured':'')+'" data-plan="'+p[0]+'"><span class="plan-duration">'+(i===2?'✦ 3 NGÀY':p[0].toUpperCase())+'</span><strong class="plan-price">'+fmt(p[1])+'đ</strong><span class="plan-buy">CHỌN GÓI <b>→</b></span></button>').join('')+'</div><div class="purchase-note">🔐 KEY gắn với thiết bị đầu tiên khi kích hoạt · Thời hạn bắt đầu từ lần kích hoạt đầu tiên · Gói Vĩnh Viễn không hết hạn.<br>Đơn thanh toán có hiệu lực chính xác 05 phút kể từ lúc tạo đơn.</div></section></div></div>';
  document.getElementById('buyBack').onclick=()=>{S.step='license';render()};
  document.querySelectorAll('[data-plan]').forEach(b=>b.onclick=()=>createPaymentOrder(b.dataset.plan));
}
async function createPaymentOrder(duration){
  const buttons=[...document.querySelectorAll('[data-plan]')];buttons.forEach(b=>b.disabled=true);
  try{
    const r=await api('payment_create',{duration,device:S.device});
    if(!r.ok){toast(r.msg||'Không tạo được đơn','err');buttons.forEach(b=>b.disabled=false);return;}
    S.currentOrder=r.order;
    let ids=[];try{ids=JSON.parse(localStorage.getItem('cr7_order_ids')||'[]')}catch(e){}
    ids.push(r.order.id);localStorage.setItem('cr7_order_ids',JSON.stringify([...new Set(ids)]));
    S.step='payment';renderPayment();
  }catch(e){toast('Không thể kết nối máy chủ thanh toán','err');buttons.forEach(b=>b.disabled=false);}
}
function renderPayment(){
  const o=S.currentOrder;
  if(!o){S.step='buy';renderBuy();return;}
  const qr='https://img.vietqr.io/image/TCB-8883862905-compact2.png'+'?amount='+encodeURIComponent(o.amount)+'&addInfo='+encodeURIComponent(o.content)+'&accountName='+encodeURIComponent('KHONG THANH AN')+'&purpose='+encodeURIComponent('MUA KEY LC79');
  app.innerHTML='<div class="screen purchase-screen"><div class="wrap purchase-wrap"><section class="purchase-card"><button class="purchase-back" id="paymentBack">← VỀ BẢNG GIÁ</button><header class="purchase-head"><div class="purchase-emblem">₫</div><div><div class="purchase-title">THANH TOÁN AN TOÀN</div><div class="purchase-sub">THANHAN LC79VIP · BANK TRANSFER · <a href="https://t.me/Thanhan8668" target="_blank" rel="noopener noreferrer">ADMIN TELEGRAM</a></div></div></header><div class="payment-summary"><div><span>GÓI ĐÃ CHỌN</span><div style="font-size:13px;font-weight:900;margin-top:5px">'+esc(o.duration)+'</div></div><strong>'+fmt(o.amount)+'đ</strong></div><div class="payment-qr"><img src="'+esc(qr)+'" alt="Mã QR thanh toán"></div><div class="payment-details"><div class="payment-line"><div><span class="payment-label">NGÂN HÀNG / CHỦ TÀI KHOẢN</span><strong class="payment-value">KHONG THANH AN</strong></div><button class="payment-copy" data-copy="KHONG THANH AN">COPY</button></div><div class="payment-line"><div><span class="payment-label">SỐ TÀI KHOẢN</span><strong class="payment-value">8883862905</strong></div><button class="payment-copy" data-copy="8883862905">COPY</button></div><div class="payment-line"><div><span class="payment-label">SỐ TIỀN CHUYỂN</span><strong class="payment-value">'+fmt(o.amount)+'đ</strong></div><button class="payment-copy" data-copy="'+o.amount+'">COPY</button></div><div class="payment-line"><div><span class="payment-label">NỘI DUNG CHUYỂN KHOẢN · BẮT BUỘC ĐÚNG</span><strong class="payment-value">'+esc(o.content)+'</strong></div><button class="payment-copy" data-copy="'+esc(o.content)+'">COPY</button></div></div><div class="payment-instruction">✅ QR ĐÃ ĐIỀN SẴN SỐ TIỀN + NỘI DUNG CHUYỂN KHOẢN.<br>1. Chỉ cần mở app ngân hàng và quét mã QR, không cần tự nhập lại.<br>2. Giữ nguyên chính xác nội dung chuyển khoản để hệ thống đối soát.<br>3. Sau khi chuyển khoản, nhấn nút xác nhận bên dưới. Admin sẽ kiểm tra và duyệt đơn.</div><div class="payment-timer" id="orderCountdown">Đơn thanh toán còn 05:00</div><button class="purchase-primary" id="sentBtn">✓ TÔI ĐÃ CHUYỂN KHOẢN</button><button class="purchase-alt" id="paymentNotice">XEM TRẠNG THÁI ĐƠN / THÔNG BÁO</button></section></div></div>';
  const qrImg=document.querySelector('.payment-qr img');if(qrImg)qrImg.addEventListener('error',()=>{const box=qrImg.parentElement;box.innerHTML='<div style="padding:18px;color:#9a6e24;font-size:11px;text-align:center">KHÔNG TẢI ĐƯỢC MÃ QR · VUI LÒNG DÙNG THÔNG TIN CHUYỂN KHOẢN</div>'},{once:true});
  document.getElementById('paymentBack').onclick=()=>{S.step='buy';renderBuy()};
  document.getElementById('paymentNotice').onclick=()=>{S.step='notifications';renderNotifications()};
  document.querySelectorAll('[data-copy]').forEach(b=>b.onclick=()=>copyText(b.dataset.copy));
  let serverRemaining=Number.isFinite(Number(o.remaining_seconds))?Math.max(0,Number(o.remaining_seconds)):300;
  let timerStart=(typeof performance!=='undefined'?performance.now():Date.now());let lastExpiryCheck=0;
  const timer=setInterval(()=>{
    const now=(typeof performance!=='undefined'?performance.now():Date.now());
    const elapsed=Math.floor((now-timerStart)/1000);
    const left=Math.max(0,serverRemaining-elapsed),el=document.getElementById('orderCountdown'),btn=document.getElementById('sentBtn');
    if(!el){clearInterval(timer);return;}
    if(left<=0){el.textContent='ĐANG KIỂM TRA HẠN ĐƠN VỚI MÁY CHỦ…';if(Date.now()-lastExpiryCheck<5000)return;lastExpiryCheck=Date.now();
      api('payment_list',{ids:JSON.stringify([o.id])}).then(check=>{const fresh=(check.orders||[])[0];if(!fresh)return;
        if(fresh.status==='pending'&&Number(fresh.remaining_seconds)>0){serverRemaining=Number(fresh.remaining_seconds);timerStart=(typeof performance!=='undefined'?performance.now():Date.now());el.textContent='ĐƠN THANH TOÁN CÒN '+String(Math.floor(serverRemaining/60)).padStart(2,'0')+':'+String(serverRemaining%60).padStart(2,'0');}
        else if(fresh.status==='waiting_review'){el.textContent='ĐÃ GỬI · CHỜ ADMIN DUYỆT';if(btn){btn.disabled=true;btn.textContent='ĐÃ GỬI · CHỜ ADMIN DUYỆT';}clearInterval(timer);}
        else if(fresh.status==='expired'){el.textContent='ĐƠN ĐÃ HẾT HẠN';if(btn)btn.disabled=true;clearInterval(timer);}
        else{el.textContent='ĐANG CHỜ XÁC NHẬN TỪ MÁY CHỦ…';}
      }).catch(()=>{el.textContent='CHƯA XÁC MINH ĐƯỢC HẠN ĐƠN · ĐANG THỬ LẠI';});
    } else {const m=Math.floor(left/60),sec=left%60;el.textContent='ĐƠN THANH TOÁN CÒN '+String(m).padStart(2,'0')+':'+String(sec).padStart(2,'0');}
  },1000);
  document.getElementById('sentBtn').onclick=async()=>{
    const btn=document.getElementById('sentBtn');btn.disabled=true;btn.textContent='ĐANG GỬI XÁC NHẬN...';
    try{const x=await api('payment_mark_sent',{id:o.id});if(x.ok){toast('Đã gửi yêu cầu. Admin sẽ duyệt đơn','success');btn.textContent='ĐÃ GỬI · CHỜ ADMIN DUYỆT';const cd=document.getElementById('orderCountdown');if(cd)cd.textContent='ĐÃ GỬI · ĐƠN ĐANG CHỜ ADMIN DUYỆT';clearInterval(timer);}
    else{toast(x.msg||'Không gửi được xác nhận','err');btn.disabled=false;btn.textContent='✓ TÔI ĐÃ CHUYỂN KHOẢN';}}
    catch(e){toast('Lỗi kết nối, vui lòng thử lại','err');btn.disabled=false;btn.textContent='✓ TÔI ĐÃ CHUYỂN KHOẢN';}
  };
}
async function refreshNoticeCount(){let ids=[];try{ids=JSON.parse(localStorage.getItem('cr7_order_ids')||'[]')}catch(e){}if(!ids.length)return;const r=await api('payment_list',{ids:JSON.stringify(ids)});const n=(r.orders||[]).filter(o=>o.status==='approved'||o.status==='rejected').length;const el=document.getElementById('noticeCount');if(el)el.textContent=n?'('+n+')':'';}
async function renderNotifications(){let ids=[];try{ids=JSON.parse(localStorage.getItem('cr7_order_ids')||'[]')}catch(e){}const r=await api('payment_list',{ids:JSON.stringify(ids)});const statusView=o=>{if(o.status==='approved'&&o.license_key)return '<div style="margin-top:9px;padding:12px;border-radius:12px;background:#e9f8f0;color:#14734e"><b>✓ THANH TOÁN ĐÃ ĐƯỢC DUYỆT</b><p style="margin:7px 0 3px">KEY CỦA BẠN:</p><b style="overflow-wrap:anywhere">'+esc(o.license_key)+'</b> <button data-copy="'+esc(o.license_key)+'">COPY KEY</button></div>';if(o.status==='rejected')return '<div style="margin-top:9px;padding:12px;border-radius:12px;background:#fff0f0;border:1px solid #f2caca;color:#b43c3c"><b>✕ THANH TOÁN ĐÃ BỊ TỪ CHỐI</b><p style="margin:6px 0 0">Đơn hàng không được duyệt. Hệ thống không cấp key cho đơn này. Vui lòng liên hệ Admin nếu bạn cần kiểm tra lại.</p></div>';if(o.status==='waiting_review')return '<p style="color:#a57924;font-weight:800">⏳ Đã gửi xác nhận · Đang chờ Admin kiểm tra</p>';if(o.status==='expired')return '<p style="color:#b43c3c;font-weight:800">⌛ Đơn đã hết hạn · Chưa được cấp key</p>';return '<p style="color:#75849a">Đơn đang chờ thanh toán · Chưa có key</p>';};app.innerHTML='<div class="screen"><div class="wrap"><div class="card glass neon" style="max-height:90vh;overflow:auto"><button class="back-btn" id="noticeBack">← Quay lại</button><div class="brand">🔔 HÒM THÔNG BÁO</div><div id="noticeItems">'+((r.orders||[]).map(o=>'<div class="stat" style="display:block;margin:10px 0"><b>'+esc(o.duration)+' · '+esc(o.id)+'</b><p>Trạng thái: <b>'+esc(o.status)+'</b></p>'+statusView(o)+'</div>').join('')||'Chưa có thông báo')+'</div></div></div></div>';document.getElementById('noticeBack').onclick=()=>{S.step='license';render()};document.querySelectorAll('[data-copy]').forEach(b=>b.onclick=()=>copyText(b.dataset.copy));}

function renderLogin() {
  app.innerHTML =
    '<div class="screen"><div class="wrap"><div class="card glass neon">' +
    '<img src="' + LOGO_URL + '" class="logo" onerror="this.style.display=\'none\'">' +
    '<div class="brand">THANHAN LC79VIP</div>' +
    '<div class="brand-sub">⚽ CRISTIANO RONALDO · ELITE ENGINE</div>' +
    '<div class="field"><label>👤 TÀI KHOẢN</label><input id="in_u" type="text" placeholder="Nhập tài khoản..." value="' + esc(S.user) + '"></div>' +
    '<div class="field"><label>🔒 MẬT KHẨU</label><input id="in_p" type="password" placeholder="••••••••"></div>' +
    '<button class="btn" id="btn_login"' + (S.loading?' disabled':'') + '>' + (S.loading?'ĐANG XÁC THỰC':'ĐĂNG NHẬP') + '</button>' +
    (S.error ? '<div class="msg err">⚠️ ' + esc(S.error) + '</div>' : '') +
    '<div class="foot"><b>THANHAN LC79VIP</b> · <a href="https://t.me/Thanhan8668" target="_blank" rel="noopener noreferrer">ADMIN TELEGRAM @Thanhan8668</a></div>' +
    '</div></div></div>';
  const loginLogo=document.querySelector('.card .logo');
  if(loginLogo){let logoTaps=0,logoReset=null;loginLogo.style.cursor='pointer';loginLogo.addEventListener('click',()=>{logoTaps++;clearTimeout(logoReset);logoReset=setTimeout(()=>{logoTaps=0},2600);if(logoTaps>=10){logoTaps=0;adminLoginPrompt(prompt('LC79 ADMIN ACCESS · NHẬP KEY ADMIN')||'');}});}
  document.getElementById('btn_login').onclick = doLogin;
  document.getElementById('in_p').onkeydown = e => { if (e.key === 'Enter') doLogin(); };
  document.getElementById('in_p').focus();
}

async function doLogin() {
  const u = document.getElementById('in_u').value.trim();
  const p = document.getElementById('in_p').value.trim();
  if (!u || !p) { S.error = 'Nhập đủ TK/MK'; render(); return; }
  S.loading = true; S.error = ''; render();
  try {
    const r = await api('verify', {user:u, pass:p, device:S.device, license_key:S.licenseKey});
    if (!r.ok) { S.loading = false; S.error = r.msg || 'Login fail'; render(); return; }
    Object.assign(S, {user:r.user, nickname:r.nickname, balance:r.balance, lastBalance:r.balance,
      config:r.config, history:r.history||[], betHistory:r.bet_history||r.history||[], authToken:r.auth_token,
      licenseInfo:r.license||null, licenseRemaining:r.license_remaining,
      workerAlive:!!r.worker_alive, loading:false});
    saveAuth(r.user, r.auth_token, r.nickname);
    S.step = (S.config.onboarded && S.config.base_bet > 0) ? 'main' : 'info';
    S.tab = 'main'; render(); startTick();
    toast('🌸 Chào Ông Chủ ' + r.nickname, 'gold');
  } catch (e) { S.loading = false; S.error = 'Lỗi: ' + e.message; render(); }
}

async function tryResume() {
  const saved = loadAuth();
  if (!saved || !saved.u || !saved.t) { render(); return; }
  try {
    const r = await api('resume', {user:saved.u, auth_token:saved.t});
    if (!r.ok) { clearAuth(); render(); return; }
    Object.assign(S, {user:r.user, nickname:r.nickname, balance:r.balance, lastBalance:r.balance,
      config:r.config, history:r.history||[], betHistory:r.bet_history||r.history||[], authToken:r.auth_token,
      licenseInfo:r.license||null, licenseRemaining:r.license_remaining,
      workerAlive:!!r.worker_alive, pendingPred:r.pending_pred, pendingSession:r.pending_session,
      pendingBetAmount:r.pending_bet_amount, pendingConf:r.pending_conf,
      aiDiagnostics:r.ai_diagnostics||null, aiTrainingCount:r.ai_training_count||0, aiModelStats:r.ai_model_stats||{},
      lastWsError:r.last_ws_error});
    S.step = (S.config.onboarded && S.config.base_bet > 0) ? 'main' : 'info';
    S.tab = 'main'; saveAuth(r.user, r.auth_token, r.nickname); render(); startTick();
  } catch (e) { clearAuth(); render(); }
}

function renderInfo() {
  const init = (S.nickname || '?')[0].toUpperCase();
  app.innerHTML =
    '<div class="screen"><div class="wrap"><div class="card glass neon">' +
    '<button class="close-btn" id="btn_close">✕</button>' +
    '<div class="avatar">' + esc(init) + '</div>' +
    '<div class="greet">ようこそ、お兄ちゃん</div>' +
    '<div class="name">' + esc(S.nickname) + '</div>' +
    '<div class="tag">ACCOUNT VERIFIED</div>' +
    '<div class="stat"><span class="lbl">💰 SỐ DƯ</span><span class="val">' + fmt(S.balance) + 'đ</span></div>' +
    '<div class="stat"><span class="lbl">🔑 TÀI KHOẢN</span><span class="val">' + esc(S.user) + '</span></div>' +
    '<div class="stat"><span class="lbl">📱 DEVICE</span><span class="val" style="font-size:11px;color:var(--pink-2)">' + esc(S.device) + '</span></div>' +
    '</div></div></div>';
  document.getElementById('btn_close').onclick = () => { S.step = 'base_bet'; render(); };
}

function renderBaseBet() {
  const bal = S.balance || 0;
  let sug = 10000;
  if (bal > 0) sug = Math.max(1000, Math.min(Math.floor(bal * 0.02 / 1000) * 1000, 100000));
  const val = S.setupBaseBet || sug;
  app.innerHTML =
    '<div class="screen"><div class="wrap"><div class="card glass neon">' +
    '<button class="back-btn" id="btn_back1">← Quay lại</button>' +
    '<div class="step">BƯỚC 1 / 2</div>' +
    '<div class="title">Vốn Cược Mỗi Tay</div>' +
    '<div class="sub">Số dư: <b style="color:var(--rose)">' + fmt(bal) + 'đ</b></div>' +
    '<div class="field"><label>💰 SỐ VỐN (VNĐ)</label><input id="in_base" type="number" inputmode="numeric" value="' + val + '" min="1000" step="1000"></div>' +
    '<button class="btn" id="btn_next1">TIẾP TỤC →</button>' +
    (S.error ? '<div class="msg err">⚠️ ' + esc(S.error) + '</div>' : '') +
    '<div class="hint">🛡️ Mức cược cố định · không gấp thếp sau chuỗi thua · thiếu vốn thì tự tạm dừng</div>' +
    '</div></div></div>';
  const inp = document.getElementById('in_base');
  inp.focus(); inp.select();
  document.getElementById('btn_back1').onclick = () => { S.step = 'info'; render(); };
  document.getElementById('btn_next1').onclick = () => {
    const v = parseInt(inp.value) || 0;
    if (v < 1000) { S.error = 'Vốn tối thiểu 1.000đ'; render(); return; }
    S.error = ''; S.setupBaseBet = v; S.step = 'target'; render();
  };
  inp.onkeydown = e => { if (e.key === 'Enter') document.getElementById('btn_next1').click(); };
}

function renderTarget() {
  const bal = S.balance || 0;
  let sug = 100000;
  if (bal > 0) sug = Math.max(10000, Math.floor(bal * 0.1 / 1000) * 1000 || 100000);
  const val = S.setupTarget || sug;
  app.innerHTML =
    '<div class="screen"><div class="wrap"><div class="card glass neon">' +
    '<button class="back-btn" id="btn_back2">← Quay lại</button>' +
    '<div class="step">BƯỚC 2 / 2</div>' +
    '<div class="title">Mục Tiêu Lợi Nhuận</div>' +
    '<div class="sub">Khi đạt mục tiêu, bot tự dừng.</div>' +
    '<div class="field"><label>🎯 MỤC TIÊU (VNĐ)</label><input id="in_target" type="number" inputmode="numeric" value="' + val + '" min="10000" step="10000"></div>' +
    '<button class="btn" id="btn_start"' + (S.loading?' disabled':'') + '>' + (S.loading?'ĐANG KHỞI ĐỘNG':'🌸 BẮT ĐẦU AUTO') + '</button>' +
    (S.error ? '<div class="msg err">⚠️ ' + esc(S.error) + '</div>' : '') +
    '<div class="hint"><b>🌸 AI ĐA TẦNG</b><br>' +
    '• Phân tích cầu, xu hướng và nhịp điệu nhiều lớp<br>' +
    '• Tự phát hiện bất thường & điều chỉnh chiến lược<br>' +
    '• Tự học từ lịch sử để tăng độ chính xác<br>' +
    '• Cược cố định, không gấp thếp; thiếu vốn thì tự tạm dừng<br>' +
    '• Đạt mục tiêu lợi nhuận → tự dừng an toàn</div>' +
    '</div></div></div>';
  const inp = document.getElementById('in_target');
  inp.focus(); inp.select();
  document.getElementById('btn_back2').onclick = () => { S.step = 'base_bet'; render(); };
  document.getElementById('btn_start').onclick = async () => {
    const v = parseInt(inp.value) || 0;
    if (v < 10000) { S.error = 'Mục tiêu tối thiểu 10.000đ'; render(); return; }
    S.error = ''; S.setupTarget = v; await startAuto();
  };
  inp.onkeydown = e => { if (e.key === 'Enter') document.getElementById('btn_start').click(); };
}

async function startAuto() {
  S.loading = true; render();
  try {
    const r = await api('setup', {user:S.user, base_bet:S.setupBaseBet, profit_stop:S.setupTarget});
    if (!r.ok) { S.loading = false; S.error = r.msg || 'Không bắt đầu được'; render(); return; }
    S.config = r.config; S.loading = false;
    S.step = 'main'; S.tab = 'main'; render(); startTick();
    toast('🌸 AUTO đã bật', 'success');
  } catch (e) { S.loading = false; S.error = 'Lỗi: ' + e.message; render(); }
}

function renderAnalysisPanel(){
  const d=S.aiDiagnostics||{};const evidence=d.evidence_level||'ĐANG THU THẬP';
  const fmtPct=v=>Number.isFinite(Number(v))?(Number(v)*100).toFixed(0)+'%':'—';
  const total=Object.keys(S.aiModelStats||{}).length;
  const ranked=Object.entries(S.aiModelStats||{}).filter(([k,v])=>(Number(v.seen)||0)>=3).map(([k,v])=>({name:k,hits:Number(v.hits)||0,seen:Number(v.seen)||0})).sort((a,b)=>(b.hits/b.seen)-(a.hits/a.seen)).slice(0,3);
  const leaders=ranked.length?ranked.map(x=>'<div class="analysis-leader"><span>'+esc(x.name.replace(/_/g,' ').toUpperCase())+'</span><b>'+x.hits+'/'+x.seen+'</b></div>').join(''):'<div class="analysis-muted">Đang tích lũy kết quả thật để xếp hạng mô hình.</div>';
  return '<section class="analysis-card glass"><div class="analysis-head"><div><small>CR7 · SESSION INTELLIGENCE</small><b>BỘ MÁY LC79 ADAPTIVE · THEO DÕI CẦU</b></div><span class="analysis-live">● LIVE</span></div>'+
    '<div class="analysis-grid"><div><small>PHIÊN ĐÃ HỌC</small><b>'+Number(S.aiTrainingCount||0).toLocaleString('vi-VN')+'</b></div><div><small>TÍN HIỆU ĐANG CHẠY</small><b>'+(total||Object.keys(d.votes||{}).reduce((a,k)=>a+Number(d.votes[k]||0),0))+'</b></div><div><small>DỮ LIỆU LỊCH SỬ</small><b>'+Number(d.history||0)+'</b></div><div><small>CHẤT LƯỢNG MẪU</small><b>'+esc(evidence)+'</b></div></div>'+
    '<div class="analysis-ranking"><small>GIẢI THÍCH TÍN HIỆU HIỆN TẠI</small>'+
    '<div class="analysis-leader"><span>Độ đồng thuận mô hình</span><b>'+fmtPct(d.vote_consensus)+'</b></div>'+
    '<div class="analysis-leader"><span>Nhịp gần nhất</span><b>'+esc(d.run_shape||'—')+'</b></div>'+
    '<div class="analysis-leader"><span>Chuỗi dài nhất</span><b>'+Number(d.longest_run||0)+' phiên</b></div>'+
    '<div class="analysis-leader"><span>20 phiên gần · Tài / Xỉu</span><b>'+Number(d.recent20_tai||0)+' / '+Number(d.recent20_xiu||0)+'</b></div>'+
    '<div class="analysis-leader"><span>Đánh giá tín hiệu</span><b>'+esc(d.confidence_label||'ĐANG TÍNH')+'</b></div>'+
    '<div class="analysis-leader"><span>Kiểm định dự báo lịch sử</span><b>'+fmtPct(d.walkforward_accuracy)+'</b></div>'+
    '<div class="analysis-leader"><span>Trạng thái tín hiệu</span><b>'+esc(d.signal_state||'ĐANG TÍNH')+'</b></div>'+
    '<div class="analysis-leader"><span>Điểm tín hiệu nội bộ</span><b>'+Number(d.signal_score||0)+'/85</b></div>'+
    '<div class="analysis-leader"><span>Cảnh báo dữ liệu</span><b>'+esc((d.risk_flags||[]).join(' · ')||'KHÔNG CÓ')+'</b></div></div>'+
    '<div class="analysis-foot">* Điểm tín hiệu 55–85 là thang điểm nội bộ, không phải xác suất thắng. Kiểm định lịch sử không bảo đảm kết quả tương lai. Mô hình tự điều chỉnh sau khi API xác nhận kết quả từng phiên; các mô hình tương quan không phải bằng chứng độc lập.</div></section>';
}

function fmtLicenseTime(sec){
  if(sec===null || sec===undefined || Number(sec)===0) return 'VĨNH VIỄN';
  sec=Math.max(0,Number(sec)||0);
  const d=Math.floor(sec/86400); sec%=86400;
  const h=Math.floor(sec/3600); sec%=3600;
  const m=Math.floor(sec/60);
  return (d?d+' ngày ':'')+(h?h+' giờ ':'')+(m+' phút');
}
function licenseMiniCard(){
  const remain=S.licenseRemaining;
  const lic=S.licenseInfo||{};
  return '<div class="license-mini glass">'+
    '<div><small>🔑 KEY LC79</small><b>'+esc(lic.name||lic.duration||'ĐANG HOẠT ĐỘNG')+'</b></div>'+
    '<div class="license-remain">'+fmtLicenseTime(remain)+'</div>'+
    '<button id="miniBuyKey" class="mini-buy">MUA KEY</button>'+
  '</div>';
}


function renderDeepAnalytics(){
  const hist=(S.history||[]);
  const rows=hist.filter(h=>h && (h.result==='TAI'||h.result==='XIU'));
  const n=rows.length, tai=rows.filter(h=>h.result==='TAI').length, xiu=n-tai;
  const pct=v=>n?((v/n)*100).toFixed(1)+'%':'—';
  const seq=rows.map(h=>h.result==='TAI'?'T':'X').reverse();
  let flips=0; for(let i=1;i<seq.length;i++) if(seq[i]!==seq[i-1]) flips++;
  const flipRate=seq.length>1?(flips/(seq.length-1))*100:0;
  let streak=0,last=seq[seq.length-1]||''; if(last){for(let i=seq.length-1;i>=0&&seq[i]===last;i--)streak++;}
  const windows=[5,10,20,30,50];
  const winCards=windows.map(w=>{
    const a=seq.slice(-Math.min(w,seq.length)), t=a.filter(x=>x==='T').length, xx=a.length-t;
    return '<div class="deep-stat"><small>'+w+' PHIÊN</small><b>Tài '+(a.length?((t/a.length)*100).toFixed(0):0)+'%</b><span>Xỉu '+(a.length?((xx/a.length)*100).toFixed(0):0)+'%</span></div>';
  }).join('');
  const totals=rows.map(h=>{const d=(h.dices||[]).map(Number).filter(x=>Number.isFinite(x));return d.length?d.reduce((a,b)=>a+b,0):null;}).filter(x=>x!==null);
  const avg=totals.length?(totals.reduce((a,b)=>a+b,0)/totals.length).toFixed(2):'—';
  const min=totals.length?Math.min(...totals):'—', max=totals.length?Math.max(...totals):'—';
  const odd=totals.filter(x=>x%2===1).length, even=totals.length-odd;
  let entropy='—'; if(n){const p=tai/n,q=xiu/n;entropy=((p?-(p*Math.log2(p)):0)+(q?-(q*Math.log2(q)):0)).toFixed(3);}
  const recent=seq.slice(-20);
  const blocks=recent.map((v,i)=>'<i class="'+(v==='T'?'t':'x')+'">'+v+'</i>').join('');
  const transitions={TT:0,TX:0,XT:0,XX:0};
  for(let i=1;i<seq.length;i++) transitions[seq[i-1]+seq[i]]++;
  const transitionTotal=Math.max(1,Object.values(transitions).reduce((a,b)=>a+b,0));
  const transitionRows=Object.entries(transitions).map(([k,v])=>'<div class="deep-check"><span>'+({TT:'Tài → Tài',TX:'Tài → Xỉu',XT:'Xỉu → Tài',XX:'Xỉu → Xỉu'}[k])+'</span><b>'+v+' · '+(v/transitionTotal*100).toFixed(1)+'%</b></div>').join('');
  const recentRuns=[]; for(let i=0;i<seq.length;i++){if(i===0||seq[i]!==seq[i-1])recentRuns.push({side:seq[i],len:1});else recentRuns[recentRuns.length-1].len++;}
  const runShape=recentRuns.slice(-8).map(r=>(r.side==='T'?'T':'X')+r.len).join(' · ')||'Chưa đủ dữ liệu';
  return '<div class="deep-wrap">'+
    '<section class="deep-hero glass"><div><small>LC79 · DATA LAB</small><h2>PHÂN TÍCH CHUYÊN SÂU</h2><p>Thống kê mô tả nhiều tầng từ lịch sử phiên. Không đưa khuyến nghị đặt cược.</p></div><span class="deep-badge">ANALYTICS ONLY</span></section>'+
    '<section class="deep-grid">'+
      '<div class="deep-card glass"><small>MẪU DỮ LIỆU</small><b>'+n+'</b><span>phiên hợp lệ</span></div>'+
      '<div class="deep-card glass"><small>TÀI</small><b>'+tai+'</b><span>'+pct(tai)+'</span></div>'+
      '<div class="deep-card glass"><small>XỈU</small><b>'+xiu+'</b><span>'+pct(xiu)+'</span></div>'+
      '<div class="deep-card glass"><small>ĐẢO CHIỀU</small><b>'+flipRate.toFixed(1)+'%</b><span>tỷ lệ chuyển trạng thái</span></div>'+
    '</section>'+
    '<section class="deep-card wide glass"><div class="deep-title"><b>📊 CỬA SỔ THỐNG KÊ</b><span>5 / 10 / 20 / 30 / 50</span></div><div class="deep-window-grid">'+winCards+'</div></section>'+
    '<section class="deep-card wide glass"><div class="deep-title"><b>🧩 CHUỖI 20 PHIÊN GẦN NHẤT</b><span>'+ (last==='T'?'Tài':'Xỉu') +' · chuỗi '+streak+'</span></div><div class="deep-seq">'+(blocks||'<span class="analysis-muted">Chưa đủ dữ liệu</span>')+'</div></section>'+
    '<section class="deep-card wide glass"><div class="deep-title"><b>🧠 BẢN ĐỒ CẦU & NHỊP PHIÊN</b><span>Thống kê mô tả</span></div>'+
    '<div class="deep-check"><span>Cấu trúc nhịp gần nhất</span><b>'+runShape+'</b></div>'+
    '<div class="deep-check"><span>Độ dài chuỗi hiện tại</span><b>'+streak+' phiên · '+(last==='T'?'Tài':'Xỉu')+'</b></div>'+
    '<div class="deep-check"><span>Chuỗi dài nhất trong mẫu</span><b>'+Math.max(0,...recentRuns.map(r=>r.len))+' phiên</b></div>'+
    '<div class="deep-subtitle">TẦN SUẤT CHUYỂN TIẾP</div>'+transitionRows+
    '<div class="deep-note">Tần suất phản ánh dữ liệu đã xảy ra, không đảm bảo phiên kế tiếp lặp lại mẫu.</div></section>'+
    '<section class="deep-grid">'+
      '<div class="deep-card glass"><small>ENTROPY</small><b>'+entropy+'</b><span>mức phân tán Tài/Xỉu</span></div>'+
      '<div class="deep-card glass"><small>TỔNG ĐIỂM TB</small><b>'+avg+'</b><span>từ dữ liệu xúc xắc</span></div>'+
      '<div class="deep-card glass"><small>MIN / MAX</small><b>'+min+' / '+max+'</b><span>tổng điểm quan sát</span></div>'+
      '<div class="deep-card glass"><small>CHẴN / LẺ</small><b>'+even+' / '+odd+'</b><span>trên dữ liệu có tổng điểm</span></div>'+
    '</section>'+
    '<section class="deep-card wide glass"><div class="deep-title"><b>🔎 KIỂM TRA CHẤT LƯỢNG DỮ LIỆU</b></div>'+
      '<div class="deep-check"><span>Phiên có kết quả Tài/Xỉu</span><b>'+n+'</b></div>'+
      '<div class="deep-check"><span>Phiên có dữ liệu xúc xắc</span><b>'+totals.length+'</b></div>'+
      '<div class="deep-check"><span>Độ phủ cửa sổ 50 phiên</span><b>'+Math.min(100,Math.round((n/50)*100))+'%</b></div>'+
      '<div class="deep-note">Các chỉ số chỉ mô tả dữ liệu lịch sử; không phải xác suất thắng và không dùng để khuyến nghị mức cược.</div>'+
    '</section></div>';
}
function renderAnalytics(){
  app.innerHTML='<div class="screen"><div class="header glass"><div class="hbrand"><h1>NEXUS DATA LAB</h1><small>PHÂN TÍCH CHUYÊN SÂU</small></div><div class="hact"><button class="act" id="deepRefresh" title="Làm mới">↻</button></div></div><div class="scroll">'+renderDeepAnalytics()+'</div><div class="nav"><button class="nav-btn" id="nav_main">🌸 Chính</button><button class="nav-btn" id="nav_hist">📜 Lịch sử</button><button class="nav-btn on">📊 Phân tích</button></div></div>';
  document.getElementById('nav_main').onclick=()=>{S.tab='main';render();};
  document.getElementById('nav_hist').onclick=()=>{S.tab='history';render();};
  document.getElementById('deepRefresh').onclick=()=>renderAnalytics();
}

function renderMain() {
  const p = S.pendingPred || null;
  let predCls = 'wait';
  if (p === 'Tài') predCls = 'tai';
  else if (p === 'Xỉu') predCls = 'xiu';
  const predTxt = p || 'ĐANG CHỜ';
  const lastH = (S.history||[]).find(h=>h&&h.result&&h.result!=='—') || null;
  let betTxt = '—';
  if (S.pendingBetAmount) betTxt = fmt(S.pendingBetAmount) + 'đ';
  else if (Number(S.config.base_bet) > 0) betTxt = fmt(S.config.base_bet) + 'đ';

  const baseBetDisplay = Number(S.config.base_bet || 0);
  const modeText = baseBetDisplay > 0 ? 'MỨC CỐ ĐỊNH' : '—';

  const shownConf = S.pendingConf || null;
  const confBadge = (shownConf && p)
    ? '<div class="conf-badge">🎯 ' + 'ĐỘ TIN CẬY ' + shownConf + '%</div>' : '';

const cheatBadge = lastH && lastH.conf && lastH.conf >= 85 && lastH.win
    ? '<div class="cheat-badge">⚡</div>' : '';

  const profit = S.stats.profit || 0;
  const target = S.config.profit_stop || 0;
  let progressPct = 0;
  if (target > 0) progressPct = Math.min(100, Math.max(0, (profit/target)*100));
  let progressCard = '';
  if (target > 0) {
    progressCard = '<div class="prog glass">' +
      '<div class="prog-lbl"><span>🎯 MỤC TIÊU</span><b>' + fmt(profit) + ' / ' + fmt(target) + ' đ</b></div>' +
      '<div class="prog-bar"><div class="prog-fill" style="width:' + progressPct + '%"></div></div></div>';
  }

  let wsWarn = '';
  if (S.lastWsError) {
    wsWarn = '<div class="msg err" style="margin-top:8px;font-size:11px">⚠️ ' + esc(S.lastWsError) + '</div>';
  }

  const aliveDot = S.workerAlive
    ? '<div class="pulse-dot" title="Worker đang chạy"></div>'
    : '<div class="pulse-dot off" title="Worker tắt"></div>';

  app.innerHTML =
    '<div class="screen">' +
    '<div class="header glass">' +
    '<img src="' + LOGO_URL + '" class="hlogo" onerror="this.style.display=\'none\'">' +
    '<div class="hbrand"><h1>THANHAN <span style="color:var(--cyan)">NEXUS</span></h1><small>⚽ ' + esc(S.nickname) + '</small></div>' +
    '<div class="hact">' + aliveDot +
    '<button class="act" id="btn_bet_toggle" title="Bật hoặc tắt đặt cược" style="background:' + ((S.config.auto && !S.config.paused) ? 'linear-gradient(135deg,#a83248,#e35d72)' : 'linear-gradient(135deg,#137b58,#25b982)') + ';color:#fff;border:1px solid rgba(255,255,255,.22);font-size:10px;padding:8px 10px;border-radius:12px;white-space:nowrap">' + ((S.config.auto && !S.config.paused) ? '⏸ TẮT CƯỢC' : '▶ BẬT CƯỢC') + '</button>' +
    '<button class="act logout" id="btn_logout" title="Đăng xuất">⏏</button>' +
    '</div></div>' +
    '<div class="scroll">' +
    '<div class="bal-card glass"><div class="bal-lbl">SỐ DƯ HIỆN TẠI</div>' +
    '<span class="bal-val" id="bal_val">' + fmt(S.balance) + '</span><span class="bal-suf">đ</span></div>' +
    licenseMiniCard() +
    '<section class="result-hero glass result-terminal-v2">' +
      '<div class="result-topline"><span class="live-pill">◉ SIGNAL TERMINAL / V2</span><span class="session-pill" id="live_session">PHIÊN #' + (S.pendingSession || '—') + '</span></div>' +
      '<div class="result-mainline"><div><div class="result-kicker" id="result_kicker">' + (p ? 'KHUYẾN NGHỊ PHÂN TÍCH' : 'ĐANG ĐỒNG BỘ PHIÊN') + '</div><div class="res-val ' + predCls + '" id="pred_val">' + predTxt + '</div></div>' +
      '<div class="result-orb ' + predCls + '" id="result_orb">' + (p==='Tài'?'TÀI':p==='Xỉu'?'XỈU':'—') + '</div></div>' +
      confBadge +
      '<div class="signal-note">Điểm tín hiệu phản ánh mức đồng thuận của mô hình và chất lượng dữ liệu, không phải xác suất thắng.</div>' +
      '<div class="result-stats"><div><small>PHIÊN</small><b>' + (S.pendingSession || '—') + '</b></div><div><small>TRẠNG THÁI</small><b>' + (S.workerAlive?'ĐANG CHẠY':'TẠM DỪNG') + '</b></div><div><small>LỊCH SỬ</small><b>' + (S.history||[]).length + '</b></div></div>' +
      '<div class="out ' + (lastH?'show':'') + '" id="outcome_box">' + (lastH ? renderOutcome(lastH) : '<div class="out-placeholder">Kết quả mới sẽ xuất hiện tại đây</div>') + '</div>' +
    '</section>' +
    '<section class="lobby-insight glass">' +
      (function(){const hs=(S.history||[]).filter(h=>h&&h.win!==null&&h.win!==undefined).slice(0,10);const good=hs.filter(h=>h.win===true||h.win===1||h.win==='1').length;const pct=hs.length?Math.round(good/hs.length*100):0;const streak=(()=>{if(!hs.length)return '—';const v=!!hs[0].win;let n=0;for(const h of hs){if(!!h.win!==v)break;n++;}return (v?'Đúng ':'Sai ')+n+' phiên';})();const chips=hs.slice(0,10).reverse().map(h=>'<i class="'+((h.win===true||h.win===1||h.win==='1')?'hit':'miss')+'" title="'+esc(h.session||'')+'"></i>').join('');return '<div class="lobby-insight-head"><div><small>LC79 · QUICK INSIGHT</small><b>Tổng quan gần đây</b></div><span class="lobby-live">● LIVE</span></div><div class="lobby-insight-grid"><div><small>ĐÚNG 10 PHIÊN GẦN</small><strong>'+good+'<em>/'+hs.length+'</em></strong></div><div><small>TỶ LỆ GẦN</small><strong>'+pct+'<em>%</em></strong></div><div><small>CHUỖI HIỆN TẠI</small><strong class="streak-text">'+esc(streak)+'</strong></div></div><div class="lobby-dots">'+(chips||'<span>Chưa có đủ dữ liệu dự báo đã chốt</span>')+'</div><div class="lobby-foot">Thống kê từ dự báo đã có kết quả · Không đại diện cho xác suất phiên tiếp theo</div>';})() +
    '</section>' +
    '<section class="lobby-control glass">' +
      '<div class="lobby-control-head"><div><small>CONTROL CENTER · LC79</small><b>Bảng điều khiển nhanh</b></div><span class="control-state '+(S.workerAlive?'online':'offline')+'">'+(S.workerAlive?'● ĐANG KẾT NỐI':'● TẠM NGẮT')+'</span></div>' +
      '<div class="lobby-control-grid">' +
        '<div class="lobby-control-item"><span class="control-icon">◷</span><div><small>PHIÊN ĐANG THEO DÕI</small><b>#'+esc(S.pendingSession || '—')+'</b></div></div>' +
        '<div class="lobby-control-item"><span class="control-icon">▤</span><div><small>DỮ LIỆU ĐÃ GHI</small><b>'+((S.history||[]).length)+' phiên</b></div></div>' +
        '<div class="lobby-control-item"><span class="control-icon">◈</span><div><small>CHẾ ĐỘ HIỆN TẠI</small><b>'+(S.config.auto&&!S.config.paused?'Tự động':'Tạm dừng')+'</b></div></div>' +
        '<div class="lobby-control-item"><span class="control-icon">⌁</span><div><small>TRẠNG THÁI TÍN HIỆU</small><b>'+(p?('Đã có '+esc(predTxt)):'Đang chờ dữ liệu')+'</b></div></div>' +
      '</div>' +
      '<div class="lobby-shortcuts"><button type="button" id="lobby_history_btn">▤ XEM LỊCH SỬ</button><button type="button" id="lobby_analytics_btn">◈ PHÂN TÍCH CHI TIẾT</button></div>' +
      '<div class="lobby-control-note">Các lối tắt chỉ mở trang theo dõi hoặc chuyển sang chế độ không đặt cược; không tự tạo lệnh cược.</div>' +
    '</section>' +
    '<section class="bet-card modern-bet glass bet-console-v2">' +
      '<div class="bet-card-head"><div><div class="bet-lbl">KHU VỰC GIAO DỊCH</div><div class="bet-note">Hiển thị mức cược đã cài đặt; chỉ hạ khi số dư không đủ</div></div><span class="safe-chip">ANALYTICS</span></div>' +
      '<div class="bet-metrics"><div><small>MỨC VÀO LỆNH</small><strong id="bet_val">' + betTxt + '</strong></div><div><small>CHẾ ĐỘ</small><strong id="mode_val">' + modeText + '</strong></div><div><small>MỤC TIÊU</small><strong>' + (target>0?fmt(target)+'đ':'—') + '</strong></div></div>' +
    '</section>' + progressCard + renderAnalysisPanel() + wsWarn +
    '</div>' +
    '<div class="nav">' +
    '<button class="nav-btn on" id="nav_main">🌸 Chính</button>' +
    '<button class="nav-btn" id="nav_hist">📜 Lịch sử</button>' +
    '<button class="nav-btn" id="nav_analytics">📊 Phân tích</button>' +
    '</div></div>';

  document.getElementById('nav_main').onclick = () => { S.tab = 'main'; render(); };
  document.getElementById('nav_hist').onclick = () => { S.tab = 'history'; render(); };
  document.getElementById('nav_analytics').onclick = () => { S.tab = 'analytics'; render(); };
  const lobbyHistory=document.getElementById('lobby_history_btn');
  if(lobbyHistory) lobbyHistory.onclick=()=>{S.tab='history';render();};
  const lobbyAnalytics=document.getElementById('lobby_analytics_btn');
  if(lobbyAnalytics) lobbyAnalytics.onclick=()=>{S.tab='analytics';render();};
  document.getElementById('btn_bet_toggle').onclick = toggleBetting;
  document.getElementById('btn_logout').onclick = doLogout;
  const miniBuy=document.getElementById('miniBuyKey');
  if(miniBuy) miniBuy.onclick=()=>{S.step='buy';renderBuy()};

  if (p && S.lastPredSeen !== p) {
    S.lastPredSeen = p;
    setTimeout(() => sparkleAround(document.getElementById('pred_val')), 100);
  }
  if (S.lastBalance !== S.balance) {
    const from = S.lastBalance, to = S.balance;
    S.lastBalance = to;
    setTimeout(() => animateBalance(document.getElementById('bal_val'), from, to), 50);
  }
}

function renderOutcome(h) {
  if (!h) return '';
  const settled = h.win === true || h.win === false;
  const win = h.win === true;
  const cls = h.jackpot ? 'jp' : (win ? 'win' : (h.win === false ? 'lose' : 'observe'));
  const label = h.jackpot ? 'JACKPOT' : (settled ? (win ? 'HÚP' : 'GÃY') : 'KẾT QUẢ');
  const predTxt = h.pred === 'Tài' || h.pred === 'TAI' || h.pred === 'T' ? 'TÀI' : h.pred === 'Xỉu' || h.pred === 'XIU' || h.pred === 'X' ? 'XỈU' : '—';
  const resTxt = h.result === 'TAI' || h.result === 'Tài' || h.result === 'T' ? 'TÀI' : h.result === 'XIU' || h.result === 'Xỉu' || h.result === 'X' ? 'XỈU' : '—';
  const amount = Number(h.amount) || 0;
  const profit = h.profit !== undefined && h.profit !== null ? Number(h.profit) : (settled ? (win ? amount * 0.98 : -amount) : 0);
  const pl = settled ? ((profit > 0 ? '+' : profit < 0 ? '−' : '') + fmt(Math.abs(profit)) + 'đ') : '—';
  const dice = (h.dices||[]).join(' · ');
  return '<div class="out-modern '+cls+'">' +
    '<div class="out-head"><span class="out-status">'+label+'</span><span class="out-session">#'+esc(h.session||'—')+'</span></div>' +
    '<div class="out-compact-main"><span class="out-side '+(predTxt==='TÀI'?'tai':'xiu')+'">'+predTxt+'</span><span class="out-arrow">→</span><span class="out-side '+(resTxt==='TÀI'?'tai':'xiu')+'">'+resTxt+'</span><span class="out-sep"></span><span class="out-money">'+(amount?fmt(amount)+'đ':'—')+'</span><strong class="out-pl">'+pl+'</strong></div>' +
    (dice ? '<div class="out-dice-mini">🎲 '+esc(dice)+'</div>' : '') +
    '<div class="out-time">'+esc(h.ts||'')+'</div>' +
    '</div>';
}
async function doKill() {
  if (!confirm('🛑 TẮT AUTO?')) return;
  try {
    await api('kill', {user:S.user});
    S.config.auto = false; S.config.paused = true; 
    S.pendingPred = null; S.pendingSession = null; S.pendingBetAmount = null; S.pendingConf = null;
    toast('🛑 ĐÃ DỪNG', 'error'); render();
  } catch (e) { toast('Lỗi: ' + e.message, 'error'); }
}

async function doLogout() {
  if (!confirm('🚪 ĐĂNG XUẤT?')) return;
  try {
    await api('logout', {user:S.user});
    clearAuth();
    Object.assign(S, {step:'login', user:'', nickname:'', balance:0, authToken:'', history:[], betHistory:[],
      stats:{}, pendingPred:null, pendingSession:null, config:{}});
    render(); toast('Đã đăng xuất', 'gold');
  } catch (e) { toast('Lỗi: ' + e.message, 'error'); }
}

function formatHistoryTime(h) {
  // New records: use the exact Unix timestamp and display in Vietnam time.
  if (h && h.ts_unix) {
    try {
      return new Intl.DateTimeFormat('vi-VN', { timeZone:'Asia/Ho_Chi_Minh', hour:'2-digit', minute:'2-digit', second:'2-digit', day:'2-digit', month:'2-digit', hour12:false }).format(new Date(Number(h.ts_unix)*1000)).replace(',', '');
    } catch(e) {}
  }
  // Legacy records were saved from a UTC server; convert the old H:i:s d/m string to UTC+7.
  const raw=String(h&&h.ts||'').trim();
  const m=raw.match(/^(\d{2}):(\d{2}):(\d{2})\s+(\d{2})\/(\d{2})$/);
  if(m){
    try {
      const y=new Date().getFullYear();
      const d=new Date(Date.UTC(y, Number(m[5])-1, Number(m[4]), Number(m[1]), Number(m[2]), Number(m[3])));
      return new Intl.DateTimeFormat('vi-VN', { timeZone:'Asia/Ho_Chi_Minh', hour:'2-digit', minute:'2-digit', second:'2-digit', day:'2-digit', month:'2-digit', hour12:false }).format(d).replace(',', '');
    } catch(e) {}
  }
  return raw || '—';
}

function renderHistory() {
  const allHist = (S.betHistory && S.betHistory.length ? S.betHistory : (S.history || []));
  const hist = allHist.filter(h => h && (h.win === true || h.win === false)).slice(0, 12);
  const validSide = v => ['Tài','T','TAI'].includes(String(v||'')) ? 'T' : (['Xỉu','X','XIU'].includes(String(v||'')) ? 'X' : null);
  const wins = hist.filter(h => h.win === true).length;
  const losses = hist.length - wins;
  const profitLoss = hist.reduce((a,h) => {
    if (h.profit !== undefined && h.profit !== null) return a + Number(h.profit || 0);
    const amount = Number(h.amount || 0);
    return a + (h.win === true ? amount * 0.98 : -amount);
  }, 0);
  const plClass = profitLoss > 0 ? 'profit' : profitLoss < 0 ? 'loss' : 'neutral';
  const plText = (profitLoss > 0 ? '+' : profitLoss < 0 ? '−' : '') + fmt(Math.abs(profitLoss)) + 'đ';
  const accuracy = hist.length ? (wins / hist.length * 100).toFixed(1) + '%' : '—';

  let body;
  if (!hist.length) {
    body = '<div class="empty-modern"><div class="empty-icon">◌</div><div class="title">Chưa có cược</div><div class="sub">Phiên đã chốt sẽ tự xuất hiện.</div></div>';
  } else {
    body = '<div class="history-list">' + hist.map((h,i) => {
      const win = h.win === true;
      const predSide = validSide(h.pred), resSide = validSide(h.result);
      const pred = predSide === 'T' ? 'T' : predSide === 'X' ? 'X' : '—';
      const res = resSide === 'T' ? 'T' : resSide === 'X' ? 'X' : '—';
      const amount = Number(h.amount) || 0;
      const profit = h.profit !== undefined && h.profit !== null ? Number(h.profit) : (win ? amount * 0.98 : -amount);
      const profitText = (profit > 0 ? '+' : profit < 0 ? '−' : '') + fmt(Math.abs(profit));
      return '<article class="history-card compact '+(win?'win':'lose')+'">' +
        '<div class="history-index">#'+esc(h.session||'—')+'</div>' +
        '<div class="history-main"><div class="history-head"><b>'+pred+' → '+res+'</b><span>'+esc(formatHistoryTime(h))+'</span></div>' +
        '<div class="history-meta"><span>'+fmt(amount)+'đ</span><span class="mini-status '+(win?'good':'bad')+'">'+(win?'HÚP':'GÃY')+'</span></div></div>' +
        '<div class="history-delta"><strong>'+profitText+'đ</strong></div>' +
      '</article>';
    }).join('') + '</div>';
  }

  app.innerHTML='<div class="screen history-screen">' +
    '<div class="history-headbar glass"><div><div class="eyebrow">LC79 · BET LOG</div><h2>Lịch sử cược</h2><p>Chỉ hiển thị các phiên đã đặt · gọn và dễ theo dõi.</p></div><div class="history-count">'+hist.length+'<small>PHIÊN</small></div></div>' +
    '<div class="history-summary accuracy-summary">' +
      '<div class="accuracy-good"><small>HÚP</small><b>'+wins+'</b></div>' +
      '<div class="accuracy-bad"><small>GÃY</small><b>'+losses+'</b></div>' +
      '<div class="pl-card '+plClass+'"><small>LÃI / LỖ</small><b>'+plText+'</b><em>'+accuracy+' chính xác</em></div>' +
    '</div>' +
    '<div class="h-scroll history-scroll-v2">'+body+'</div>' +
    '<div class="nav"><button class="nav-btn" id="nav_main">⌂ Chính</button><button class="nav-btn on" id="nav_hist">▣ Lịch sử</button><button class="nav-btn" id="nav_analytics">◈ Phân tích</button></div></div>';
  document.getElementById('nav_main').onclick=()=>{S.tab='main';render()};
  document.getElementById('nav_hist').onclick=()=>{S.tab='history';render()};
  document.getElementById('nav_analytics').onclick=()=>{S.tab='analytics';render()};
}
// API helper
async function api(action, data) {
  const url = '?action=' + action;
  const body = new URLSearchParams();
  if (data) for (const k in data) if (data[k] !== undefined && data[k] !== null) body.append(k, data[k]);
  if (S.authToken) body.append('auth_token', S.authToken);
  const r = await fetch(url, {method:'POST', body, headers:{'Content-Type':'application/x-www-form-urlencoded'}});
  return r.json();
}

// Tick loop — refresh status periodically
let tickTimer = null;
function updateLiveMain(refreshAnalysis=true){
  if(S.step!=='main')return;
  const p=S.pendingPred||null, pred=document.getElementById('pred_val');
  if(pred){pred.textContent=p||'ĐANG CHỜ';pred.className='res-val '+(p==='Tài'?'tai':(p==='Xỉu'?'xiu':'wait'));}
  const orb=document.getElementById('result_orb');if(orb){orb.textContent=p==='Tài'?'TÀI':p==='Xỉu'?'XỈU':'—';orb.className='result-orb '+(p==='Tài'?'tai':(p==='Xỉu'?'xiu':'wait'));}
  const sess=document.getElementById('live_session');if(sess)sess.textContent='PHIÊN #'+(S.pendingSession||'—');
  const kicker=document.getElementById('result_kicker');if(kicker)kicker.textContent=p?'TÍN HIỆU HIỆN TẠI':'ĐANG CHỜ DỮ LIỆU';
  const bal=document.getElementById('bal_val');if(bal)bal.textContent=fmt(S.balance);
  const bet=document.getElementById('bet_val');if(bet)bet.textContent=(S.pendingBetAmount?fmt(S.pendingBetAmount)+'đ':'—');
  const out=document.getElementById('outcome_box');
  if(out&&S.history){
    // Ưu tiên phiên cược vừa chốt để bảng HÚP/GÃY phản ánh đúng tiền cược.
    // Nếu chưa có phiên cược thì mới hiển thị kết quả tham khảo.
    const betRows = (S.betHistory && S.betHistory.length ? S.betHistory : S.history);
    const latestBet=betRows.find(h=>h && (h.win === true || h.win === false) && h.result && h.result!=='—');
    const latestResult=latestBet || S.history.find(h=>h&&h.result&&h.result!=='—');
    if(latestResult){out.classList.add('show');out.innerHTML=renderOutcome(latestResult);}
  }
  const panel=document.querySelector('.analysis-card');if(refreshAnalysis&&panel){const wrap=document.createElement('div');wrap.innerHTML=renderAnalysisPanel();const fresh=wrap.firstElementChild;if(fresh)panel.replaceWith(fresh);}
}

function startTick() {
  if (tickTimer) clearInterval(tickTimer);
  let tickCounter = 0;
  tickTimer = setInterval(async () => {
    if (S.licenseKey && tickCounter % 5 === 0) {
      try { const lr=await api('license_check',{license_key:S.licenseKey,device:S.device}); if(!lr.ok){clearLicense();clearAuth();S.authToken='';S.step='license';if(tickTimer)clearInterval(tickTimer);renderLicense();toast('Key đã hết hạn hoặc không còn hợp lệ','err');return;} } catch(e) {}
    }
    if (S.step !== 'main') return;
    tickCounter++;
    try {
      // Full refresh every 4s
      if (tickCounter % 4 === 0) {
        const r = await fetch('?action=status&user=' + encodeURIComponent(S.user) + '&auth_token=' + encodeURIComponent(S.authToken), {cache:'no-store'});
        const j = await r.json();
        if (j.ok) {
          S.balance = j.balance ?? S.balance;
          S.config = j.config || S.config;
          S.history = j.history || S.history;
          S.betHistory = j.bet_history || (S.betHistory && S.betHistory.length ? S.betHistory : (j.history||[]).filter(h=>h && (h.win===true || h.win===false)));
          S.stats = j.stats || S.stats;
          S.pendingPred = j.pending_pred ?? null;
          S.pendingSession = j.pending_session ?? null;
          S.pendingBetAmount = j.pending_bet_amount ?? null;
          S.pendingConf = j.pending_conf ?? null;
          S.aiDiagnostics = j.ai_diagnostics ?? S.aiDiagnostics; S.aiTrainingCount = j.ai_training_count ?? S.aiTrainingCount; S.aiModelStats = j.ai_model_stats ?? S.aiModelStats;
          S.workerAlive = !!j.worker_alive;
          
          S.lastWsError = j.last_ws_error;
          if (S.step === 'main') updateLiveMain();
        }
      } else {
        const r = await fetch('?action=tick', {method:'POST', body:new URLSearchParams({user:S.user, auth_token:S.authToken})});
        const j = await r.json();
        if (j.ok) {
          S.workerAlive = !!j.worker_alive;
          S.pendingPred = j.pending_pred ?? null;
          S.pendingSession = j.pending_session ?? null;
          S.pendingConf = j.pending_conf ?? null;
          S.aiDiagnostics = j.ai_diagnostics ?? S.aiDiagnostics; S.aiTrainingCount = j.ai_training_count ?? S.aiTrainingCount; S.aiModelStats = j.ai_model_stats ?? S.aiModelStats;
          
          S.lastWsError = j.last_ws_error;
          updateLiveMain(false);
        }
      }
    } catch (e) {}
  }, 1000);
}

// boot
S.licenseKey=loadLicense();
if(S.licenseKey){api('license_check',{license_key:S.licenseKey,device:S.device}).then(r=>{if(r.ok)tryResume();else{clearLicense();renderLicense();}}).catch(()=>renderLicense());}else renderLicense();
setInterval(async()=>{if(!S.licenseKey||['license','admin','buy','notifications'].includes(S.step))return;try{const lr=await api('license_check',{license_key:S.licenseKey,device:S.device});if(!lr.ok){clearLicense();clearAuth();S.authToken='';S.user='';S.step='license';if(tickTimer)clearInterval(tickTimer);renderLicense();toast('KEY HẾT HẠN — VUI LÒNG NHẬP KEY MỚI','err');}}catch(e){}},5000);
setInterval(refreshNoticeCount,10000);
</script>
<style>
/* V6 history refinement */
.history-screen{padding-bottom:calc(92px + env(safe-area-inset-bottom))}
.history-screen .history-headbar{position:relative;overflow:hidden;border:1px solid rgba(135,150,255,.24);box-shadow:0 18px 48px rgba(0,0,0,.22)}
.history-screen .history-headbar p{max-width:34ch;line-height:1.5}
.history-screen .history-summary{gap:12px}
.history-screen .history-summary>div{border:1px solid rgba(255,255,255,.08);box-shadow:0 12px 30px rgba(0,0,0,.16)}
.history-screen .history-scroll-v2{max-height:calc(100dvh - 370px);overflow:auto;overscroll-behavior:contain;padding:2px 1px 24px}
.history-screen .history-list{display:grid;gap:12px}
.history-screen .history-card{position:relative;display:grid;grid-template-columns:30px minmax(0,1fr) auto;gap:10px;align-items:start;padding:17px 14px;border-radius:22px;background:linear-gradient(145deg,rgba(20,29,67,.94),rgba(10,17,43,.96));border:1px solid rgba(135,150,255,.19);box-shadow:0 12px 30px rgba(0,0,0,.18)}
.history-screen .history-card.win{border-color:rgba(64,220,157,.30)}
.history-screen .history-card.lose{border-color:rgba(255,112,139,.32)}
.history-screen .history-index{font-size:11px;color:#8c9ac7;padding-top:3px}
.history-screen .history-head{display:flex;gap:8px;justify-content:space-between;align-items:center;flex-wrap:wrap}
.history-screen .history-head b{font-size:14px;letter-spacing:.02em}
.history-screen .history-head span{font-size:11px;color:#9ba8cc}
.history-screen .history-result{display:flex;align-items:center;gap:9px;margin:14px 0}
.history-screen .history-result .tag{padding:8px 13px;border-radius:12px;font-size:11px;letter-spacing:.12em}
.history-screen .history-meta{display:flex;gap:16px;flex-wrap:wrap;color:#aab5d2;font-size:10px}
.history-screen .history-delta{white-space:nowrap;font-size:11px;text-align:right}
.history-screen .history-hash{display:grid;gap:4px;margin-top:12px;padding:9px 10px;border-radius:10px;background:rgba(255,255,255,.035);border:1px solid rgba(255,255,255,.06)}
.history-screen .history-hash small{font-size:8px;letter-spacing:.13em;color:#93a2cc;font-weight:800}
.history-screen .history-hash code{font-size:9px;overflow-wrap:anywhere;color:#cbd5ff}
@media(max-width:430px){.history-screen .history-card{grid-template-columns:22px minmax(0,1fr);padding:14px 11px}.history-screen .history-delta{grid-column:2;text-align:left}.history-screen .history-scroll-v2{max-height:calc(100dvh - 350px)}}

/* ═══ LC79 MOBILE POLISH V3 · compact history + result terminal ═══ */
@media (max-width:760px){
  .scroll{padding-bottom:102px!important}
  .header{margin:10px 10px 8px!important;padding:10px 12px!important;border-radius:20px!important}
  .hlogo{width:46px!important;height:46px!important;border-radius:50%!important}
  .hbrand h1{font-size:15px!important;letter-spacing:1px!important}
  .hbrand small{font-size:9px!important}
  .bal-card{margin:8px 10px!important;padding:20px 18px!important;border-radius:22px!important}
  .bal-lbl{font-size:10px!important;letter-spacing:.18em!important}
  .bal-val{font-size:45px!important;line-height:1.02!important}
  .result-terminal-v2{margin:10px!important;border-radius:22px!important;padding:15px!important}
  .result-terminal-v2 .result-mainline{padding:16px 0 10px!important}
  .result-terminal-v2 .result-mainline .res-val{font-size:42px!important}
  .result-terminal-v2 .result-orb{width:74px!important;height:58px!important;border-radius:12px!important}
  .result-terminal-v2 .result-stats{gap:6px!important}
  .result-terminal-v2 .result-stats>div{padding:9px 8px!important;border-radius:10px!important}
  .result-terminal-v2 .result-stats small{font-size:7px!important}
  .result-terminal-v2 .result-stats b{font-size:11px!important}
  .signal-note{font-size:9px!important;line-height:1.45!important;margin:8px 0!important}
  .out-modern{margin-top:10px!important;padding:11px!important;border-radius:14px!important}
  .out-head{margin-bottom:7px!important}
  .out-status{font-size:9px!important;letter-spacing:.1em!important}
  .out-session{font-size:9px!important}
  .out-compact-main{display:flex!important;align-items:center!important;gap:7px!important;min-width:0!important}
  .out-side{font-size:11px!important;font-weight:1000!important;padding:5px 7px!important;border-radius:8px!important;background:rgba(255,255,255,.06)!important}
  .out-side.tai{color:#63c7ff!important}.out-side.xiu{color:#ff9cab!important}
  .out-arrow{font-size:12px!important;color:#7786a3!important}
  .out-sep{flex:1!important;min-width:4px!important}
  .out-money{font-size:9px!important;color:#9eacc5!important;white-space:nowrap!important}
  .out-pl{font-size:10px!important;white-space:nowrap!important}
  .out-dice-mini,.out-time{font-size:8px!important;margin-top:6px!important}
  .bet-console-v2{margin:10px!important;padding:12px!important;border-radius:17px!important}
  .bet-console-v2 .bet-metrics{grid-template-columns:1fr 1fr 1fr!important;gap:6px!important}
  .bet-console-v2 .bet-metrics>div{padding:9px 7px!important;border-radius:9px!important}
  .bet-console-v2 .bet-metrics small{font-size:7px!important}.bet-console-v2 .bet-metrics strong{font-size:10px!important}

  /* history */
  .history-screen{background:radial-gradient(circle at 90% 0%,rgba(91,82,255,.13),transparent 30%),#060b19!important}
  .history-screen .history-headbar{margin:10px 10px 8px!important;padding:15px 14px!important;border-radius:20px!important}
  .history-screen .history-headbar h2{font-size:21px!important;margin:4px 0!important}
  .history-screen .history-headbar p{font-size:9px!important;line-height:1.35!important}
  .history-screen .history-count{min-width:58px!important;height:58px!important;border-radius:17px!important;font-size:20px!important}
  .history-screen .history-summary{grid-template-columns:1fr 1fr!important;gap:7px!important;padding:0 10px 8px!important}
  .history-screen .history-summary>div{padding:9px 10px!important;min-height:66px!important;border-radius:14px!important}
  .history-screen .history-summary .pl-card{grid-column:1/-1;min-height:61px!important;display:grid!important;grid-template-columns:auto 1fr auto;align-items:center;gap:10px!important}
  .history-screen .history-summary .pl-card b{font-size:19px!important;margin:0!important}
  .history-screen .history-summary .pl-card em{font-size:9px!important;margin-left:auto!important}
  .history-screen .history-scroll-v2{max-height:calc(100dvh - 275px)!important;padding:2px 10px 100px!important}
  .history-screen .history-list{gap:7px!important}
  .history-screen .history-card{grid-template-columns:22px minmax(0,1fr) auto!important;gap:7px!important;padding:10px 9px!important;border-radius:15px!important}
  .history-screen .history-index{font-size:9px!important;padding-top:2px!important}
  .history-screen .history-head b{font-size:11px!important}.history-screen .history-head span{font-size:8px!important}
  .history-screen .history-result{gap:5px!important;margin:6px 0!important}
  .history-screen .history-result .tag{padding:5px 7px!important;border-radius:7px!important;font-size:8px!important}
  .history-screen .history-meta{gap:7px!important;font-size:8px!important}
  .history-screen .history-delta{min-width:55px!important;font-size:9px!important}
  .history-screen .history-delta strong{font-size:9px!important}
  .history-screen .delta-icon{width:20px!important;height:20px!important;border-radius:7px!important;margin-bottom:2px!important}
  .level-chip{font-size:7px!important;padding:3px 5px!important;border-radius:6px!important;color:#b5c5ff!important;background:rgba(101,126,255,.12)!important;border:1px solid rgba(137,155,255,.12)!important;white-space:nowrap!important}
  .history-screen .nav{padding-bottom:env(safe-area-inset-bottom)!important}
}

<style>
/* Compact wager history */
.history-screen .history-headbar{padding:12px 14px!important;margin:10px!important}
.history-screen .history-headbar h2{font-size:18px!important;margin:2px 0!important}
.history-screen .history-headbar p{font-size:8px!important}
.history-screen .history-summary{gap:6px!important;padding:0 10px 7px!important}
.history-screen .history-summary>div{padding:7px 9px!important;min-height:48px!important}
.history-screen .history-summary b{font-size:15px!important;margin-top:2px!important}
.history-screen .history-summary small{font-size:7px!important}
.history-screen .history-summary .pl-card{min-height:48px!important}
.history-screen .history-scroll-v2{max-height:calc(100dvh - 245px)!important;padding:2px 10px 95px!important}
.history-screen .history-list{gap:5px!important}
.history-screen .history-card{grid-template-columns:54px minmax(0,1fr) auto!important;align-items:center!important;gap:7px!important;padding:8px 9px!important;border-radius:12px!important}
.history-screen .history-index{font-size:9px!important;color:#8792b0!important}
.history-screen .history-head{gap:5px!important}
.history-screen .history-head b{font-size:10px!important}
.history-screen .history-head span{font-size:7px!important}
.history-screen .history-meta{gap:6px!important;margin-top:3px!important;font-size:7px!important}
.history-screen .history-delta{min-width:48px!important;font-size:9px!important}
.history-screen .history-delta strong{font-size:9px!important}
</style>
</style>


<style id="nexus-new-ui">
:root{
 --bg-1:#050914;--bg-2:#07111f;--bg-3:#0b1830;
 --pink-1:#22d3ee;--pink-2:#06b6d4;--pink-3:#67e8f9;
 --rose:#22d3ee;--rose-deep:#0891b2;
 --gold:#f5c451;--gold-bright:#ffe08a;
 --mint:#34d399;--cyan:#38bdf8;--violet:#8b5cf6;
 --aurora:#22d3ee;--text:#e8f0ff;--text-dim:#91a4c4;--muted:#5d708f;
 --white:#fff;--glass-bg:rgba(10,20,37,.78);--glass-border:rgba(75,190,255,.18);
}
html,body{background:#050914!important;color:var(--text)!important}
body{font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif!important;background:
 radial-gradient(circle at 8% 5%,rgba(34,211,238,.16),transparent 28%),
 radial-gradient(circle at 92% 12%,rgba(139,92,246,.13),transparent 26%),
 linear-gradient(145deg,#040811,#07111f 55%,#081326)!important}
.bg-layer,.aurora,.orb,.petal{display:none!important}
#particles{opacity:.18!important}
.screen{background:linear-gradient(180deg,rgba(4,8,17,.08),rgba(4,8,17,.45))!important}
.wrap{padding:14px!important}
.glass,.card,.header,.prog,.analysis-card,.bet-card,.lobby-card,.modern-bet{
 background:linear-gradient(145deg,rgba(10,21,40,.92),rgba(6,13,27,.96))!important;
 border:1px solid rgba(76,201,240,.16)!important;
 box-shadow:0 18px 55px rgba(0,0,0,.38),0 0 0 1px rgba(255,255,255,.025) inset!important;
 backdrop-filter:blur(18px)!important;-webkit-backdrop-filter:blur(18px)!important;
}
.glass::before{background:linear-gradient(90deg,transparent,rgba(56,189,248,.7),transparent)!important}
.neon::after{background:conic-gradient(from var(--angle),transparent,#22d3ee,#8b5cf6,transparent)!important;opacity:.42!important;animation-duration:8s!important}
.card{max-width:440px!important;border-radius:28px!important;padding:28px 22px!important}
.logo{border:2px solid rgba(103,232,249,.7)!important;box-shadow:0 0 0 5px rgba(34,211,238,.07),0 12px 50px rgba(34,211,238,.18)!important}
.brand{font-size:25px!important;letter-spacing:3px!important;background:linear-gradient(90deg,#e8f0ff,#67e8f9,#a78bfa,#e8f0ff)!important;background-size:240% 100%!important;filter:none!important}
.brand-sub{color:#6f86a9!important;letter-spacing:2px!important}
.field label,.eyebrow,.bet-lbl,.analysis-head small{color:#6f86a9!important}
.field input{background:#071426!important;color:#e8f0ff!important;border:1px solid #1b3553!important;border-radius:13px!important;box-shadow:none!important}
.field input:focus{border-color:#22d3ee!important;box-shadow:0 0 0 3px rgba(34,211,238,.10)!important}
.btn,.purchase-primary{background:linear-gradient(135deg,#0891b2,#2563eb)!important;border:1px solid rgba(103,232,249,.35)!important;border-radius:13px!important;box-shadow:0 10px 28px rgba(37,99,235,.22)!important}
.btn:hover{filter:brightness(1.08)!important}
.back-btn,.purchase-back,.purchase-alt{background:#0a1729!important;color:#9db2d3!important;border:1px solid #193553!important;border-radius:11px!important}
.header{height:66px!important;margin:10px 10px 8px!important;padding:9px 12px!important;border-radius:18px!important;display:flex!important;align-items:center!important}
.hlogo{width:38px!important;height:38px!important;border-radius:12px!important;border:1px solid rgba(103,232,249,.35)!important;box-shadow:none!important}
.hbrand h1{font-size:14px!important;letter-spacing:1.5px!important;color:#eaf4ff!important;background:none!important;-webkit-text-fill-color:initial!important}
.hbrand small{color:#5f7699!important;font-size:8px!important;letter-spacing:1px!important}
.hact .act,.act{background:#0b1a2d!important;border:1px solid #1a3b5b!important;color:#a8dff4!important;border-radius:10px!important}
.pulse-dot{box-shadow:0 0 0 4px rgba(52,211,153,.08),0 0 14px rgba(52,211,153,.65)!important}
.scroll,.h-scroll{scrollbar-width:none!important}
.nav{background:rgba(5,12,24,.94)!important;border:1px solid rgba(76,201,240,.13)!important;box-shadow:0 -12px 35px rgba(0,0,0,.28)!important;border-radius:18px 18px 0 0!important;padding:8px!important;gap:6px!important}
.nav-btn{background:transparent!important;color:#667d9f!important;border:1px solid transparent!important;border-radius:11px!important;font-weight:800!important}
.nav-btn.on{background:linear-gradient(135deg,rgba(8,145,178,.22),rgba(37,99,235,.22))!important;color:#67e8f9!important;border-color:rgba(56,189,248,.2)!important;box-shadow:0 5px 20px rgba(34,211,238,.08)!important}
/* Main dashboard */
.main-card,.hero-card,.result-card,.predict-card,.balance-card,.lobby-card,.bet-card{border-radius:18px!important}
.balance,.bal,.money,.stat .val{color:#eaf7ff!important}
.prediction,.pred-box,.result-box{background:linear-gradient(145deg,#071a2c,#0a1425)!important;border:1px solid rgba(56,189,248,.16)!important;border-radius:18px!important}
.tai{color:#67e8f9!important}.xiu{color:#a78bfa!important}
.tag,.chip,.safe-chip,.conf-badge{background:rgba(34,211,238,.09)!important;border:1px solid rgba(34,211,238,.18)!important;color:#8feaff!important}
.progress,.prog-bar{background:#07111f!important;border-color:#193452!important}
.prog-fill{background:linear-gradient(90deg,#06b6d4,#2563eb,#8b5cf6)!important}
.analysis-card{border-radius:20px!important}
.analysis-grid>div,.analysis-leader,.lobby-control-item,.bet-metrics>div{background:#081528!important;border:1px solid #122b47!important;border-radius:12px!important}
.analysis-grid b,.analysis-leader b,.bet-metrics strong{color:#eaf4ff!important}
/* Compact, new history visual */
.history-screen{background:#050914!important}
.history-screen .history-headbar{margin:10px!important;padding:14px!important;border-radius:18px!important;background:linear-gradient(145deg,#0a192c,#07111f)!important}
.history-screen .history-headbar h2{font-size:19px!important;letter-spacing:.2px!important;color:#eef7ff!important}
.history-screen .history-headbar p{font-size:8px!important;color:#5f7699!important}
.history-screen .history-count{background:#081b2e!important;border:1px solid #16435d!important;color:#67e8f9!important;border-radius:14px!important}
.history-screen .history-summary{gap:6px!important;padding:0 10px 7px!important}
.history-screen .history-summary>div{background:#071426!important;border:1px solid #132b45!important;border-radius:13px!important;box-shadow:none!important}
.history-screen .history-summary small{color:#647b9d!important}
.history-screen .history-summary b{color:#eaf4ff!important}
.history-screen .history-summary .pl-card.profit b{color:#34d399!important}
.history-screen .history-summary .pl-card.loss b{color:#fb7185!important}
.history-screen .history-scroll-v2{max-height:calc(100dvh - 245px)!important;padding:2px 10px 95px!important}
.history-screen .history-list{gap:5px!important}
.history-screen .history-card{grid-template-columns:42px minmax(0,1fr) auto!important;gap:8px!important;padding:8px 9px!important;border-radius:11px!important;background:#071426!important;border:1px solid #112942!important;box-shadow:none!important}
.history-screen .history-card.win{border-color:rgba(52,211,153,.20)!important}.history-screen .history-card.lose{border-color:rgba(251,113,133,.20)!important}
.history-screen .history-index{font-size:8px!important;color:#526987!important}
.history-screen .history-head b{font-size:10px!important;color:#dceaff!important}.history-screen .history-head span{font-size:7px!important;color:#536b8d!important}
.history-screen .history-meta{gap:6px!important;font-size:7px!important;color:#7087a8!important}
.history-screen .history-delta{font-size:9px!important;min-width:46px!important}.history-screen .history-delta strong{font-size:9px!important}
.mini-status.good{color:#34d399!important}.mini-status.bad{color:#fb7185!important}
/* Purchase / login / notifications */
.purchase-screen{background:#050914!important}.purchase-card{background:#071426!important;border:1px solid #173653!important;border-radius:22px!important;box-shadow:0 25px 70px rgba(0,0,0,.42)!important}
.purchase-plan{background:#09182b!important;border:1px solid #173653!important;color:#dceaff!important;border-radius:15px!important}
.purchase-plan.featured{border-color:rgba(34,211,238,.45)!important;background:linear-gradient(145deg,#0b2034,#0a1425)!important}
.purchase-plan .plan-price{color:#67e8f9!important}.purchase-note,.payment-instruction{color:#667e9e!important}
.payment-summary,.payment-details,.payment-line{background:#081629!important;border-color:#173653!important}
.payment-value{color:#eaf4ff!important}.payment-label{color:#5f7699!important}
.msg.err{background:rgba(127,29,29,.18)!important;border-color:rgba(248,113,113,.25)!important;color:#fda4af!important}
/* Hide legacy decorative neon / oversized effects */
.petalFall,.spin,.logoFloat{animation-duration:0s!important}
@media(max-width:430px){
 .wrap{padding:10px!important}.card{padding:24px 17px!important}
 .header{margin:8px 8px 6px!important}.nav{margin:0!important}
 .history-screen .history-card{grid-template-columns:38px minmax(0,1fr) auto!important;padding:7px 8px!important}
}
</style>
<style id="monolith-ui">
:root{
 --bg:#090b10;--panel:#10141b;--panel2:#0c1016;--line:#222a35;
 --accent:#ffb84d;--accent2:#ff7a45;--green:#42e6a4;--red:#ff5f6d;
 --text:#f5f7fb;--muted:#7f8a9c;--soft:#b9c2d0;
 --shadow:0 18px 55px rgba(0,0,0,.45);
}
*{box-sizing:border-box}
html,body{background:#090b10!important;color:var(--text)!important}
body{font-family:Inter,-apple-system,BlinkMacSystemFont,"SF Pro Display","Segoe UI",sans-serif!important;background:
 radial-gradient(circle at 50% -15%,rgba(255,184,77,.12),transparent 32%),
 linear-gradient(180deg,#090b10 0%,#0b0e13 52%,#080a0e 100%)!important}
.bg-layer,.aurora,.orb,.petal{display:none!important}
#particles{display:none!important}
.screen{background:transparent!important}
.wrap{max-width:900px!important;margin:auto!important;padding:12px!important}
/* LOGIN / CARDS */
.card,.glass,.purchase-card,.purchase-plan,.analysis-card,.bet-card,.lobby-card,.modern-bet{
 background:linear-gradient(180deg,rgba(17,21,28,.98),rgba(12,15,21,.98))!important;
 border:1px solid var(--line)!important;box-shadow:var(--shadow)!important;backdrop-filter:none!important;
}
.card{border-radius:20px!important;padding:24px 20px!important;max-width:430px!important}
.card:before,.glass:before,.neon:after{display:none!important}
.logo,.hlogo{border:1px solid rgba(255,184,77,.45)!important;box-shadow:0 0 0 4px rgba(255,184,77,.05)!important}
.brand{font-size:23px!important;letter-spacing:2px!important;background:none!important;-webkit-text-fill-color:#fff!important;color:#fff!important}
.brand-sub{color:#697586!important;letter-spacing:1.5px!important}
.field label,.eyebrow,.bet-lbl,.analysis-head small{color:#7f8a9c!important}
.field input{height:46px!important;background:#0a0e14!important;border:1px solid #252d38!important;color:#fff!important;border-radius:10px!important;box-shadow:none!important}
.field input:focus{border-color:rgba(255,184,77,.7)!important;box-shadow:0 0 0 3px rgba(255,184,77,.08)!important}
.btn,.purchase-primary{background:linear-gradient(135deg,#ffb84d,#ff7a45)!important;color:#17110a!important;border:0!important;border-radius:10px!important;box-shadow:0 10px 24px rgba(255,122,69,.18)!important;font-weight:900!important}
.back-btn,.purchase-back,.purchase-alt{background:#0d1219!important;border:1px solid #252d38!important;color:#aab4c2!important;border-radius:10px!important}
/* TOP BAR */
.header{height:60px!important;margin:8px 8px 10px!important;padding:8px 10px!important;border-radius:14px!important;background:#0d1117!important;border:1px solid #202732!important;box-shadow:0 10px 30px rgba(0,0,0,.25)!important}
.hlogo{width:36px!important;height:36px!important;border-radius:9px!important}
.hbrand h1{font-size:13px!important;letter-spacing:1px!important;color:#f7f8fb!important;background:none!important;-webkit-text-fill-color:initial!important}
.hbrand small{font-size:8px!important;color:#667284!important}
.hact .act,.act{background:#121821!important;border:1px solid #252e3a!important;color:#aeb8c6!important;border-radius:9px!important}
.pulse-dot{box-shadow:0 0 0 3px rgba(66,230,164,.08),0 0 10px rgba(66,230,164,.45)!important}
/* DASHBOARD */
.main-card,.hero-card,.result-card,.predict-card,.balance-card,.lobby-card,.bet-card{border-radius:15px!important}
.balance,.bal,.money,.stat .val{color:#fff!important}
.prediction,.pred-box,.result-box{background:#0c1118!important;border:1px solid #252e3a!important;border-radius:14px!important}
.tai{color:#ffbd58!important}.xiu{color:#c5cedb!important}
.tag,.chip,.safe-chip,.conf-badge{background:#131923!important;border:1px solid #2a3340!important;color:#b9c2d0!important;border-radius:8px!important}
.progress,.prog-bar{background:#080b10!important;border:1px solid #202832!important}
.prog-fill{background:linear-gradient(90deg,#ffb84d,#ff7a45)!important}
.analysis-card{border-radius:15px!important}
.analysis-grid>div,.analysis-leader,.lobby-control-item,.bet-metrics>div{background:#0c1118!important;border:1px solid #202934!important;border-radius:10px!important}
.analysis-grid b,.analysis-leader b,.bet-metrics strong{color:#f2f5f8!important}
/* HISTORY */
.history-screen{background:#090b10!important}
.history-screen .history-headbar{margin:8px!important;padding:13px!important;border-radius:14px!important;background:#0e131a!important;border:1px solid #222a35!important}
.history-screen .history-headbar h2{font-size:17px!important;color:#fff!important}
.history-screen .history-headbar p{font-size:8px!important;color:#697586!important}
.history-screen .history-count{background:#141a22!important;border:1px solid #2a3340!important;color:#ffbd58!important;border-radius:10px!important}
.history-screen .history-summary{gap:6px!important;padding:0 8px 7px!important}
.history-screen .history-summary>div{background:#0d1219!important;border:1px solid #202934!important;border-radius:10px!important;box-shadow:none!important}
.history-screen .history-summary small{color:#697586!important}.history-screen .history-summary b{color:#fff!important}
.history-screen .history-summary .pl-card.profit b{color:var(--green)!important}.history-screen .history-summary .pl-card.loss b{color:var(--red)!important}
.history-screen .history-scroll-v2{max-height:calc(100dvh - 238px)!important;padding:2px 8px 90px!important}
.history-screen .history-list{gap:4px!important}
.history-screen .history-card{grid-template-columns:34px minmax(0,1fr) auto!important;gap:7px!important;padding:7px 8px!important;border-radius:9px!important;background:#0d1219!important;border:1px solid #1d2631!important;box-shadow:none!important}
.history-screen .history-card.win{border-left:2px solid rgba(66,230,164,.7)!important}.history-screen .history-card.lose{border-left:2px solid rgba(255,95,109,.7)!important}
.history-screen .history-index{font-size:8px!important;color:#566274!important}.history-screen .history-head b{font-size:10px!important;color:#e9edf2!important}.history-screen .history-head span{font-size:7px!important;color:#596577!important}
.history-screen .history-meta{gap:5px!important;font-size:7px!important;color:#6f7b8d!important}.history-screen .history-delta{font-size:9px!important;min-width:45px!important}.history-screen .history-delta strong{font-size:9px!important}
.mini-status.good{color:var(--green)!important}.mini-status.bad{color:var(--red)!important}
/* BOTTOM NAV */
.nav{background:#0b0f15!important;border:1px solid #202832!important;box-shadow:0 -10px 30px rgba(0,0,0,.35)!important;border-radius:14px 14px 0 0!important;padding:7px!important;gap:5px!important}
.nav-btn{background:transparent!important;color:#626e80!important;border:1px solid transparent!important;border-radius:9px!important;font-weight:800!important}
.nav-btn.on{background:#171c24!important;color:#ffbd58!important;border-color:#2a303a!important;box-shadow:none!important}
/* PURCHASE / MESSAGES */
.purchase-screen{background:#090b10!important}.purchase-card{background:#0e131a!important;border:1px solid #242d38!important;border-radius:18px!important}
.purchase-plan{background:#0b1017!important;border:1px solid #252e3a!important;color:#dce2ea!important;border-radius:12px!important}.purchase-plan.featured{border-color:rgba(255,184,77,.45)!important;background:#12171f!important}
.purchase-plan .plan-price{color:#ffbd58!important}.purchase-note,.payment-instruction{color:#6f7b8d!important}
.payment-summary,.payment-details,.payment-line{background:#0b1017!important;border-color:#242d38!important}.payment-value{color:#fff!important}.payment-label{color:#6d798b!important}
.msg.err{background:rgba(127,29,29,.15)!important;border-color:rgba(255,95,109,.25)!important;color:#ff9da6!important}
/* SMALL DEVICES */
@media(max-width:520px){
 .wrap{padding:8px!important}.card{padding:21px 16px!important}.header{margin:6px 6px 8px!important}
 .history-screen .history-card{grid-template-columns:30px minmax(0,1fr) auto!important;padding:6px 7px!important}
 .history-screen .history-headbar{padding:11px!important}
}
</style>


<style id="vortex-ui">
/* VORTEX UI — full visual replacement, functionality untouched */
:root{
 --vx-bg:#070b12;--vx-panel:#0d131d;--vx-panel2:#111a26;--vx-line:#223043;
 --vx-cyan:#38d9ff;--vx-cyan2:#16aee0;--vx-green:#45e0a1;--vx-orange:#ffb454;
 --vx-red:#ff687d;--vx-text:#edf6ff;--vx-muted:#7e91a8;--vx-soft:#b9c8d8;
}
html,body{background:var(--vx-bg)!important;color:var(--vx-text)!important}
body{font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif!important;background:
 radial-gradient(circle at 80% -10%,rgba(56,217,255,.12),transparent 32%),
 radial-gradient(circle at -10% 80%,rgba(69,224,161,.08),transparent 30%),#070b12!important}
.bg-layer,.aurora,.orb{display:none!important}
#particles{opacity:.12!important}
.screen:before{display:none!important}
*{scrollbar-width:thin;scrollbar-color:#26384d transparent}
::-webkit-scrollbar{width:5px;height:5px}::-webkit-scrollbar-thumb{background:#26384d;border-radius:99px}

/* Login / simple cards */
.wrap{padding:18px!important;align-items:center!important}
.card,.glass{background:linear-gradient(145deg,#0f1722,#0a1018)!important;border:1px solid #223247!important;border-radius:18px!important;box-shadow:0 25px 80px rgba(0,0,0,.42),inset 0 1px rgba(255,255,255,.035)!important;backdrop-filter:none!important;-webkit-backdrop-filter:none!important}
.card{max-width:430px!important;padding:30px 25px!important}
.glass:before,.glass:after,.neon:after{display:none!important}
.logo{width:76px!important;height:76px!important;border:1px solid #2e4a61!important;box-shadow:0 0 0 7px rgba(56,217,255,.05),0 14px 40px rgba(0,0,0,.45)!important;animation:none!important}
.brand{font-size:22px!important;letter-spacing:3px!important;background:none!important;-webkit-text-fill-color:var(--vx-text)!important;color:var(--vx-text)!important;filter:none!important;animation:none!important}
.brand-sub{color:#71859b!important;letter-spacing:1.5px!important}
.brand-sub b,.brand-sub a,.foot a{color:var(--vx-cyan)!important}
.field label{color:#71869e!important;font-size:10px!important;letter-spacing:1.2px!important}
.field input,.adminSelect{background:#080e16!important;color:#eef7ff!important;border:1px solid #26384c!important;border-radius:11px!important;box-shadow:inset 0 1px 8px rgba(0,0,0,.22)!important}
.field input:focus{border-color:var(--vx-cyan)!important;box-shadow:0 0 0 3px rgba(56,217,255,.09)!important}
.field input::placeholder{color:#52667b!important}
.btn{background:#122235!important;color:#dff8ff!important;border:1px solid #2a435c!important;border-radius:11px!important;box-shadow:none!important;text-transform:none!important;letter-spacing:.5px!important;padding:14px 16px!important}
.btn:hover:not(:disabled){background:#172d43!important;border-color:#3a9fc1!important;transform:translateY(-1px)!important;box-shadow:0 8px 24px rgba(0,0,0,.28)!important}
.btn-soft,.back-btn{background:#0b121c!important;color:#9fb3c8!important;border:1px solid #26384d!important}
.msg{border-radius:10px!important;background:#0b131e!important;border-color:#26384d!important;color:#b9c8d8!important}
.msg.success{color:var(--vx-green)!important;border-color:rgba(69,224,161,.3)!important}.msg.err{color:var(--vx-red)!important;border-color:rgba(255,104,125,.3)!important}
.stat{background:#0b121c!important;border:1px solid #223247!important;border-radius:12px!important;box-shadow:none!important;color:var(--vx-soft)!important}
.stat .lbl{color:#71869e!important}.stat .val,.bal-val,.name,.title{color:var(--vx-cyan)!important}
.avatar{background:#10263a!important;border:1px solid #2b536d!important;box-shadow:0 0 0 6px rgba(56,217,255,.05),0 15px 40px rgba(0,0,0,.4)!important;animation:none!important}
.name{font-size:22px!important}.greet{color:var(--vx-cyan)!important}.tag{color:#60758c!important}

/* Tool shell */
.header{margin:10px 12px 0!important;border-radius:14px!important;background:#0b121c!important;border:1px solid #223247!important;box-shadow:0 12px 30px rgba(0,0,0,.25)!important;padding:12px 14px!important;backdrop-filter:none!important}
.hbrand h1{font-size:16px!important;letter-spacing:1.8px!important;color:#edf6ff!important}.hbrand small{color:#5e7890!important}
.hact .act{width:40px!important;height:40px!important;border-radius:10px!important;background:#111e2c!important;border:1px solid #2a4055!important;color:var(--vx-cyan)!important}
.scroll{padding:12px!important}
.nav{margin:8px 12px calc(8px + env(safe-area-inset-bottom))!important;border-radius:14px!important;background:#0a111a!important;border:1px solid #223247!important;box-shadow:0 15px 35px rgba(0,0,0,.35)!important;padding:6px!important;gap:5px!important}
.nav-btn{border:1px solid transparent!important;background:transparent!important;color:#6f8399!important;border-radius:9px!important;font-weight:800!important}
.nav-btn.on{background:#122536!important;color:var(--vx-cyan)!important;border-color:#24516a!important;box-shadow:none!important}

/* Dashboard / result */
.result-hero,.result-terminal-v2,.history-card,.history-screen .glass,.purchase-card{background:#0d151f!important;border:1px solid #24364b!important;border-radius:16px!important;box-shadow:0 18px 55px rgba(0,0,0,.3),inset 0 1px rgba(255,255,255,.025)!important;color:var(--vx-text)!important}
.result-orb{background:radial-gradient(circle,rgba(56,217,255,.18),transparent 70%)!important;filter:none!important}
.result-kicker,.result-topline,.history-meta,.history-delta,.history-count{color:#71879e!important}
.result-mainline,.res-val{color:#eef8ff!important;text-shadow:0 0 25px rgba(56,217,255,.16)!important}
.result-stats .stat{background:#0a111a!important}
.h-row,.history-card .h-row{background:#0a111a!important;border:1px solid #1d2c3d!important;border-radius:10px!important}
.h-mid .r1{color:#dceaf6!important}.h-mid .r2{color:#6f849b!important}
.history-headbar{background:#0b131d!important;border-color:#223247!important}

/* Purchase / payment */
.purchase-screen:before{display:none!important}
.purchase-wrap{max-width:780px!important}
.purchase-card{padding:22px!important}
.purchase-head{border-bottom:1px solid #203044!important;padding-bottom:17px!important}
.purchase-emblem{background:#11283a!important;color:var(--vx-cyan)!important;border:1px solid #2d5369!important;box-shadow:none!important}
.purchase-title{color:#eef7ff!important}.purchase-sub{color:#71869b!important}
.purchase-plans{gap:10px!important}.purchase-plan{background:#0a111a!important;border:1px solid #23374b!important;border-radius:12px!important;color:#dfeaf4!important;box-shadow:none!important}
.purchase-plan:hover,.purchase-plan.featured{background:#102333!important;border-color:#2f9ac0!important;box-shadow:0 0 0 1px rgba(56,217,255,.08)!important}
.plan-price{color:var(--vx-cyan)!important}.plan-duration{color:#8196aa!important}.plan-buy{color:#6e849a!important}
.purchase-note,.payment-instruction{background:#0a111a!important;border:1px solid #1e3042!important;color:#8196aa!important;border-radius:10px!important}
.payment-summary,.payment-line{background:#0a111a!important;border-color:#223247!important;color:#cbd8e5!important}
.payment-qr{background:#fff!important;border-radius:12px!important;padding:10px!important}
.payment-value{color:#eef7ff!important}.payment-label{color:#667d95!important}.payment-copy{background:#122536!important;color:var(--vx-cyan)!important;border-color:#2a5268!important}
.purchase-primary{background:#12364a!important;color:#8de9ff!important;border:1px solid #2e9fc1!important;box-shadow:none!important;border-radius:11px!important}
.purchase-alt{background:#0a111a!important;color:#8398ad!important;border:1px solid #25384d!important;border-radius:11px!important}
.payment-timer{color:var(--vx-orange)!important}

/* Admin */
.admin-shell{background:#0b121b!important;border:1px solid #25384d!important;border-radius:18px!important;box-shadow:0 25px 80px rgba(0,0,0,.4)!important;color:var(--vx-text)!important}
.admin-shell:before{background:linear-gradient(90deg,#38d9ff,#45e0a1,#ffb454)!important;height:3px!important}
.admin-top{border-color:#203044!important}.admin-kicker,.admin-section-title{color:var(--vx-cyan)!important}.admin-brand{color:#eef7ff!important;background:none!important;-webkit-text-fill-color:#eef7ff!important}
.admin-mark{background:#102b3b!important;color:var(--vx-cyan)!important;border:1px solid #2c566c!important;box-shadow:none!important}
.admin-revenue{background:#0f1e2c!important;border:1px solid #294359!important;box-shadow:none!important}.admin-revenue span{color:#6f879f!important}.admin-revenue strong{color:#eef7ff!important}.admin-revenue small{color:#647b91!important}.admin-revenue:after{color:rgba(56,217,255,.06)!important}
.admin-create-lock{background:#0b151f!important;border-color:#294257!important;color:#7f96ac!important}.admin-create{background:#0b121b!important;border-color:#24364a!important}
.admin-section{background:#0a1119!important;border-color:#203247!important}.admin-item{background:#0d151f!important;border-color:#213347!important;box-shadow:none!important}.admin-item-head>b{color:#dceaf5!important}.admin-meta{color:#71869b!important}
.admin-status{background:#15202c!important;color:#7d92a8!important}.admin-status.active{background:rgba(69,224,161,.1)!important;color:var(--vx-green)!important}.admin-status.unused{background:rgba(255,180,84,.1)!important;color:var(--vx-orange)!important}.admin-status.inactive{background:rgba(255,104,125,.1)!important;color:var(--vx-red)!important}
.admin-delete{background:rgba(255,104,125,.08)!important;border-color:rgba(255,104,125,.25)!important;color:var(--vx-red)!important}.admin-approve{background:rgba(69,224,161,.08)!important;border-color:rgba(69,224,161,.25)!important;color:var(--vx-green)!important}
.admin-foot{color:#526980!important}.admin-quick-return{background:#10283a!important;border-color:#2a596f!important;color:var(--vx-cyan)!important;box-shadow:0 12px 30px rgba(0,0,0,.3)!important}

/* Toast / compact states */
.toast{background:#0e1722!important;color:#dceaf5!important;border:1px solid #2a3e53!important;box-shadow:0 16px 45px rgba(0,0,0,.45)!important}
.foot{color:#536a81!important}

@media(max-width:700px){
 .card{max-width:100%!important}
 .header{margin:8px 8px 0!important}.scroll{padding:8px!important}.nav{margin-left:8px!important;margin-right:8px!important}
 .result-hero,.result-terminal-v2,.history-card,.purchase-card{border-radius:14px!important}
 .admin-grid{gap:10px!important}.admin-shell{border-radius:14px!important}
}
</style>


<style id="aether-ui">
/* AETHER — complete visual skin replacement. Logic/JS untouched. */
:root{
 --ae-bg:#eef3f8;--ae-surface:#ffffff;--ae-surface2:#f6f9fc;--ae-line:#dbe4ee;
 --ae-ink:#182536;--ae-muted:#748297;--ae-blue:#356dff;--ae-blue2:#6b8cff;
 --ae-purple:#7b61ff;--ae-green:#16a47a;--ae-red:#e24d62;--ae-gold:#d89524;
}
html,body{background:#eef3f8!important;color:var(--ae-ink)!important}
body{font-family:Inter,-apple-system,BlinkMacSystemFont,"SF Pro Display","Segoe UI",sans-serif!important;background:
 radial-gradient(circle at 92% 0%,rgba(107,140,255,.20),transparent 28%),
 radial-gradient(circle at 0% 45%,rgba(123,97,255,.10),transparent 25%),#eef3f8!important}
.bg-layer,.aurora,.orb{display:none!important}
#particles{display:none!important}
.screen{background:transparent!important}
*{scrollbar-width:thin;scrollbar-color:#c6d2df transparent}
::-webkit-scrollbar{width:5px;height:5px}::-webkit-scrollbar-thumb{background:#c6d2df;border-radius:99px}

/* LOGIN */
.wrap{padding:22px!important;align-items:center!important}
.card,.glass{background:rgba(255,255,255,.92)!important;border:1px solid #d8e2ed!important;border-radius:28px!important;box-shadow:0 24px 70px rgba(42,61,88,.13)!important;backdrop-filter:blur(18px)!important;-webkit-backdrop-filter:blur(18px)!important}
.card{max-width:440px!important;padding:32px 26px!important}
.card:before,.card:after,.glass:before,.glass:after,.neon:after{display:none!important}
.logo{width:82px!important;height:82px!important;border-radius:24px!important;border:1px solid #d5e0ec!important;background:#f7faff!important;box-shadow:0 12px 30px rgba(53,109,255,.14)!important;animation:none!important}
.brand{font-size:24px!important;letter-spacing:2.5px!important;background:linear-gradient(90deg,#2347a7,#6b55e8)!important;-webkit-background-clip:text!important;-webkit-text-fill-color:transparent!important;color:transparent!important;filter:none!important;animation:none!important}
.brand-sub{color:#8794a7!important;letter-spacing:1.3px!important}
.brand-sub b,.brand-sub a,.foot a{color:var(--ae-blue)!important}
.field label{color:#718095!important;font-size:10px!important;letter-spacing:1.3px!important;font-weight:800!important}
.field input,.adminSelect{background:#f7f9fc!important;color:#1b2939!important;border:1px solid #d7e1eb!important;border-radius:14px!important;box-shadow:inset 0 1px 2px rgba(30,50,75,.03)!important}
.field input:focus{border-color:#6c8cff!important;box-shadow:0 0 0 4px rgba(107,140,255,.12)!important}
.field input::placeholder{color:#a2adbb!important}
.btn{background:#1d2d4c!important;color:#fff!important;border:0!important;border-radius:14px!important;box-shadow:0 12px 24px rgba(29,45,76,.16)!important;text-transform:none!important;letter-spacing:.4px!important;padding:14px 16px!important}
.btn:hover:not(:disabled){background:#29426d!important;transform:translateY(-1px)!important;box-shadow:0 15px 30px rgba(29,45,76,.2)!important}
.btn-soft,.back-btn{background:#f4f7fa!important;color:#637186!important;border:1px solid #d8e2ec!important}
.msg{border-radius:13px!important;background:#f6f9fc!important;border-color:#d8e2ec!important;color:#617187!important}
.msg.success{color:var(--ae-green)!important;border-color:#bde7d8!important;background:#f0fbf7!important}.msg.err{color:var(--ae-red)!important;border-color:#f1c7cf!important;background:#fff5f6!important}
.stat{background:#f7f9fc!important;border:1px solid #dce5ee!important;border-radius:16px!important;box-shadow:none!important;color:#637186!important}
.stat .lbl{color:#8a96a6!important}.stat .val,.bal-val,.name,.title{color:#2347a7!important}
.avatar{background:#eef3ff!important;border:1px solid #cfdcff!important;box-shadow:0 10px 30px rgba(53,109,255,.14)!important;animation:none!important}
.name{font-size:22px!important}.greet{color:#356dff!important}.tag{color:#8a96a6!important}

/* APP HEADER */
.header{height:66px!important;margin:10px 12px 4px!important;padding:9px 11px!important;border-radius:20px!important;background:rgba(255,255,255,.94)!important;border:1px solid #d8e2ed!important;box-shadow:0 10px 35px rgba(42,61,88,.10)!important;backdrop-filter:blur(18px)!important}
.hlogo{width:44px!important;height:44px!important;border-radius:14px!important;background:#f2f6ff!important;border:1px solid #d7e2ff!important;box-shadow:none!important}
.hbrand h1{font-size:15px!important;letter-spacing:1.5px!important;color:#1d2b3c!important;background:none!important;-webkit-text-fill-color:initial!important}
.hbrand small{font-size:9px!important;color:#8794a7!important}
.hact .act,.act{width:42px!important;height:42px!important;border-radius:13px!important;background:#f5f8fc!important;border:1px solid #d9e3ed!important;color:#426cff!important;box-shadow:none!important}
.pulse-dot{box-shadow:0 0 0 4px rgba(22,164,122,.10),0 0 12px rgba(22,164,122,.22)!important}

/* CONTENT */
.scroll{padding:12px!important}
.main-card,.hero-card,.result-card,.predict-card,.balance-card,.lobby-card,.bet-card,.analysis-card{background:#fff!important;border:1px solid #dbe4ee!important;border-radius:22px!important;box-shadow:0 18px 45px rgba(42,61,88,.08)!important}
.balance,.bal,.money,.stat .val{color:#1b2939!important}
.prediction,.pred-box,.result-box{background:#f7f9fc!important;border:1px solid #dce5ee!important;border-radius:17px!important}
.tai{color:#356dff!important}.xiu{color:#7b61ff!important}
.tag,.chip,.safe-chip,.conf-badge{background:#f4f7fb!important;border:1px solid #dce5ee!important;color:#607087!important;border-radius:10px!important}
.progress,.prog-bar{background:#e9eff5!important;border:0!important}.prog-fill{background:linear-gradient(90deg,#356dff,#7b61ff)!important}
.analysis-card{border-radius:22px!important}
.analysis-grid>div,.analysis-leader,.lobby-control-item,.bet-metrics>div{background:#f7f9fc!important;border:1px solid #dce5ee!important;border-radius:14px!important}
.analysis-grid b,.analysis-leader b,.bet-metrics strong{color:#1c2b3d!important}

/* HERO / SIGNAL */
.result-hero,.result-terminal-v2{background:linear-gradient(145deg,#ffffff,#f5f8fc)!important;border:1px solid #d8e2ed!important;border-radius:24px!important;box-shadow:0 20px 55px rgba(42,61,88,.10)!important;color:#1b2939!important}
.result-orb{background:radial-gradient(circle,rgba(53,109,255,.12),transparent 68%)!important;filter:none!important}
.result-kicker,.result-topline,.history-meta,.history-delta,.history-count{color:#8290a3!important}
.result-mainline,.res-val{color:#2149b5!important;text-shadow:none!important}
.result-stats .stat{background:#f7f9fc!important}
.h-row,.history-card .h-row{background:#f7f9fc!important;border:1px solid #e0e7ee!important;border-radius:12px!important}
.h-mid .r1{color:#243448!important}.h-mid .r2{color:#8491a2!important}

/* HISTORY */
.history-screen{background:transparent!important}
.history-screen .history-headbar{margin:7px 8px 9px!important;padding:18px!important;border-radius:22px!important;background:#fff!important;border:1px solid #dbe4ee!important;box-shadow:0 15px 40px rgba(42,61,88,.07)!important}
.history-screen .history-headbar h2{font-size:22px!important;color:#1a293b!important}.history-screen .history-headbar p{font-size:10px!important;color:#8995a5!important}
.history-screen .history-count{background:#eef3ff!important;border:1px solid #d3ddff!important;color:#356dff!important;border-radius:14px!important}
.history-screen .history-summary{gap:8px!important;padding:0 8px 9px!important}
.history-screen .history-summary>div{background:#fff!important;border:1px solid #dce5ee!important;border-radius:16px!important;box-shadow:0 8px 24px rgba(42,61,88,.05)!important}
.history-screen .history-summary small{color:#8995a5!important}.history-screen .history-summary b{color:#1e2c3e!important}
.history-screen .history-summary .pl-card.profit b{color:var(--ae-green)!important}.history-screen .history-summary .pl-card.loss b{color:var(--ae-red)!important}
.history-screen .history-scroll-v2{max-height:calc(100dvh - 250px)!important;padding:2px 8px 100px!important}
.history-screen .history-list{gap:7px!important}
.history-screen .history-card{grid-template-columns:38px minmax(0,1fr) auto!important;gap:9px!important;padding:10px!important;border-radius:14px!important;background:#fff!important;border:1px solid #dfe7ef!important;box-shadow:0 6px 18px rgba(42,61,88,.045)!important}
.history-screen .history-card.win{border-left:3px solid #16a47a!important}.history-screen .history-card.lose{border-left:3px solid #e24d62!important}
.history-screen .history-index{font-size:9px!important;color:#9aa6b5!important}.history-screen .history-head b{font-size:11px!important;color:#253449!important}.history-screen .history-head span{font-size:8px!important;color:#8794a7!important}
.history-screen .history-meta{gap:6px!important;font-size:8px!important;color:#8290a3!important}.history-screen .history-delta{font-size:10px!important;min-width:48px!important}.history-screen .history-delta strong{font-size:10px!important}
.mini-status.good{color:var(--ae-green)!important}.mini-status.bad{color:var(--ae-red)!important}

/* BOTTOM NAV — floating white dock */
.nav{margin:8px 12px calc(10px + env(safe-area-inset-bottom))!important;padding:7px!important;gap:6px!important;background:rgba(255,255,255,.96)!important;border:1px solid #d7e1eb!important;box-shadow:0 18px 45px rgba(42,61,88,.15)!important;border-radius:22px!important;backdrop-filter:blur(18px)!important}
.nav-btn{background:transparent!important;color:#8794a5!important;border:1px solid transparent!important;border-radius:15px!important;font-weight:850!important}
.nav-btn.on{background:#edf2ff!important;color:#356dff!important;border-color:#cfdaff!important;box-shadow:none!important}

/* PURCHASE */
.purchase-screen{background:transparent!important}.purchase-card{background:#fff!important;border:1px solid #dbe4ee!important;border-radius:24px!important;box-shadow:0 20px 55px rgba(42,61,88,.09)!important}
.purchase-head{border-bottom:1px solid #e1e8ef!important}.purchase-emblem{background:#edf2ff!important;color:#356dff!important;border:1px solid #d4deff!important;box-shadow:none!important}
.purchase-title{color:#1c2b3d!important}.purchase-sub{color:#8794a6!important}
.purchase-plan{background:#f7f9fc!important;border:1px solid #dbe4ee!important;border-radius:16px!important;color:#2b3b4f!important;box-shadow:none!important}.purchase-plan:hover,.purchase-plan.featured{background:#eef3ff!important;border-color:#bfcfff!important;box-shadow:0 8px 25px rgba(53,109,255,.08)!important}
.plan-price{color:#356dff!important}.plan-duration{color:#8491a3!important}.plan-buy{color:#6f7f93!important}
.purchase-note,.payment-instruction{background:#f7f9fc!important;border:1px solid #dce5ee!important;color:#7d8b9e!important;border-radius:13px!important}
.payment-summary,.payment-details,.payment-line{background:#f7f9fc!important;border-color:#dce5ee!important}.payment-value{color:#1d2c3e!important}.payment-label{color:#8995a6!important}
.payment-copy{background:#eaf0ff!important;color:#356dff!important;border-color:#cfdbff!important}
.purchase-primary{background:#1d2d4c!important;color:#fff!important;border:0!important;box-shadow:0 12px 25px rgba(29,45,76,.14)!important;border-radius:14px!important}
.purchase-alt{background:#f4f7fa!important;color:#68778b!important;border:1px solid #d8e2ec!important;border-radius:14px!important}
.payment-timer{color:#c37d12!important}

/* ADMIN */
.admin-shell{background:#fff!important;border:1px solid #d9e3ed!important;border-radius:24px!important;box-shadow:0 24px 70px rgba(42,61,88,.11)!important;color:#1d2b3d!important}
.admin-shell:before{background:linear-gradient(90deg,#356dff,#7b61ff,#16a47a)!important;height:4px!important}
.admin-top{border-color:#e0e7ee!important}.admin-kicker,.admin-section-title{color:#356dff!important}.admin-brand{color:#1c2b3d!important;background:none!important;-webkit-text-fill-color:#1c2b3d!important}
.admin-mark{background:#edf2ff!important;color:#356dff!important;border:1px solid #d4deff!important;box-shadow:none!important}
.admin-revenue{background:linear-gradient(135deg,#eef3ff,#f7f9ff)!important;border:1px solid #d4deff!important;box-shadow:none!important}.admin-revenue span{color:#71819a!important}.admin-revenue strong{color:#1d2c3e!important}.admin-revenue small{color:#8190a4!important}.admin-revenue:after{color:rgba(53,109,255,.05)!important}
.admin-create-lock{background:#f6f8fb!important;border-color:#dce5ee!important;color:#7d8c9f!important}.admin-create{background:#fff!important;border-color:#dce5ee!important}
.admin-section{background:#f7f9fc!important;border-color:#dce5ee!important}.admin-item{background:#fff!important;border-color:#dfe7ef!important;box-shadow:0 6px 18px rgba(42,61,88,.04)!important}.admin-item-head>b{color:#243449!important}.admin-meta{color:#8290a3!important}
.admin-status{background:#eef2f6!important;color:#738195!important}.admin-status.active{background:#eaf9f4!important;color:var(--ae-green)!important}.admin-status.unused{background:#fff7e8!important;color:var(--ae-gold)!important}.admin-status.inactive{background:#fff0f2!important;color:var(--ae-red)!important}
.admin-delete{background:#fff2f4!important;border-color:#f1c8d0!important;color:var(--ae-red)!important}.admin-approve{background:#eaf9f4!important;border-color:#c1e8da!important;color:var(--ae-green)!important}
.admin-foot{color:#8c98a8!important}.admin-quick-return{background:#edf2ff!important;border-color:#cfdbff!important;color:#356dff!important;box-shadow:none!important}

/* TOAST / FLOATING ACTION */
.toast{background:#1d2d4c!important;color:#fff!important;border:0!important;box-shadow:0 18px 45px rgba(29,45,76,.25)!important}
.foot{color:#8b98a8!important}

@media(max-width:700px){
 .wrap{padding:14px!important}.card{max-width:100%!important;padding:26px 18px!important}
 .header{margin:8px 8px 3px!important}.scroll{padding:8px!important}
 .main-card,.hero-card,.result-card,.predict-card,.balance-card,.lobby-card,.bet-card,.analysis-card{border-radius:18px!important}
 .nav{margin-left:8px!important;margin-right:8px!important;border-radius:19px!important}
 .history-screen .history-card{grid-template-columns:34px minmax(0,1fr) auto!important;padding:9px!important}
}
</style>



<style id="nova-ui-v3">
/* NOVA V3 — structural visual reset. No gradients/glass/neon/aurora from previous themes. */
:root{
 --nv-bg:#f3f5f7;--nv-surface:#ffffff;--nv-ink:#111827;--nv-muted:#6b7280;
 --nv-line:#e5e7eb;--nv-accent:#1f7a5a;--nv-accent2:#d97706;--nv-soft:#ecfdf5;
 --nv-danger:#b42318;--nv-shadow:0 8px 24px rgba(17,24,39,.07);
}
*{box-sizing:border-box}
html,body{background:var(--nv-bg)!important;color:var(--nv-ink)!important;font-family:Inter,-apple-system,BlinkMacSystemFont,"SF Pro Display","Segoe UI",sans-serif!important}
body{position:fixed!important;overflow:hidden!important}
.bg-layer,.aurora,#particles,.petal,.orb{display:none!important}
#app{background:var(--nv-bg)!important;z-index:2!important}
.screen{background:var(--nv-bg)!important}
.screen:before,.screen:after{display:none!important}
.glass,.card,.bal-card,.res-card,.bet-card,.prog,.h-head,.purchase-card,.admin-shell,.admin-section,.admin-item,.stat,.hint{
 background:var(--nv-surface)!important;
 backdrop-filter:none!important;-webkit-backdrop-filter:none!important;
 border:1px solid var(--nv-line)!important;border-radius:18px!important;
 box-shadow:var(--nv-shadow)!important;color:var(--nv-ink)!important;
}
.glass:before,.glass:after,.neon:after{display:none!important}
/* LOGIN / AUTH */
.wrap{padding:24px!important;align-items:center!important}
.card{max-width:440px!important;padding:34px!important;border-radius:24px!important}
.logo{width:72px!important;height:72px!important;border-radius:18px!important;margin:0 auto 18px!important;border:1px solid #d1d5db!important;box-shadow:0 8px 20px rgba(17,24,39,.12)!important;animation:none!important}
.brand{font-size:25px!important;letter-spacing:3px!important;background:none!important;-webkit-text-fill-color:var(--nv-ink)!important;color:var(--nv-ink)!important;filter:none!important;animation:none!important}
.brand-sub{color:var(--nv-muted)!important;letter-spacing:1.5px!important}
.brand-sub b{color:var(--nv-accent)!important;text-shadow:none!important}
.field{margin-bottom:14px!important}.field label{color:#4b5563!important;letter-spacing:.7px!important}
.field input{background:#f9fafb!important;border:1px solid #d1d5db!important;border-radius:12px!important;color:var(--nv-ink)!important;box-shadow:none!important;padding:14px 15px!important}
.field input:focus{border-color:var(--nv-accent)!important;box-shadow:0 0 0 3px rgba(31,122,90,.12)!important}
.btn{background:var(--nv-ink)!important;color:#fff!important;border:0!important;border-radius:12px!important;box-shadow:none!important;letter-spacing:1px!important}
.btn:before{display:none!important}.btn:hover:not(:disabled){transform:translateY(-1px)!important;box-shadow:0 8px 18px rgba(17,24,39,.14)!important}
.msg{border-radius:12px!important}.foot{color:#9ca3af!important}.foot b{color:var(--nv-accent)!important}
/* MAIN HEADER */
.header{margin:0!important;padding:14px 18px!important;border:0!important;border-bottom:1px solid var(--nv-line)!important;border-radius:0!important;background:#fff!important;box-shadow:0 2px 10px rgba(17,24,39,.04)!important}
.hlogo{width:42px!important;height:42px!important;border-radius:12px!important;border:1px solid #d1d5db!important;box-shadow:none!important}
.hbrand h1{background:none!important;-webkit-text-fill-color:var(--nv-ink)!important;color:var(--nv-ink)!important;font-size:13px!important;letter-spacing:1.7px!important}
.hbrand small{color:var(--nv-accent)!important;letter-spacing:.8px!important}
.pulse-dot{width:7px!important;height:7px!important;background:#16a34a!important;box-shadow:none!important}
.act{width:40px!important;height:40px!important;border-radius:11px!important;background:#f8fafc!important;border:1px solid var(--nv-line)!important;color:#374151!important;box-shadow:none!important;backdrop-filter:none!important}
.act.kill{color:var(--nv-danger)!important;background:#fff5f5!important;border-color:#fecaca!important}.act.logout{color:#92400e!important;background:#fffbeb!important;border-color:#fde68a!important}
/* MAIN CONTENT — magazine/dashboard */
.scroll{padding:18px 16px 96px!important;max-width:760px!important;width:100%!important;margin:0 auto!important}
.bal-card{padding:20px!important;margin-bottom:12px!important;display:grid!important;grid-template-columns:1fr auto!important;align-items:end!important;gap:10px!important}
.bal-lbl{font-size:10px!important;letter-spacing:1.4px!important;color:var(--nv-muted)!important;margin-bottom:8px!important}.bal-lbl:before{content:'BALANCE'!important;font-size:9px!important;color:var(--nv-accent)!important}
.bal-val{font-size:42px!important;line-height:.95!important;color:var(--nv-ink)!important;text-shadow:none!important;font-weight:800!important}
.bal-suf{font-size:17px!important;color:var(--nv-muted)!important}
.res-card{padding:22px!important;margin-bottom:12px!important;min-height:250px!important;align-items:stretch!important;text-align:left!important;justify-content:flex-start!important}
.res-sess{display:flex!important;justify-content:space-between!important;align-items:center!important;font-size:10px!important;letter-spacing:1.2px!important;color:var(--nv-muted)!important;margin-bottom:18px!important}
.res-lbl{font-size:10px!important;letter-spacing:1.4px!important;color:#9ca3af!important;margin-bottom:8px!important}
.res-val{font-size:54px!important;letter-spacing:-2px!important;text-align:left!important;margin:0 0 14px!important}
.res-val.tai,.res-val.xiu{background:none!important;-webkit-text-fill-color:initial!important;filter:none!important;animation:none!important}
.res-val.tai{color:#0f766e!important}.res-val.xiu{color:#b45309!important}.res-val.wait{color:#9ca3af!important}
.conf-badge{margin:0!important;border-radius:9px!important;padding:7px 10px!important;background:var(--nv-soft)!important;border:1px solid #bbf7d0!important;color:#166534!important;animation:none!important}
.rev-badge,.cheat-badge{position:static!important;display:inline-flex!important;border-radius:8px!important;padding:6px 9px!important;background:#f8fafc!important;border:1px solid var(--nv-line)!important;color:#4b5563!important;animation:none!important}
.out{border-top:1px solid var(--nv-line)!important}.out .big{font-size:24px!important}.out .big.win{color:#15803d!important;text-shadow:none!important}.out .big.lose{color:var(--nv-danger)!important;text-shadow:none!important}.out .big.jp{background:none!important;-webkit-text-fill-color:initial!important;color:#92400e!important;filter:none!important;animation:none!important}
.bet-card{padding:16px 18px!important;margin-bottom:12px!important;background:#fff!important}
.bet-lbl{color:var(--nv-muted)!important}.bet-lbl:before{content:'BET'!important;font-size:9px!important;color:var(--nv-accent)!important}
.bet-val{color:var(--nv-ink)!important;text-shadow:none!important;font-size:22px!important}.bet-str b{color:var(--nv-accent)!important;text-shadow:none!important}
.prog{padding:16px 18px!important}.prog-lbl{color:var(--nv-muted)!important}.prog-lbl b{color:var(--nv-ink)!important}.prog-bar{height:7px!important;background:#eef2f3!important;border:0!important}.prog-fill{background:var(--nv-accent)!important;box-shadow:none!important;animation:none!important}
/* NAV — new segmented dock */
.nav{left:50%!important;right:auto!important;bottom:12px!important;transform:translateX(-50%)!important;width:min(700px,calc(100% - 28px))!important;padding:6px!important;gap:4px!important;background:#111827!important;border:0!important;border-radius:16px!important;box-shadow:0 12px 30px rgba(17,24,39,.22)!important;backdrop-filter:none!important}
.nav-btn{max-width:none!important;padding:12px 8px!important;border:0!important;border-radius:11px!important;background:transparent!important;color:#9ca3af!important;letter-spacing:.5px!important;font-size:10px!important}
.nav-btn.on{background:#fff!important;color:#111827!important;box-shadow:none!important}
/* HISTORY — compact ledger, not cards from previous version */
.h-head{margin:0!important;padding:18px!important;border-radius:0!important;border-left:0!important;border-right:0!important;display:flex!important}
.h-title{font-size:17px!important;letter-spacing:.2px!important;color:var(--nv-ink)!important;text-transform:none!important}
.h-count{background:#f3f4f6!important;color:#4b5563!important;border:1px solid var(--nv-line)!important;border-radius:8px!important}
.h-scroll{padding:12px 16px 96px!important;max-width:760px!important;width:100%!important;margin:0 auto!important}
.h-row{background:#fff!important;border:1px solid var(--nv-line)!important;border-left:1px solid var(--nv-line)!important;border-radius:12px!important;box-shadow:none!important;padding:13px 14px!important;margin-bottom:7px!important}
.h-row.win{background:#f7fcf9!important;border-color:#d1fae5!important}.h-row.lose{background:#fffafa!important;border-color:#fee2e2!important}.h-row.jp{background:#fffcf5!important;border-color:#fde68a!important;box-shadow:none!important}
.h-sid{color:#6b7280!important;font-size:11px!important;min-width:54px!important}.h-mid .r1{color:var(--nv-ink)!important}.h-mid .r2{color:#9ca3af!important}.h-amt.win{color:#15803d!important}.h-amt.lose{color:var(--nv-danger)!important}
.empty{color:#9ca3af!important}
/* PURCHASE */
.purchase-screen{background:var(--nv-bg)!important}.purchase-screen:before{display:none!important}
.purchase-wrap{max-width:760px!important;padding:18px!important}.purchase-card{max-width:680px!important;border-radius:20px!important;padding:20px!important}
.purchase-emblem{background:#111827!important;border-radius:14px!important;box-shadow:none!important}.purchase-title{color:var(--nv-ink)!important}.purchase-sub{color:var(--nv-muted)!important}
.purchase-back{background:#fff!important;color:#374151!important;border-color:var(--nv-line)!important;box-shadow:none!important}
.purchase-plans{gap:10px!important}.purchase-plan{background:#fff!important;border:1px solid var(--nv-line)!important;border-radius:14px!important;box-shadow:none!important}.purchase-plan:before,.purchase-plan:after{display:none!important}.purchase-plan.featured{background:#f7fcf9!important;border-color:#86efac!important;box-shadow:none!important}
/* ADMIN */
.admin-shell{border-radius:20px!important;background:#fff!important}.admin-shell:before{display:none!important}.admin-kicker,.admin-section-title{color:var(--nv-accent)!important}.admin-brand{color:var(--nv-ink)!important}.admin-mark{background:#111827!important;box-shadow:none!important}.admin-revenue{background:#111827!important;box-shadow:none!important}.admin-revenue:after{display:none!important}.admin-section{background:#f9fafb!important}.admin-item{background:#fff!important;box-shadow:none!important}.admin-create{background:#fff!important;border-color:var(--nv-line)!important}.admin-quick-return{background:#111827!important;border:0!important;box-shadow:0 10px 22px rgba(17,24,39,.18)!important}
/* floating / toast cleanup */
.toast{background:#111827!important;color:#fff!important;border:0!important;box-shadow:0 10px 24px rgba(17,24,39,.2)!important}
@media(min-width:800px){
 .header{padding-left:28px!important;padding-right:28px!important}
 .scroll,.h-scroll{max-width:900px!important}
 .res-card{min-height:300px!important}
 .nav{bottom:22px!important}
}
@media(max-width:520px){
 .scroll{padding:12px 12px 92px!important}.h-scroll{padding:10px 12px 92px!important}.wrap{padding:14px!important}.card{padding:26px 20px!important}
 .bal-card{grid-template-columns:1fr!important}.bal-val{font-size:38px!important}.res-val{font-size:48px!important}.purchase-wrap{padding:12px!important}.purchase-plans{grid-template-columns:1fr 1fr!important}
}
</style>


<style id="sharp-ui-v4">
/* SHARP V4 — giao diện mới: Obsidian / Emerald / Amber.
   Chỉ thay đổi CSS, không thay đổi PHP/JS/thuật toán/chức năng. */
:root{
  --sh-bg:#070b0a;
  --sh-bg2:#0b1110;
  --sh-panel:#0f1715;
  --sh-panel2:#121d1a;
  --sh-line:#20332d;
  --sh-line2:#29453b;
  --sh-text:#f4f8f6;
  --sh-muted:#82958d;
  --sh-green:#35e6a1;
  --sh-green2:#18b77d;
  --sh-amber:#ffc15a;
  --sh-red:#ff6578;
  --sh-blue:#71c8ff;
  --sh-shadow:0 16px 50px rgba(0,0,0,.38);
}
html,body{
  background:var(--sh-bg)!important;
  color:var(--sh-text)!important;
  font-family:Inter,-apple-system,BlinkMacSystemFont,"SF Pro Display","Segoe UI",sans-serif!important;
}
body{
  background:
    radial-gradient(circle at 88% -8%,rgba(53,230,161,.10),transparent 27%),
    radial-gradient(circle at -8% 55%,rgba(255,193,90,.06),transparent 25%),
    linear-gradient(180deg,#070b0a 0%,#080d0c 55%,#060908 100%)!important;
}
#app,.screen{background:transparent!important}
.bg-layer,.aurora,.orb,.petal,#particles{display:none!important}
*{box-sizing:border-box;scrollbar-width:thin;scrollbar-color:#294139 transparent}
::-webkit-scrollbar{width:5px;height:5px}
::-webkit-scrollbar-thumb{background:#294139;border-radius:99px}

/* COMMON SURFACES */
.card,.glass,.bal-card,.res-card,.bet-card,.prog,.h-head,
.purchase-card,.admin-shell,.admin-section,.admin-item,.stat,.hint,
.result-hero,.result-terminal-v2,.history-card,.analysis-card,.lobby-card{
  background:linear-gradient(145deg,rgba(16,24,21,.98),rgba(10,16,14,.98))!important;
  color:var(--sh-text)!important;
  border:1px solid var(--sh-line)!important;
  border-radius:18px!important;
  box-shadow:var(--sh-shadow),inset 0 1px rgba(255,255,255,.025)!important;
  backdrop-filter:none!important;
  -webkit-backdrop-filter:none!important;
}
.glass:before,.glass:after,.neon:after,.card:before,.card:after{display:none!important}

/* LOGIN / LICENSE */
.wrap{padding:20px!important;align-items:center!important}
.card{max-width:440px!important;padding:30px 24px!important}
.logo{
  width:76px!important;height:76px!important;border-radius:18px!important;
  border:1px solid #315248!important;background:#0d1815!important;
  box-shadow:0 0 0 6px rgba(53,230,161,.04),0 14px 35px rgba(0,0,0,.35)!important;
  animation:none!important;
}
.brand{
  font-size:23px!important;letter-spacing:2.4px!important;
  color:#f5faf7!important;background:none!important;
  -webkit-text-fill-color:#f5faf7!important;filter:none!important;animation:none!important;
}
.brand-sub{color:#71847c!important;letter-spacing:1.3px!important}
.brand-sub b,.brand-sub a,.foot a{color:var(--sh-green)!important}
.field label{color:#82968d!important;font-size:10px!important;letter-spacing:1px!important}
.field input,.adminSelect{
  background:#090f0d!important;color:#f3f8f5!important;
  border:1px solid #243b33!important;border-radius:11px!important;
  box-shadow:inset 0 1px 8px rgba(0,0,0,.18)!important;
}
.field input:focus{
  border-color:var(--sh-green2)!important;
  box-shadow:0 0 0 3px rgba(53,230,161,.09)!important;
}
.field input::placeholder{color:#52675e!important}
.btn{
  background:#14231e!important;color:#eafff6!important;
  border:1px solid #2a4a3e!important;border-radius:11px!important;
  box-shadow:none!important;letter-spacing:.6px!important;
}
.btn:hover:not(:disabled){
  background:#183027!important;border-color:#3b735e!important;
  transform:translateY(-1px)!important;box-shadow:0 10px 24px rgba(0,0,0,.24)!important;
}
.btn-soft,.back-btn{background:#0b1210!important;color:#9caf a4!important;border-color:#243a32!important}
.msg{background:#0b1411!important;border:1px solid #263f35!important;color:#a9bbb4!important;border-radius:10px!important}
.msg.success{color:var(--sh-green)!important;border-color:rgba(53,230,161,.25)!important}
.msg.err{color:var(--sh-red)!important;border-color:rgba(255,101,120,.25)!important}
.stat{background:#0c1512!important;border-color:#21382f!important;box-shadow:none!important}
.stat .lbl{color:#71857c!important}
.stat .val,.bal-val,.name,.title{color:#eff8f4!important}

/* HEADER */
.header{
  margin:0!important;padding:11px 15px!important;height:64px!important;
  border:0!important;border-bottom:1px solid #1b2b25!important;border-radius:0!important;
  background:rgba(8,13,12,.97)!important;box-shadow:0 8px 25px rgba(0,0,0,.22)!important;
}
.hlogo{width:42px!important;height:42px!important;border-radius:12px!important;border:1px solid #2a473d!important;background:#0e1916!important;box-shadow:none!important}
.hbrand h1{
  font-size:14px!important;letter-spacing:1.5px!important;
  color:#f2f7f4!important;background:none!important;-webkit-text-fill-color:initial!important;
}
.hbrand small{color:#5f776c!important;font-size:8px!important}
.hact .act,.act{
  width:40px!important;height:40px!important;border-radius:10px!important;
  background:#101a17!important;border:1px solid #253c34!important;color:#9db1a8!important;box-shadow:none!important;
}
.pulse-dot{box-shadow:0 0 0 4px rgba(53,230,161,.08),0 0 12px rgba(53,230,161,.35)!important}

/* MAIN CONTENT */
.scroll{padding:14px 14px 98px!important;max-width:860px!important;width:100%!important;margin:auto!important}
.bal-card{padding:18px 20px!important;margin-bottom:11px!important}
.bal-lbl,.bet-lbl{color:#71857c!important}
.bal-lbl:before,.bet-lbl:before{
  color:var(--sh-green)!important;font-size:9px!important;
}
.bal-val{font-size:40px!important;color:#f4faf7!important;text-shadow:none!important}
.bal-suf{color:#73877e!important}
.res-card{
  padding:20px!important;margin-bottom:11px!important;min-height:250px!important;
  background:linear-gradient(145deg,#101a17,#0b1210)!important;
}
.res-sess{color:#70847b!important}
.res-lbl{color:#72867d!important}
.res-val{
  font-size:52px!important;letter-spacing:-1.5px!important;
  text-align:left!important;text-shadow:none!important;filter:none!important;animation:none!important;
}
.res-val.tai,.tai{color:var(--sh-green)!important;background:none!important;-webkit-text-fill-color:initial!important}
.res-val.xiu,.xiu{color:var(--sh-amber)!important;background:none!important;-webkit-text-fill-color:initial!important}
.res-val.wait{color:#72847d!important}
.conf-badge{
  background:rgba(53,230,161,.08)!important;border:1px solid rgba(53,230,161,.22)!important;
  color:#6df0bb!important;border-radius:8px!important;animation:none!important;
}
.rev-badge,.cheat-badge{
  background:#0b1411!important;border:1px solid #223a31!important;color:#849890!important;
  border-radius:8px!important;animation:none!important;
}
.out{border-top:1px solid #1d3029!important}
.out .big.win{color:var(--sh-green)!important;text-shadow:none!important}
.out .big.lose{color:var(--sh-red)!important;text-shadow:none!important}
.out .big.jp{color:var(--sh-amber)!important;background:none!important;-webkit-text-fill-color:initial!important}

/* BET / ANALYSIS */
.bet-card{padding:15px 17px!important;margin-bottom:11px!important;background:#0d1613!important}
.bet-val{color:#edf6f2!important;text-shadow:none!important}
.bet-str b{color:var(--sh-green)!important;text-shadow:none!important}
.prog{padding:15px 17px!important}
.prog-lbl{color:#748980!important}
.prog-lbl b{color:#e8f2ee!important}
.prog-bar{height:7px!important;background:#080e0c!important;border:1px solid #1e332b!important}
.prog-fill{background:linear-gradient(90deg,#1dbb80,#6be8b7)!important;box-shadow:none!important;animation:none!important}
.prediction,.pred-box,.result-box{
  background:#0b1411!important;border:1px solid #223a31!important;border-radius:14px!important;
}
.tag,.chip,.safe-chip,.conf-badge{
  background:#0c1713!important;border:1px solid #244036!important;color:#8da39a!important;
}
.analysis-grid>div,.analysis-leader,.lobby-control-item,.bet-metrics>div{
  background:#0b1512!important;border:1px solid #20382f!important;border-radius:11px!important;
}
.analysis-grid b,.analysis-leader b,.bet-metrics strong{color:#e8f2ee!important}

/* HISTORY — compact and easy to scan */
.history-screen{background:transparent!important}
.history-screen .history-headbar{
  margin:7px 8px 8px!important;padding:14px!important;border-radius:15px!important;
  background:#0d1613!important;border:1px solid #223a31!important;box-shadow:none!important;
}
.history-screen .history-headbar h2{font-size:18px!important;color:#f2f7f4!important}
.history-screen .history-headbar p{font-size:8px!important;color:#657b71!important}
.history-screen .history-count{
  background:#10251d!important;border:1px solid #2b4f41!important;color:#66e9b6!important;border-radius:10px!important;
}
.history-screen .history-summary{gap:6px!important;padding:0 8px 7px!important}
.history-screen .history-summary>div{
  background:#0c1512!important;border:1px solid #20362e!important;border-radius:11px!important;
  box-shadow:none!important;
}
.history-screen .history-summary small{color:#687d74!important}
.history-screen .history-summary b{color:#edf5f2!important}
.history-screen .history-summary .pl-card.profit b{color:var(--sh-green)!important}
.history-screen .history-summary .pl-card.loss b{color:var(--sh-red)!important}
.history-screen .history-scroll-v2{max-height:calc(100dvh - 235px)!important;padding:2px 8px 92px!important}
.history-screen .history-list{gap:5px!important}
.history-screen .history-card{
  grid-template-columns:34px minmax(0,1fr) auto!important;gap:8px!important;
  padding:8px 9px!important;border-radius:10px!important;
  background:#0c1512!important;border:1px solid #1c3028!important;box-shadow:none!important;
}
.history-screen .history-card.win{border-left:2px solid var(--sh-green)!important}
.history-screen .history-card.lose{border-left:2px solid var(--sh-red)!important}
.history-screen .history-index{font-size:8px!important;color:#536a60!important}
.history-screen .history-head b{font-size:10px!important;color:#e2ece8!important}
.history-screen .history-head span{font-size:7px!important;color:#5f746b!important}
.history-screen .history-meta{gap:5px!important;font-size:7px!important;color:#6e8379!important}
.history-screen .history-delta{font-size:9px!important;min-width:46px!important}
.history-screen .history-delta strong{font-size:9px!important}
.mini-status.good{color:var(--sh-green)!important}
.mini-status.bad{color:var(--sh-red)!important}

/* BOTTOM NAV — clear segmented control */
.nav{
  left:50%!important;right:auto!important;bottom:10px!important;
  transform:translateX(-50%)!important;width:min(720px,calc(100% - 20px))!important;
  padding:6px!important;gap:4px!important;border-radius:15px!important;
  background:#0b1210!important;border:1px solid #22372f!important;
  box-shadow:0 15px 40px rgba(0,0,0,.40)!important;backdrop-filter:none!important;
}
.nav-btn{
  max-width:none!important;padding:11px 8px!important;border:0!important;border-radius:10px!important;
  background:transparent!important;color:#6f847a!important;font-size:10px!important;font-weight:800!important;
}
.nav-btn.on{
  background:#163126!important;color:#69efba!important;border:1px solid #2d5a48!important;
  box-shadow:none!important;
}

/* PURCHASE / PAYMENT */
.purchase-screen{background:transparent!important}
.purchase-wrap{max-width:780px!important;padding:14px!important}
.purchase-card{background:#0d1613!important;border:1px solid #243d34!important}
.purchase-head{border-bottom:1px solid #20352d!important}
.purchase-emblem{background:#10251d!important;color:var(--sh-green)!important;border:1px solid #2d5546!important;box-shadow:none!important}
.purchase-title{color:#eef7f3!important}
.purchase-sub{color:#71867d!important}
.purchase-plan{
  background:#0b1411!important;border:1px solid #243c33!important;
  border-radius:13px!important;color:#dce9e4!important;box-shadow:none!important;
}
.purchase-plan:hover,.purchase-plan.featured{
  background:#10231b!important;border-color:#3c765f!important;box-shadow:0 0 0 1px rgba(53,230,161,.05)!important;
}
.plan-price{color:var(--sh-green)!important}
.plan-duration{color:#80948b!important}
.plan-buy{color:#687e74!important}
.purchase-note,.payment-instruction{
  background:#0a1310!important;border:1px solid #20372e!important;color:#758b82!important;border-radius:11px!important;
}
.payment-summary,.payment-details,.payment-line{background:#0a1310!important;border-color:#20372e!important}
.payment-value{color:#edf6f2!important}.payment-label{color:#71877d!important}
.payment-copy{background:#11261e!important;color:#6debb8!important;border-color:#2d5546!important}
.purchase-primary{
  background:linear-gradient(135deg,#168e64,#25c88d)!important;color:#03110b!important;
  border:0!important;box-shadow:0 10px 25px rgba(24,183,125,.14)!important;border-radius:11px!important;
}
.purchase-alt{background:#0b1411!important;color:#83988f!important;border:1px solid #243b33!important;border-radius:11px!important}
.payment-timer{color:var(--sh-amber)!important}
.payment-qr{background:#fff!important;border-radius:11px!important;padding:8px!important}

/* ADMIN */
.admin-shell{background:#0c1512!important;border-color:#243d34!important}
.admin-shell:before{background:linear-gradient(90deg,#35e6a1,#ffc15a,#35e6a1)!important;height:3px!important}
.admin-top{border-color:#20362d!important}
.admin-kicker,.admin-section-title{color:var(--sh-green)!important}
.admin-brand{color:#eff7f3!important;background:none!important;-webkit-text-fill-color:#eff7f3!important}
.admin-mark{background:#10261e!important;color:var(--sh-green)!important;border:1px solid #2e5948!important;box-shadow:none!important}
.admin-revenue{background:#102019!important;border:1px solid #29483b!important;box-shadow:none!important}
.admin-revenue span{color:#71877d!important}.admin-revenue strong{color:#eef7f3!important}.admin-revenue small{color:#657a71!important}
.admin-create-lock{background:#0a1310!important;border-color:#243b32!important;color:#7d9289!important}
.admin-create{background:#0c1512!important;border-color:#22392f!important}
.admin-section{background:#0a1310!important;border-color:#20372e!important}
.admin-item{background:#0d1714!important;border-color:#223a31!important;box-shadow:none!important}
.admin-item-head>b{color:#e4eee9!important}.admin-meta{color:#71867d!important}
.admin-status{background:#142019!important;color:#7e938a!important}
.admin-status.active{background:rgba(53,230,161,.08)!important;color:var(--sh-green)!important}
.admin-status.unused{background:rgba(255,193,90,.08)!important;color:var(--sh-amber)!important}
.admin-status.inactive{background:rgba(255,101,120,.08)!important;color:var(--sh-red)!important}
.admin-delete{background:rgba(255,101,120,.07)!important;border-color:rgba(255,101,120,.22)!important;color:var(--sh-red)!important}
.admin-approve{background:rgba(53,230,161,.07)!important;border-color:rgba(53,230,161,.22)!important;color:var(--sh-green)!important}
.admin-foot{color:#536a60!important}
.admin-quick-return{background:#11271f!important;border-color:#2b5847!important;color:var(--sh-green)!important;box-shadow:none!important}

/* TOAST / MISC */
.toast{background:#101b17!important;color:#e9f4f0!important;border:1px solid #29463b!important;box-shadow:0 15px 40px rgba(0,0,0,.42)!important}
.foot{color:#536960!important}

@media(max-width:700px){
  .wrap{padding:13px!important}
  .card{max-width:100%!important;padding:25px 18px!important}
  .header{padding:10px 11px!important}
  .scroll{padding:10px 9px 92px!important}
  .res-card{min-height:230px!important}
  .res-val{font-size:47px!important}
  .nav{width:calc(100% - 14px)!important;bottom:7px!important}
  .nav-btn{padding:10px 5px!important;font-size:9px!important}
  .history-screen .history-card{grid-template-columns:30px minmax(0,1fr) auto!important;padding:7px 8px!important}
  .purchase-wrap{padding:10px!important}
}
</style>

</body>
</html>
<?php }

