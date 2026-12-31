<?php
// Advisory lexical references only. Never include or execute inspected plugin source.
require_once __DIR__ . '/source_tokens.php';

function deprecation_references(string $source): array {
    // Fixed repository catalogue, reviewed against an immutable Moodle source revision.
    $raw = file_get_contents(__DIR__ . '/deprecation_catalog.json', false, null, 0, 65537);
    if ($raw === false || strlen($raw) > 65536) throw new RuntimeException('Invalid catalogue');
    $data = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
    if (($data['schemaVersion'] ?? null) !== 1 || !is_array($data['entries'] ?? null) || !$data['entries']) {
        throw new RuntimeException('Invalid catalogue');
    }
    $catalog = $data['entries'];
    $ts = quality_source_tokens($source);
    $findings = [];
    foreach ($ts as $i => $token) {
        if (!is_array($token) || !in_array($token[0], [T_STRING, T_NAME_FULLY_QUALIFIED], true)) continue;
        $name = strtolower(ltrim($token[1], '\\'));
        if (!isset($catalog[$name]) || ($ts[$i+1] ?? null) !== '(') continue;
        $prev = $ts[$i-1] ?? null;
        if ($prev === '&' || (is_array($prev) && $prev[1] === '&')) {
            $prev = $ts[$i-2] ?? null;
        }
        if (is_array($prev) && in_array($prev[0], [
                T_FUNCTION, T_NEW, T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_ATTRIBUTE
            ], true)) continue;
        $findings[] = ['name'=>$name, 'line'=>$token[2],
            'qualification'=>$token[0] === T_NAME_FULLY_QUALIFIED ? 'explicit-global' : 'unqualified-candidate',
            ...$catalog[$name]];
    }
    return $findings;
}

try {
    if ($argc !== 2 || !is_file($argv[1]) || is_link($argv[1]) || filesize($argv[1]) > 2000000) {
        throw new RuntimeException('Invalid source');
    }
    $source = file_get_contents($argv[1], false, null, 0, 2000001);
    if ($source === false || strlen($source) > 2000000) throw new RuntimeException('Unreadable or oversized source');
    echo json_encode(deprecation_references($source), JSON_THROW_ON_ERROR), PHP_EOL;
} catch (Throwable $e) {
    fwrite(STDERR, "Deprecation scan failed\n");
    exit(1);
}
