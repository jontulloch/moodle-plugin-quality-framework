<?php
// Advisory lexical references only. Never include or execute inspected plugin source.
require_once __DIR__ . '/source_tokens.php';

function deprecation_references(string $source): array {
    // Fixed repository catalogue, reviewed against an immutable Moodle source revision.
    $raw = file_get_contents(__DIR__ . '/deprecation_catalog.json', false, null, 0, 65537);
    if ($raw === false || strlen($raw) > 65536) throw new RuntimeException('Invalid catalogue');
    $data = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
    if (($data['schemaVersion'] ?? null) !== 2 || !is_array($data['entries'] ?? null) || !$data['entries']
            || !is_array($data['symbols'] ?? null) || !$data['symbols']) {
        throw new RuntimeException('Invalid catalogue');
    }
    $catalog = $data['entries'];
    $symbols = $data['symbols'];
    $ts = quality_source_tokens($source);
    $findings = [];
    foreach ($ts as $i => $token) {
        if (!is_array($token)) continue;
        // Class references with explicit syntax. A relative name may resolve elsewhere.
        $before = $ts[$i-1] ?? null;
        $after = $ts[$i+1] ?? null;
        if (in_array($token[0], [T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED], true)) {
            $class = strtolower(ltrim($token[1], '\\'));
            $qualification = $token[0] === T_NAME_FULLY_QUALIFIED ? 'explicit-class' : 'relative-class-candidate';
            $context = (is_array($before) && in_array($before[0], [T_NEW, T_EXTENDS, T_INSTANCEOF], true))
                || (is_array($after) && $after[0] === T_DOUBLE_COLON);
            if ($context && ($symbols[$class]['kind'] ?? null) === 'class') {
                $findings[] = ['name'=>$class, 'line'=>$token[2], 'qualification'=>$qualification, ...$symbols[$class]];
            }
            if (is_array($after) && $after[0] === T_DOUBLE_COLON) {
                $method = $ts[$i+2] ?? null;
                if (is_array($method) && $method[0] === T_STRING && ($ts[$i+3] ?? null) === '(') {
                    $symbol = $class . '::' . strtolower($method[1]);
                    if (($symbols[$symbol]['kind'] ?? null) === 'static-method') {
                        $findings[] = ['name'=>$symbol, 'line'=>$method[2], 'qualification'=>$qualification, ...$symbols[$symbol]];
                    }
                }
            }
        }
        // Moodle's conventional renderer variable is a heuristic, not a proven type.
        if ($token[0] === T_VARIABLE && $token[1] === '$OUTPUT'
                && is_array($after) && in_array($after[0], [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR], true)) {
            $method = $ts[$i+2] ?? null;
            if (is_array($method) && $method[0] === T_STRING && ($ts[$i+3] ?? null) === '(') {
                $symbol = 'core\output\core_renderer::' . strtolower($method[1]);
                if (($symbols[$symbol]['kind'] ?? null) === 'output-method') {
                    $findings[] = ['name'=>$symbol, 'line'=>$method[2], 'qualification'=>'output-receiver-candidate', ...$symbols[$symbol]];
                }
            }
        }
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
