<?php
// Advisory lexical references only. Never include or execute inspected plugin source.
require_once __DIR__ . '/source_tokens.php';

function deprecation_references(string $source): array {
    // Source: Moodle 5.2 commit 7b9d4dc356da0ade6d1c31083ce6c2869c9bc03a,
    // public/lib/deprecatedlib.php. Lines point to declarations, not guessed removal dates.
    $catalog = [
        'get_plugin_types' => ['stage'=>'deprecated', 'replacement'=>'core_component::get_plugin_types()', 'sourceLine'=>81],
        'get_plugin_list' => ['stage'=>'deprecated', 'replacement'=>'core_component::get_plugin_list()', 'sourceLine'=>114],
        'get_plugin_directory' => ['stage'=>'deprecated', 'replacement'=>'core_component::get_plugin_directory()', 'sourceLine'=>153],
        'disable_output_buffering' => ['stage'=>'final-deprecated', 'replacement'=>'Do not use; review buffering requirements.', 'sourceLine'=>282],
        'calendar_sub_month' => ['stage'=>'deprecated', 'replacement'=>'Calendar instance get_prev_month($year, $month); review argument order.', 'sourceLine'=>583],
        'calendar_add_month' => ['stage'=>'deprecated', 'replacement'=>'Calendar instance get_next_month($year, $month); review argument order.', 'sourceLine'=>604],
        'file_encode_url' => ['stage'=>'deprecated', 'replacement'=>'core URL factory methods; review file-serving semantics.', 'sourceLine'=>659],
        'badges_get_default_issuer' => ['stage'=>'deprecated', 'replacement'=>'No replacement documented; review whether functionality is still required.', 'sourceLine'=>700],
    ];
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
