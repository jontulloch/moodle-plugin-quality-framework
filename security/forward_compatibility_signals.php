<?php
// Source-only literal metadata and conventional receiver reference inventory.
require_once __DIR__ . '/source_tokens.php';

function token_is($token, int $kind, ?string $text = null): bool {
    return is_array($token) && $token[0] === $kind && ($text === null || $token[1] === $text);
}

function branch_number($token): int {
    if (!token_is($token, T_LNUMBER) || !preg_match('/^[1-9][0-9]{2}$/D', $token[1])) {
        throw new RuntimeException('Nonliteral branch number');
    }
    return (int) $token[1];
}

function review_source(string $source, bool $version): array {
    $ts = quality_source_tokens($source);
    $meta = [];
    $findings = [];
    foreach ($ts as $i => $token) {
        $operator = $ts[$i + 1] ?? null;
        $member = $ts[$i + 2] ?? null;
        if (token_is($token, T_VARIABLE, '$CFG') &&
                (token_is($operator, T_OBJECT_OPERATOR) || token_is($operator, T_NULLSAFE_OBJECT_OPERATOR)) &&
                token_is($member, T_STRING, 'httpswwwroot')) {
            $findings[] = ['rule' => 'cfg-httpswwwroot', 'line' => $member[2]];
        }
        if (!$version || !token_is($token, T_VARIABLE, '$plugin') || !token_is($operator, T_OBJECT_OPERATOR)
                || !token_is($member, T_STRING)
                || !in_array($member[1], ['requires', 'supported', 'incompatible'], true)) {
            continue;
        }
        $name = $member[1];
        if (array_key_exists($name, $meta) || ($ts[$i + 3] ?? null) !== '=') {
            throw new RuntimeException('Ambiguous version declaration');
        }
        $j = $i + 4;
        $value = $ts[$j] ?? null;
        if ($name === 'requires') {
            if ((!token_is($value, T_LNUMBER) && !token_is($value, T_DNUMBER)) ||
                    !preg_match('/^[1-9][0-9]{9}(?:\.[0-9]{1,2})?$/D', $value[1])) {
                throw new RuntimeException('Nonliteral minimum version');
            }
            $meta[$name] = $value[1];
            $j++;
        } else if ($name === 'incompatible') {
            $meta[$name] = branch_number($value);
            $j++;
        } else {
            $end = ']';
            if (token_is($value, T_ARRAY) && ($ts[$j + 1] ?? null) === '(') {
                $end = ')';
                $j++;
            } else if ($value !== '[') {
                throw new RuntimeException('Nonliteral supported range');
            }
            $low = branch_number($ts[++$j] ?? null);
            if (($ts[++$j] ?? null) !== ',') throw new RuntimeException('Invalid range');
            $high = branch_number($ts[++$j] ?? null);
            if (($ts[++$j] ?? null) === ',') $j++;
            if (($ts[$j++] ?? null) !== $end || $low > $high) throw new RuntimeException('Invalid range');
            $meta[$name] = [$low, $high];
        }
        if (($ts[$j] ?? null) !== ';') throw new RuntimeException('Nonliteral version expression');
    }
    return ['metadata' => $version ? (object) $meta : null, 'findings' => $findings];
}

try {
    if ($argc !== 3 || !in_array($argv[2], ['version', 'source'], true) ||
            !is_file($argv[1]) || is_link($argv[1]) || filesize($argv[1]) > 2000000) {
        throw new RuntimeException('Invalid source');
    }
    $raw = file_get_contents($argv[1], false, null, 0, 2000001);
    if ($raw === false || strlen($raw) > 2000000) throw new RuntimeException('Invalid source');
    echo json_encode(review_source($raw, $argv[2] === 'version'), JSON_THROW_ON_ERROR), PHP_EOL;
} catch (Throwable $e) {
    fwrite(STDERR, 'Forward compatibility source inspection failed: ' . get_class($e) . PHP_EOL);
    exit(1);
}
