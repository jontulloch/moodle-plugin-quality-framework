<?php
// Static token analysis only. Never execute inspected code.
function capability_signals(string $source): array {
    $ts = array_values(array_filter(token_get_all($source), static fn($t) =>
        !is_array($t) || !in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)));
    $guards = [];
    $operations = [];
    $depth = 0;
    $paren = 0;
    $statementStart = true;
    $priorExit = false;
    $names = ['require_capability', 'has_capability', 'is_siteadmin'];
    $roles = [];
    $references = [];
    $sensitive = ['get_record', 'get_records', 'get_record_sql', 'get_records_sql',
        'execute', 'insert_record', 'update_record', 'delete_records', 'send_stored_file',
        'file_get_contents', 'readfile', 'redirect'];
    foreach ($ts as $i => $t) {
        if ($t === '{') { $depth++; $statementStart = true; continue; }
        if ($t === '}') { $depth--; $statementStart = false; continue; }
        if ($t === '(') { $paren++; $statementStart = false; continue; }
        if ($t === ')') { $paren--; $statementStart = false; continue; }
        if ($t === ';') { $statementStart = $paren === 0 && $depth === 0; continue; }
        if (is_array($t)) {
            if ($t[0] === T_OPEN_TAG) { $statementStart = true; continue; }
            if (in_array($t[0], [T_RETURN, T_EXIT, T_THROW, T_GOTO, T_IF, T_ELSEIF, T_ELSE, T_SWITCH, T_FOR, T_FOREACH, T_WHILE, T_DO, T_TRY, T_CATCH, T_FINALLY, T_FUNCTION, T_FN, T_NAMESPACE, T_USE], true)) $priorExit = true;
            if (in_array($t[0], [T_ECHO, T_PRINT, T_INLINE_HTML], true)) {
                $operations[] = $i;
            }
            $name = strtolower($t[1]);
            // PHP 8 tokenizes fully qualified names separately.
            if ($t[0] === T_NAME_FULLY_QUALIFIED) $name = ltrim($name, '\\');
            if (in_array($t[0], [T_STRING, T_NAME_FULLY_QUALIFIED], true) && ($ts[$i+1] ?? null) === '(') {
                $prev = $ts[$i-1] ?? null;
                $member = is_array($prev) && in_array($prev[0], [T_OBJECT_OPERATOR,T_NULLSAFE_OBJECT_OPERATOR,T_DOUBLE_COLON,T_FUNCTION,T_NEW], true);
                if (!$member && in_array($name, ['user_has_role_assignment', 'get_user_roles', 'get_role_users'], true)) $roles[] = ['name'=>$name,'line'=>$t[2]];
                if (!$member && in_array($name,$names,true) && !(is_array($ts[$i+2]??null) && $ts[$i+2][0]===T_ELLIPSIS && ($ts[$i+3]??null)===')')) {
                    $arg = $ts[$i+2] ?? null;
                    if ($name !== 'is_siteadmin' && is_array($arg) && $arg[0] === T_CONSTANT_ENCAPSED_STRING) {
                        $cap = substr($arg[1],1,-1);
                        if (preg_match('~^[a-z][a-z0-9_]*(?:/[a-z][a-z0-9_]*)?:[a-zA-Z0-9_]+$~D', $cap)) $references[] = $cap;
                    }
                    $guards[] = ['index'=>$i,'line'=>$t[2],'name'=>$name,
                        'directTopLevel'=>$depth === 0 && $paren === 0 && $statementStart && !$priorExit];
                }
                if (in_array($name,$sensitive,true)) $operations[] = $i;
            }
        }
        $statementStart = false;
    }
    $direct = array_values(array_filter($guards, static fn($g)=>$g['directTopLevel'] && $g['name'] === 'require_capability'));
    $early = $direct && (!$operations || $direct[0]['index'] < min($operations));
    $classification = $early ? 'early-direct-signal' : ($direct ? 'late-direct-signal' :
        ($guards ? 'non-enforcing-or-uncertain-signal' : 'missing-direct-signal'));
    return ['classification'=>$classification,'guards'=>array_map(static function($g) {
        unset($g['index']); return $g;
    },$guards),'references'=>array_values(array_unique($references)), 'roleApiSignals'=>$roles, 'selectedOperationCount'=>count($operations),'assessment'=>'Review required'];
}
try {
    if ($argc !== 2 || !is_file($argv[1]) || is_link($argv[1]) || filesize($argv[1]) > 2000000) {
        throw new RuntimeException('Invalid source');
    }
    $source = file_get_contents($argv[1]);
    if ($source === false) throw new RuntimeException('Unreadable source');
    echo json_encode(capability_signals($source), JSON_THROW_ON_ERROR), PHP_EOL;
} catch (Throwable $e) {
    fwrite(STDERR, "Capability scan failed: ".get_class($e)."\n");
    exit(1);
}
