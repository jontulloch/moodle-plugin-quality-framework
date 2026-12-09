<?php
// Static source inspection only; no inspected PHP is executed.
function context_signals(string $source): array {
    $ts = array_values(array_filter(token_get_all($source), static fn($t) =>
        !is_array($t) || !in_array($t[0], [T_WHITESPACE,T_COMMENT,T_DOC_COMMENT], true)));
    $contexts = [];
    $requests = [];
    $groups = [];
    $ownership = 0;
    $validation = 0;
    $capContexts = [];
    $contextVars = [];
    $levels = ['context_system','context_coursecat','context_course','context_module','context_user','context_block'];
    $groupApis = ['groups_is_member','groups_get_activity_group','groups_get_activity_allowed_groups','groups_get_all_groups','groups_get_activity_groupmode','groups_get_course_groupmode','groups_has_membership'];
    $idNames = ['id','courseid','cmid','userid','groupid','contextid','categoryid','assignmentid','submissionid'];
    $name = static fn($t) => is_array($t) ? strtolower(ltrim($t[1], '\\')) : '';
    foreach ($ts as $i=>$t) {
        if (!is_array($t)) continue;
        $n = $name($t);
        $next = $ts[$i+1] ?? null;
        $prev = $ts[$i-1] ?? null;
        if (in_array($t[0],[T_STRING,T_NAME_FULLY_QUALIFIED],true) && in_array($n,$levels,true)
                && is_array($next) && $next[0] === T_DOUBLE_COLON
                && $name($ts[$i+2] ?? null) === 'instance' && ($ts[$i+3] ?? null) === '(') {
            $contexts[] = $n;
            $v = $ts[$i-2] ?? null;
            if ($prev === '=' && is_array($v) && $v[0] === T_VARIABLE) {
                $contextVars[$v[1]][] = $n;
            }
        }
        if ($next === '(' && in_array($t[0],[T_STRING,T_NAME_FULLY_QUALIFIED],true)) {
            $member = is_array($prev) && in_array($prev[0],[T_OBJECT_OPERATOR,T_NULLSAFE_OBJECT_OPERATOR,T_DOUBLE_COLON,T_FUNCTION,T_NEW],true);
            if (!$member && in_array($n,['required_param','optional_param'],true)) {
                $arg = $ts[$i+2] ?? null;
                if (is_array($arg) && $arg[0] === T_CONSTANT_ENCAPSED_STRING) {
                    $id = strtolower(substr($arg[1],1,-1));
                    if (in_array($id,$idNames,true)) $requests[] = $id;
                }
            }
            if (!$member && in_array($n,$groupApis,true)) $groups[] = $n;
            if ($n === 'validate_context' && !(is_array($prev) && $prev[0] === T_FUNCTION)) $validation++;
            if (!$member && in_array($n,['require_capability','has_capability'],true)) {
                // Deliberately narrow: literal first argument and simple variable second argument.
                $arg = $ts[$i+2] ?? null;
                $var = $ts[$i+4] ?? null;
                if (is_array($arg) && $arg[0] === T_CONSTANT_ENCAPSED_STRING && ($ts[$i+3] ?? null) === ',' && is_array($var) && $var[0] === T_VARIABLE && in_array($ts[$i+5] ?? null,[',',')'],true)) {
                    $capContexts[] = $var[1];
                } else {
                    $capContexts[] = null;
                }
            }
        }
        // Detect current-user ID references, not ownership enforcement.
        if ($t[0] === T_VARIABLE && $t[1] === '$USER' && is_array($next) && $next[0] === T_OBJECT_OPERATOR && $name($ts[$i+2] ?? null) === 'id') $ownership++;
    }
    $unique = static function($a) { $a=array_values(array_unique($a)); sort($a); return $a; };
    $bindings = [];
    foreach ($capContexts as $var) {
        $found = $var === null ? [] : $unique($contextVars[$var] ?? []);
        $bindings[] = count($found) === 1 ? $found[0] : 'unresolved';
    }
    $flags = [];
    if ($requests && !$contexts) $flags[] = 'identifier-without-context-signal';
    if ($requests && in_array('context_system',$bindings,true)) $flags[] = 'system-scope-with-request-identifier';
    if (in_array('unresolved',$bindings,true)) $flags[] = 'unresolved-capability-context';
    if (in_array('groupid',$requests,true) && !$groups) $flags[] = 'group-identifier-without-group-api';
    if (in_array('userid',$requests,true) && !$ownership) $flags[] = 'user-identifier-without-current-user-signal';
    return ['contexts'=>$unique($contexts),'requestIdentifiers'=>$unique($requests),
        'groupApis'=>$unique($groups),'currentUserReferences'=>$ownership,
        'contextValidationSignals'=>$validation,'capabilityContextCandidates'=>$unique($bindings),
        'reviewFlags'=>$unique($flags),'assessment'=>'Review required'];
}
try {
    if ($argc !== 2 || !is_file($argv[1]) || is_link($argv[1]) || filesize($argv[1]) > 2000000) throw new RuntimeException('Invalid source');
    $source=file_get_contents($argv[1]);
    if ($source === false) throw new RuntimeException('Unreadable source');
    echo json_encode(context_signals($source), JSON_THROW_ON_ERROR),PHP_EOL;
} catch (Throwable $e) {
    fwrite(STDERR,"Context scan failed: ".get_class($e)."\n");
    exit(1);
}
