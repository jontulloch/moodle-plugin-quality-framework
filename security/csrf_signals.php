<?php
// Static inspection only: never execute the inspected source.
function csrf_signals(string $source): array {
    $ts = array_values(array_filter(token_get_all($source), static fn($t) =>
        !is_array($t) || !in_array($t[0], [T_WHITESPACE,T_COMMENT,T_DOC_COMMENT],true)));
    $guards = [];
    $mutations = [];
    $methods = [];
    $forms = [];
    $depth = 0;
    $paren = 0;
    $start = true;
    $uncertain = false;
    $dml = ['insert_record','insert_records','update_record','delete_records','delete_records_select','set_field','set_field_select','execute'];
    $global = ['set_config','unset_config','file_put_contents','unlink','rename','mkdir','rmdir','copy','move_uploaded_file'];
    $file = ['delete','delete_area_files','create_file_from_pathname','create_file_from_string','create_file_from_storedfile'];
    $name = static fn($t) => is_array($t) ? strtolower(ltrim($t[1],'\\')) : '';
    foreach ($ts as $i=>$t) {
        if ($t === '{') { $depth++; $start=false; continue; }
        if ($t === '}') { $depth--; $start=false; continue; }
        if ($t === '(') { $paren++; $start=false; continue; }
        if ($t === ')') { $paren--; $start=false; continue; }
        if ($t === ';') { $start=$depth===0 && $paren===0; continue; }
        if (is_array($t)) {
            if ($t[0] === T_OPEN_TAG) { $start=true; continue; }
            if (in_array($t[0],[T_RETURN,T_EXIT,T_THROW,T_GOTO,T_IF,T_ELSEIF,T_ELSE,T_SWITCH,T_FOR,T_FOREACH,T_WHILE,T_DO,T_TRY,T_CATCH,T_FINALLY,T_FUNCTION,T_FN,T_NAMESPACE,T_USE],true)) $uncertain=true;
            $n=$name($t);
            $prev=$ts[$i-1] ?? null;
            $next=$ts[$i+1] ?? null;
            if ($t[0]===T_VARIABLE && in_array($t[1],['$_GET','$_POST'],true)) $methods[]=$t[1]==='$_GET'?'get-superglobal':'post-superglobal';
            if ($t[0]===T_VARIABLE && $t[1]==='$_SERVER' && $next==='[' && $name($ts[$i+2]??null)==="'request_method'") $methods[]='request-method-reference';
            if ($t[0]===T_VARIABLE && $t[1]==='$_SERVER' && $next==='[' && $name($ts[$i+2]??null)==='"request_method"') $methods[]='request-method-reference';
            if ($next==='(' && in_array($t[0],[T_STRING,T_NAME_FULLY_QUALIFIED],true)) {
                $member=is_array($prev)&&in_array($prev[0],[T_OBJECT_OPERATOR,T_NULLSAFE_OBJECT_OPERATOR,T_DOUBLE_COLON],true);
                $declaration=is_array($prev)&&in_array($prev[0],[T_FUNCTION,T_NEW],true);
                if (!$member&&!$declaration&&in_array($n,['require_sesskey','confirm_sesskey','sesskey'],true) && !(is_array($ts[$i+2]??null) && $ts[$i+2][0]===T_ELLIPSIS && ($ts[$i+3]??null)===')')) {
                    $guards[]=['name'=>$n,'line'=>$t[2],'index'=>$i,'earlyCandidate'=>$n==='require_sesskey'&&$depth===0&&$paren===0&&$start&&!$uncertain];
                }
                if (!$declaration&&(($member&&in_array($n,$dml,true))||($member&&in_array($n,$file,true))||(!$member&&in_array($n,$global,true)))) {
                    $mutations[]=['name'=>$n,'line'=>$t[2],'index'=>$i];
                }
                if (!$member&&!$declaration&&$n==='data_submitted') $methods[]='data-submitted-call';
                if ($member&&in_array($n,['get_data','is_submitted','is_cancelled'],true)) $forms[]=$n;
            }
        }
        $start=false;
    }
    $direct=array_values(array_filter($guards,static fn($g)=>$g['earlyCandidate']));
    if (!$mutations) $classification='no-selected-mutation';
    elseif ($direct && $direct[0]['index']<min(array_column($mutations,'index'))) $classification='early-enforcement-signal';
    elseif ($direct) $classification='late-enforcement-signal';
    elseif ($guards) $classification='non-enforcing-or-uncertain-signal';
    else $classification='missing-session-key-signal';
    $unique=static function($a){$a=array_values(array_unique($a));sort($a);return $a;};
    $flags=[];
    if ($mutations && in_array('get-superglobal',$methods,true)) $flags[]='get-reference-with-mutation';
    if ($mutations && !$methods) $flags[]='no-selected-method-indicator';
    if ($mutations && $forms) $flags[]='possible-form-inherited-protection';
    $strip=static function($g){unset($g['index']);return $g;};
    return ['classification'=>$classification,'guards'=>array_map($strip,$guards),'mutations'=>array_map($strip,$mutations),
        'mutationNames'=>$unique(array_column($mutations,'name')),'methodSignals'=>$unique($methods),'formSignals'=>$unique($forms),'reviewFlags'=>$unique($flags),'assessment'=>'Review required'];
}
try {
    if ($argc!==2||!is_file($argv[1])||is_link($argv[1])||filesize($argv[1])>2000000) throw new RuntimeException('Invalid source');
    $source=file_get_contents($argv[1]);
    if ($source===false) throw new RuntimeException('Unreadable source');
    echo json_encode(csrf_signals($source),JSON_THROW_ON_ERROR),PHP_EOL;
} catch(Throwable $e) {
    fwrite(STDERR,"CSRF scan failed: ".get_class($e)."\n");
    exit(1);
}
