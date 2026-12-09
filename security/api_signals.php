<?php
// Static source inventory. Never load or execute inspected source.
function api_signals(string $source): array {
    $ts=array_values(array_filter(token_get_all($source),static fn($t)=>
        !is_array($t)||!in_array($t[0],[T_WHITESPACE,T_COMMENT,T_DOC_COMMENT],true)));
    $signals=[];
    $name=static fn($t)=>is_array($t)?strtolower(ltrim($t[1],'\\')):'';
    $add=static function($id,$line) use (&$signals) {
        $signals[]=['id'=>$id,'line'=>$line];
    };
    $raw=['$_GET','$_POST','$_REQUEST','$_COOKIE','$_FILES'];
    $dbNative=['mysqli_connect','mysqli_query','pg_connect','pg_query','sqlite_open','mysql_connect','mysql_query'];
    $fsNative=['file_get_contents','file_put_contents','fopen','readfile','unlink','rename','move_uploaded_file','mkdir','rmdir','copy'];
    $sql=['get_record_sql','get_records_sql','get_field_sql','get_fieldset_sql','get_recordset_sql','record_exists_sql','count_records_sql','execute'];
    $dml=['get_record','get_records','get_field','record_exists','insert_record','update_record','delete_records','set_field','get_in_or_equal','sql_like'];
    $stored=['get_file','get_area_files','create_file_from_pathname','create_file_from_string','create_file_from_storedfile','delete_area_files'];
    $param=['required_param'=>1,'optional_param'=>2,'required_param_array'=>1,'optional_param_array'=>2,'clean_param'=>1];
    $sensitive=['password','passwd','token','apikey','api_key','secret','clientsecret','client_secret','privatekey','private_key'];
    // Split only top-level arguments; nested calls/arrays stay in their argument.
    $args=static function($open) use ($ts) {
        $result=[];$part=[];$depth=0;
        for($i=$open+1;$i<count($ts);$i++){
            $t=$ts[$i];
            if($depth===0&&($t===','||$t===')')){
                if($part||$t===',')$result[]=$part;
                $part=[];
                if($t===')')return $result;
                continue;
            }
            if(in_array($t,['(','[','{'],true)||(is_array($t)&&in_array($t[0],[T_CURLY_OPEN,T_DOLLAR_OPEN_CURLY_BRACES],true)))$depth++;
            if(in_array($t,[')',']','}'],true))$depth--;
            $part[]=$t;
        }
        return [];
    };
    $literal=static function($arg){
        return count($arg)===1&&is_array($arg[0])&&$arg[0][0]===T_CONSTANT_ENCAPSED_STRING?substr($arg[0][1],1,-1):null;
    };
    foreach($ts as $i=>$t){
        if(!is_array($t))continue;
        $n=$name($t);$prev=$ts[$i-1]??null;$next=$ts[$i+1]??null;
        if($t[0]===T_VARIABLE&&in_array($t[1],$raw,true))$add('direct-request-data',$t[2]);
        if(!in_array($t[0],[T_STRING,T_NAME_FULLY_QUALIFIED],true))continue;
        if(is_array($prev)&&$prev[0]===T_NEW&&in_array($n,['pdo','mysqli','sqlite3'],true))$add('native-database-connection',$t[2]);
        if(is_array($prev)&&$prev[0]===T_NEW&&$n==='moodle_url'){
            $a=$args($i+1);
            $add('moodle-url-construction',$t[2]);
            if($literal($a[0]??[])===null)$add('dynamic-url-base-review',$t[2]);
        }
        if($next!=='(')continue;
        $member=is_array($prev)&&in_array($prev[0],[T_OBJECT_OPERATOR,T_NULLSAFE_OBJECT_OPERATOR,T_DOUBLE_COLON],true);
        $declaration=is_array($prev)&&in_array($prev[0],[T_FUNCTION,T_NEW],true);
        if($declaration)continue;
        $a=$args($i+1);
        $receiver=$ts[$i-2]??null;
        $db=$member&&is_array($receiver)&&$receiver[0]===T_VARIABLE&&$receiver[1]==='$DB';
        if(!$member&&in_array($n,$dbNative,true))$add('native-database-api',$t[2]);
        if($db&&in_array($n,$dml,true))$add('moodle-dml-call',$t[2]);
        if($db&&in_array($n,$sql,true)){
            $add('moodle-sql-call',$t[2]);
            $query=$literal($a[0]??[]);
            if($query===null)$add('nonliteral-sql-review',$t[2]);
            elseif(preg_match('/(?:\?|(?<!:):[a-zA-Z_][a-zA-Z0-9_]*)/',$query)&&!isset($a[1]))$add('sql-placeholder-without-argument-review',$t[2]);
        }
        if(!$member&&isset($param[$n])){
            $add('moodle-parameter-call',$t[2]);
            $type=$a[$param[$n]]??[];
            $typeName=count($type)===1&&is_array($type[0])?strtoupper($type[0][1]):'';
            if(in_array($typeName,['PARAM_RAW','PARAM_RAW_TRIMMED'],true))$add('raw-parameter-review',$t[2]);
            elseif(!preg_match('/^PARAM_[A-Z0-9_]+$/D',$typeName))$add('unresolved-parameter-type',$t[2]);
        }
        if(!$member&&in_array($n,$fsNative,true))$add('native-filesystem-review',$t[2]);
        if((!$member&&in_array($n,['get_file_storage','send_stored_file','file_prepare_draft_area','file_save_draft_area_files'],true))||($member&&in_array($n,$stored,true)))$add('moodle-file-api-signal',$t[2]);
        if(!$member&&in_array($n,['s','p','format_string','format_text','htmlspecialchars'],true))$add('output-formatting-signal',$t[2]);
        if($member&&$n==='render_from_template')$add('template-rendering-signal',$t[2]);
        if($member&&$n==='out'&&$name($a[0][0]??null)==='false'&&count($a[0]??[])===1)$add('unescaped-url-output-review',$t[2]);
        if(!$member&&$n==='redirect'){
            $add('redirect-call',$t[2]);
            if($literal($a[0]??[])===null)$add('dynamic-redirect-review',$t[2]);
        }
        if(!$member&&in_array($n,['get_config','set_config','unset_config'],true)){
            $add('moodle-config-call',$t[2]);
            if($n==='set_config'&&in_array(strtolower($literal($a[0]??[])??''),$sensitive,true))$add('sensitive-config-name-review',$t[2]);
        }
    }
    $ids=array_values(array_unique(array_column($signals,'id')));sort($ids);
    return ['signalIds'=>$ids,'signals'=>$signals,'assessment'=>'Review required'];
}
try{
    if($argc!==2||!is_file($argv[1])||is_link($argv[1])||filesize($argv[1])>2000000)throw new RuntimeException('Invalid source');
    $source=file_get_contents($argv[1]);
    if($source===false)throw new RuntimeException('Unreadable source');
    echo json_encode(api_signals($source),JSON_THROW_ON_ERROR),PHP_EOL;
}catch(Throwable $e){
    fwrite(STDERR,"API scan failed: ".get_class($e)."\n");exit(1);
}
