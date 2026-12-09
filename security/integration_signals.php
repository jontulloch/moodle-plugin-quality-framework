<?php
// Inspect tokens only; never execute plugin source or contact a service.
function integration_signals(string $source,string $path): array {
    $ts=array_values(array_filter(token_get_all($source),static fn($t)=>
        !is_array($t)||!in_array($t[0],[T_WHITESPACE,T_COMMENT,T_DOC_COMMENT],true)));
    $signals=[];
    $add=static function($id,$line) use (&$signals) {$signals[]=['id'=>$id,'line'=>$line];};
    $name=static fn($t)=>is_array($t)?strtolower(ltrim($t[1],'\\')):'';
    $literal=static fn($t)=>is_array($t)&&$t[0]===T_CONSTANT_ENCAPSED_STRING?substr($t[1],1,-1):null;
    $external=str_starts_with($path,'classes/external/')||$path==='externallib.php';
    $registration=$path==='db/services.php';
    if($registration)$add('service-registration-file',1);
    if($external)$add('external-function-file',1);
    foreach($ts as $i=>$t){
        if(!is_array($t))continue;
        $n=$name($t);$prev=$ts[$i-1]??null;$next=$ts[$i+1]??null;
        if($registration&&$t[0]===T_CONSTANT_ENCAPSED_STRING&&is_array($next)&&$next[0]===T_DOUBLE_ARROW){
            $key=strtolower($literal($t)??'');
            $value=$ts[$i+2]??null;
            if(in_array($key,['classname','methodname','classpath','capabilities','services','type','loginrequired','ajax'],true))$add('service-field-'.$key,$t[2]);
            if($key==='ajax'&&$name($value)==='true')$add('ajax-enabled-literal',$t[2]);
            if($key==='loginrequired'&&$name($value)==='false')$add('login-not-required-literal-review',$t[2]);
            if($key==='type'&&$literal($value)==='write')$add('write-service-literal',$t[2]);
        }
        if(!in_array($t[0],[T_STRING,T_NAME_FULLY_QUALIFIED,T_NAME_QUALIFIED],true))continue;
        $short=substr(strrchr('\\'.$n,'\\'),1);
        if($external&&$short==='external_api')$add('external-api-type-signal',$t[2]);
        if($external&&is_array($prev)&&$prev[0]===T_FUNCTION){
            if($short==='execute')$add('external-execute-declaration',$t[2]);
            if(str_ends_with($short,'_parameters'))$add('external-parameter-definition',$t[2]);
            if(str_ends_with($short,'_returns'))$add('external-return-definition',$t[2]);
        }
        $new=is_array($prev)&&$prev[0]===T_NEW;
        if($new&&in_array($short,['curl','client','httpclient','clientinterface'],true)){
            $add('http-client-construction-review',$t[2]);
        }
        if($new&&in_array($short,['openai','openai_client','bedrockruntimeclient','azureopenai','generativeai'],true)){
            $add('ai-client-name-review',$t[2]);
        }
        if($next!=='(')continue;
        $member=is_array($prev)&&in_array($prev[0],[T_OBJECT_OPERATOR,T_NULLSAFE_OBJECT_OPERATOR,T_DOUBLE_COLON],true);
        if($new||(is_array($prev)&&$prev[0]===T_FUNCTION))continue;
        if($external&&in_array($short,['validate_parameters','validate_context','require_capability','has_capability'],true))$add('external-'.$short.'-signal',$t[2]);
        if(!$member&&in_array($short,['curl_init','curl_exec','curl_multi_exec','fsockopen','stream_socket_client'],true))$add('native-network-call-review',$t[2]);
        if(!$member&&in_array($short,['file_get_contents','fopen','readfile'],true)){
            $arg=$literal($ts[$i+2]??null);
            if($arg!==null&&preg_match('~^https?://~i',$arg))$add('literal-http-stream-review',$t[2]);
            elseif($arg===null)$add('dynamic-stream-target-review',$t[2]);
        }
        if($member&&in_array($short,['request','get','post','put','patch','delete','head','send','sendrequest'],true)){
            $receiver=$ts[$i-2]??null;
            if(is_array($receiver)&&$receiver[0]===T_VARIABLE&&in_array(strtolower($receiver[1]),['$curl','$client','$httpclient','$http','$guzzle'],true)){
                $add('http-method-candidate',$t[2]);
                $target=$ts[$i+2]??null;
                if($short==='request'&&$literal($target)!==null&&($ts[$i+3]??null)===',')$target=$ts[$i+4]??null;
                if($literal($target)===null)$add('dynamic-http-target-review',$t[2]);
            }
        }
        if(!$member&&$short==='curl_setopt'){
            $option=$name($ts[$i+4]??null);
            if(in_array($option,['curlopt_httpheader','curlopt_userpwd','curlopt_xoauth2_bearer'],true))$add('http-credential-option-review',$t[2]);
            if(in_array($option,['curlopt_followlocation','curlopt_protocols','curlopt_redir_protocols'],true))$add('http-redirect-protocol-option-review',$t[2]);
        }
        if(!$member&&in_array($short,['json_decode','simplexml_load_string','fgetcsv','str_getcsv'],true))$add('external-data-parser-candidate',$t[2]);
        if(!$member&&in_array($short,['error_log','debugging'],true))$add('diagnostic-disclosure-review',$t[2]);
    }
    $ids=array_values(array_unique(array_column($signals,'id')));sort($ids);
    return ['signalIds'=>$ids,'signals'=>$signals,'assessment'=>'Review required'];
}
try{
    if($argc!==3||!is_file($argv[1])||is_link($argv[1])||filesize($argv[1])>2000000)throw new RuntimeException('Invalid source');
    $source=file_get_contents($argv[1]);
    if($source===false)throw new RuntimeException('Unreadable source');
    echo json_encode(integration_signals($source,$argv[2]),JSON_THROW_ON_ERROR),PHP_EOL;
}catch(Throwable $e){
    fwrite(STDERR,"Integration scan failed: ".get_class($e)."\n");exit(1);
}
