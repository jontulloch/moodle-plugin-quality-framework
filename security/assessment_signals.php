<?php
// Static review indicators only. Never load inspected PHP.
function assessment_signals(string $source): array {
    $ts=array_values(array_filter(token_get_all($source),static fn($t)=>
        !is_array($t)||!in_array($t[0],[T_WHITESPACE,T_COMMENT,T_DOC_COMMENT],true)));
    $signals=[];
    $add=static function($id,$line) use (&$signals){$signals[]=['id'=>$id,'line'=>$line];};
    $name=static fn($t)=>is_array($t)?strtolower(ltrim($t[1],'\\')):'';
    $literal=static fn($t)=>is_array($t)&&$t[0]===T_CONSTANT_ENCAPSED_STRING?strtolower(substr($t[1],1,-1)):null;
    $tables=[
        'assign_submission'=>'submission-table','assignsubmission_file'=>'submission-table',
        'assign_grades'=>'grade-table','grade_grades'=>'grade-table','grade_items'=>'grade-table',
        'assignfeedback_comments'=>'feedback-table','assignfeedback_file'=>'feedback-table',
        'assign_user_flags'=>'assignment-user-flags-table','assign_user_mapping'=>'anonymous-mapping-table',
        'grading_definitions'=>'grading-definition-table','grading_instances'=>'grading-definition-table',
        'gradingform_rubric_criteria'=>'grading-definition-table','gradingform_rubric_levels'=>'grading-definition-table'];
    $properties=[
        'blindmarking'=>'anonymity-property','revealidentities'=>'anonymity-property',
        'markingworkflow'=>'workflow-property','workflowstate'=>'workflow-property',
        'extensionduedate'=>'extension-property','duedate'=>'deadline-property','cutoffdate'=>'deadline-property',
        'attemptnumber'=>'attempt-property','latest'=>'attempt-property',
        'userid'=>'user-identity-property','firstname'=>'user-identity-property','lastname'=>'user-identity-property',
        'email'=>'user-identity-property','idnumber'=>'user-identity-property'];
    $methods=[
        'get_user_submission'=>'submission-api','get_submission'=>'submission-api',
        'get_user_grade'=>'grade-api','get_grade'=>'grade-api','save_grade'=>'grade-mutation-api',
        'get_uniqueid_for_user'=>'anonymous-mapping-api','get_user_id_for_uniqueid'=>'anonymous-mapping-api',
        'is_blind_marking'=>'anonymity-api','get_marking_workflow_state'=>'workflow-api',
        'is_hidden'=>'visibility-api','get_user_flags'=>'assignment-user-flags-api',
        'save_user_extension'=>'extension-api','get_grading_manager'=>'grading-definition-api',
        'get_controller'=>'grading-definition-api','update_definition'=>'grading-definition-api',
        'get_file'=>'file-access-api','get_area_files'=>'file-access-api'];
    $dml=['get_record','get_records','get_field','get_fieldset','record_exists','insert_record','update_record','delete_records','set_field','get_records_select','delete_records_select'];
    $mutations=['insert_record','update_record','delete_records','set_field','delete_records_select'];
    foreach($ts as $i=>$t){
        if(!is_array($t))continue;
        $n=$name($t);$prev=$ts[$i-1]??null;$next=$ts[$i+1]??null;
        $member=is_array($prev)&&in_array($prev[0],[T_OBJECT_OPERATOR,T_NULLSAFE_OBJECT_OPERATOR,T_DOUBLE_COLON],true);
        $decl=is_array($prev)&&in_array($prev[0],[T_FUNCTION,T_NEW],true);
        if($t[0]===T_STRING&&$member&&$next!=='('&&isset($properties[$n]))$add($properties[$n],$t[2]);
        if(!in_array($t[0],[T_STRING,T_NAME_FULLY_QUALIFIED,T_NAME_QUALIFIED],true)||$next!=='('||$decl)continue;
        $receiver=$ts[$i-2]??null;
        if($member&&is_array($receiver)&&$receiver[0]===T_VARIABLE&&$receiver[1]==='$DB'&&in_array($n,$dml,true)){
            $table=$literal($ts[$i+2]??null);
            if(isset($tables[$table])){
                $add($tables[$table],$t[2]);
                if(in_array($n,$mutations,true))$add('direct-assessment-table-mutation-review',$t[2]);
            }
        }
        if($member&&isset($methods[$n]))$add($methods[$n],$t[2]);
        if(!$member&&in_array($n,['grade_update','grade_update_mod_grades'],true))$add('grade-mutation-api',$t[2]);
        if(!$member&&in_array($n,['grade_get_grades','grade_get_grades_for_user'],true))$add('grade-api',$t[2]);
        if(!$member&&$n==='get_grading_manager')$add('grading-definition-api',$t[2]);
        if(!$member&&$n==='send_stored_file')$add('feedback-file-delivery-review',$t[2]);
        if(!$member&&in_array($n,['fullname','user_picture'],true))$add('identity-output-review',$t[2]);
        if(!$member&&in_array($n,['require_capability','has_capability'],true)){
            $cap=$literal($ts[$i+2]??null);
            if($cap!==null&&(str_starts_with($cap,'mod/assign:')||str_starts_with($cap,'moodle/grade:')||str_starts_with($cap,'moodle/grade'))) $add('assessment-capability-signal',$t[2]);
        }
        if($member&&$n==='trigger')$add('event-trigger-candidate',$t[2]);
    }
    $ids=array_values(array_unique(array_column($signals,'id')));sort($ids);
    return ['signalIds'=>$ids,'signals'=>$signals,'assessment'=>'Review required'];
}
try{
    if($argc!==2||!is_file($argv[1])||is_link($argv[1])||filesize($argv[1])>2000000)throw new RuntimeException('Invalid source');
    $source=file_get_contents($argv[1]);
    if($source===false)throw new RuntimeException('Unreadable source');
    echo json_encode(assessment_signals($source),JSON_THROW_ON_ERROR),PHP_EOL;
}catch(Throwable $e){
    fwrite(STDERR,"Assessment scan failed: ".get_class($e)."\n");exit(1);
}
