<?php
// Static synthetic control; never execute or install.
class read extends \core_external\external_api { public static function execute_parameters() {} public static function execute($id) { self::validate_parameters([],['id'=>$id]); self::validate_context($context); require_capability('local/example:view',$context); } public static function execute_returns() {} }
