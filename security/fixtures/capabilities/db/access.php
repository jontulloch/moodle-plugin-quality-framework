<?php
// Static declaration control.
$capabilities = [
    'local/example:manage' => ['captype'=>'write','contextlevel'=>CONTEXT_MODULE,'riskbitmask'=>RISK_DATALOSS,'archetypes'=>['editingteacher'=>CAP_ALLOW]],
    'local/example:view' => ['captype'=>'read','contextlevel'=>CONTEXT_MODULE],
];
