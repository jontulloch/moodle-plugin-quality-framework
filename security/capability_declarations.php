<?php
// Literal array-key discovery only; never execute db/access.php.
try {
    if ($argc !== 2 || !is_file($argv[1]) || is_link($argv[1]) || filesize($argv[1]) > 2000000) throw new RuntimeException('Invalid source');
    $source = file_get_contents($argv[1]);
    if ($source === false) throw new RuntimeException('Unreadable source');
    $ts = array_values(array_filter(token_get_all($source), static fn($t) =>
        !is_array($t) || !in_array($t[0], [T_WHITESPACE,T_COMMENT,T_DOC_COMMENT],true)));
    $caps = [];
    foreach ($ts as $i=>$t) {
        if (is_array($t) && $t[0] === T_CONSTANT_ENCAPSED_STRING && is_array($ts[$i+1] ?? null) && $ts[$i+1][0] === T_DOUBLE_ARROW) {
            $key = substr($t[1],1,-1);
            if (preg_match('~^[a-z][a-z0-9_]*(?:/[a-z][a-z0-9_]*)?:[a-zA-Z0-9_]+$~D',$key)) $caps[]=$key;
        }
    }
    sort($caps);
    echo json_encode($caps,JSON_THROW_ON_ERROR),PHP_EOL;
} catch (Throwable $e) {
    fwrite(STDERR,"Capability inventory failed: ".get_class($e)."\n");
    exit(1);
}
