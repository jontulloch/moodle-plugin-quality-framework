<?php
// Standalone static tokenizer. Never includes or executes inspected PHP.
function tokens(string $source): array {
    return array_values(array_filter(token_get_all($source), static function($t) {
        return !is_array($t) || !in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true);
    }));
}
function inventory(string $root): array {
    if (!is_dir($root) || is_link($root)) {
        throw new RuntimeException('Invalid inventory root');
    }
    $root = realpath($root);
    $rows = [];
    $excluded = [];
    $scanned = [];
    $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::SELF_FIRST);
    foreach ($iterator as $file) {
        $path = str_replace(DIRECTORY_SEPARATOR, '/', substr($file->getPathname(), strlen($root) + 1));
        if ($file->isLink()) {
            throw new RuntimeException('Symlink in inventory scope');
        }
        if (!$file->isFile() || strtolower($file->getExtension()) !== 'php') {
            continue;
        }
        if (preg_match('~(^|/)(tests|vendor|node_modules|\.git)/~', $path)) {
            $excluded[] = $path;
            continue;
        }
        if ($file->getSize() > 2000000) {
            throw new RuntimeException('Oversized PHP source');
        }
        $source = file_get_contents($file->getPathname());
        if ($source === false) {
            throw new RuntimeException('Unreadable PHP source');
        }
        $ts = tokens($source);
        $scanned[] = $path;
        $kinds = [];
        $bootstrap = false;
        $guards = [];
        $functions = [];
        foreach ($ts as $i => $t) {
            if (!is_array($t)) {
                continue;
            }
            if (in_array($t[0], [T_REQUIRE, T_REQUIRE_ONCE, T_INCLUDE, T_INCLUDE_ONCE], true)) {
                for ($j = $i + 1; $j < count($ts) && $ts[$j] !== ';'; $j++) {
                    if (is_array($ts[$j]) && $ts[$j][0] === T_CONSTANT_ENCAPSED_STRING &&
                            preg_match('~(?:^|/)config\.php[\x27\x22]$~', $ts[$j][1])) {
                        $bootstrap = true;
                    }
                }
            }
            if ($t[0] === T_FUNCTION && is_array($ts[$i+1] ?? null) && $ts[$i+1][0] === T_STRING) {
                $functions[] = $ts[$i+1][1];
            }
            if ($t[0] === T_STRING && in_array(strtolower($t[1]), ['require_login','require_course_login','require_capability','require_sesskey','confirm_sesskey','validate_context'], true) && ($ts[$i+1] ?? null) === '(') {
                $guards[] = strtolower($t[1]);
            }
        }
        if ($path === 'db/services.php') $kinds[] = 'external-service-registration';
        if ($path === 'db/tasks.php') $kinds[] = 'scheduled-task-registration';
        if ($path === 'db/events.php') $kinds[] = 'event-observer-registration';
        if ($path === 'db/hooks.php') $kinds[] = 'hook-registration';
        if (preg_match('~^classes/external/~', $path) || $path === 'externallib.php') $kinds[] = 'external-function-candidate';
        if (preg_match('~^classes/task/~', $path)) $kinds[] = 'task-class-candidate';
        if (preg_match('~^cli/~', $path)) $kinds[] = 'cli-candidate';
        if ($path === 'settings.php') $kinds[] = 'admin-settings';
        if ($path === 'lib.php') $kinds[] = 'callback-library';
        if ($bootstrap && !preg_match('~^cli/~', $path)) $kinds[] = 'web-bootstrap-candidate';
        foreach ($functions as $name) {
            if (preg_match('~_pluginfile$~i', $name)) $kinds[] = 'file-callback-candidate';
        }
        // Unclassified root PHP is explicitly retained for human triage.
        if (!str_contains($path, '/') && !$kinds && !in_array($path, ['version.php'], true)) {
            $kinds[] = 'unclassified-root-php';
        }
        if ($kinds) {
            sort($kinds);
            sort($guards);
            $rows[] = ['path'=>$path,'kinds'=>array_values(array_unique($kinds)),
                'guardNameSignals'=>array_values(array_unique($guards)),'assessment'=>'Review required'];
        }
    }
    sort($scanned);
    sort($excluded);
    usort($rows, static fn($a,$b)=>strcmp($a['path'],$b['path']));
    if (!$scanned) throw new RuntimeException('Empty inventory scope');
    return ['scannedPhp'=>$scanned,'excludedPhp'=>$excluded,'entries'=>$rows];
}
try {
    if ($argc !== 2) throw new RuntimeException('Expected source directory');
    echo json_encode(inventory($argv[1]), JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT), PHP_EOL;
} catch (Throwable $e) {
    fwrite(STDERR, "Inventory failed: ".get_class($e)."\n");
    exit(1);
}
