<?php
// Standalone probe for the independent disposable recovery site only.
define('CLI_SCRIPT', true);
if ($argc !== 2 || !in_array($argv[1], ['seed', 'ddl', 'data', 'recovered'], true) ||
        getenv('GITHUB_ACTIONS') !== 'true' ||
        getenv('GITHUB_REPOSITORY') !== 'jontulloch/moodle-plugin-quality-framework') {
    exit(1);
}
require __DIR__ . '/../moodle/config.php';

try {
    $phase = $argv[1];
    $seed = $phase === 'seed';
    $recovered = $phase === 'recovered';
    $diskversion = $seed ? '2026120400' : '2026120401';
    $dbversion = $recovered ? '2026120401' : '2026120400';
    if ((string) $CFG->branch !== '502' || (string) $CFG->version !== '2026042006.02' ||
            $CFG->dbtype !== 'mariadb' || $CFG->dbhost !== '127.0.0.1' || $CFG->dbname !== 'moodle_recovery' ||
            $CFG->wwwroot !== 'http://127.0.0.1:8768' ||
            $CFG->dataroot !== getenv('RUNNER_TEMP') . '/plugin-recovery-moodledata') {
        throw new RuntimeException('Unexpected disposable recovery site');
    }
    $component = 'local_qualityupgrade';
    $plugin = \core_plugin_manager::instance()->get_plugin_info($component);
    if (!$plugin || (string) $plugin->versiondb !== $dbversion ||
            (string) $plugin->versiondisk !== $diskversion ||
            (string) get_config($component, 'version') !== $dbversion ||
            $plugin->pluginsupported !== [502, 502]) {
        throw new RuntimeException('Unexpected version or savepoint');
    }
    $table = new xmldb_table($component);
    $field = new xmldb_field('state');
    if ($DB->get_manager()->field_exists($table, $field) === $seed) {
        throw new RuntimeException('Unexpected schema');
    }
    $setting = 'synthetic-recovery-setting';
    if ($seed) {
        if ($DB->count_records($component) !== 0 || get_config($component, 'probe_setting') !== false) {
            throw new RuntimeException('Recovery site already populated');
        }
        set_config('probe_setting', $setting, $component);
        $DB->insert_record($component, (object) ['code' => 'alpha', 'quantity' => 7]);
        $DB->insert_record($component, (object) ['code' => 'beta', 'quantity' => 13]);
    }
    if (get_config($component, 'probe_setting') !== $setting || $DB->count_records($component) !== 2) {
        throw new RuntimeException('Original state not preserved');
    }
    $ids = [];
    $state = $seed ? null : ($phase === 'ddl' ? 'pending' : 'migrated');
    foreach (['alpha' => 7, 'beta' => 13] as $code => $quantity) {
        $record = $DB->get_record($component, ['code' => $code], '*', MUST_EXIST);
        if ((int) $record->quantity !== $quantity || (!$seed && $record->state !== $state)) {
            throw new RuntimeException('Unexpected migration state');
        }
        $ids[$code] = (int) $record->id;
    }
    if ($recovered) {
        $id = $DB->insert_record($component, (object) ['code' => 'gamma', 'quantity' => 19]);
        $record = $DB->get_record($component, ['id' => $id], '*', MUST_EXIST);
        if ($record->code !== 'gamma' || (int) $record->quantity !== 19 || $record->state !== 'pending' ||
                $DB->count_records($component) !== 3) {
            throw new RuntimeException('New record not verified');
        }
    }
    $provider = \local_qualityupgrade\privacy\provider::class;
    if (!is_subclass_of($provider, \core_privacy\local\metadata\null_provider::class) ||
            $provider::get_reason() !== 'privacy:metadata' ||
            get_string('privacy:metadata', $component) !== 'This synthetic fixture stores only nonpersonal demonstration records.') {
        throw new RuntimeException('Plugin runtime check failed');
    }
    $info = $DB->get_server_info();
    echo json_encode([
        'phase' => $phase, 'branch' => (int) $CFG->branch, 'moodleBuild' => (string) $CFG->version,
        'moodleRelease' => $CFG->release, 'phpVersion' => PHP_VERSION, 'databaseVersion' => $info['version'],
        'diskVersion' => $diskversion, 'dbVersion' => $dbversion, 'supportedRange' => $plugin->pluginsupported,
        'recordIds' => $ids, 'state' => $state, 'settingsVerified' => true,
        'valuesVerified' => true, 'schemaVerified' => true, 'runtimeVerified' => true,
        'newRecordVerified' => $recovered,
    ], JSON_THROW_ON_ERROR), PHP_EOL;
} catch (Throwable $e) {
    fwrite(STDERR, 'Synthetic recovery probe failed: ' . get_class($e) . PHP_EOL);
    exit(1);
}
