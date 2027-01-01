<?php
// Standalone CLI check for a disposable synthetic plugin upgrade only.
define('CLI_SCRIPT', true);
if ($argc !== 2 || !in_array($argv[1], ['seed', 'verify', 'repeat'], true) ||
        getenv('GITHUB_ACTIONS') !== 'true' ||
        getenv('GITHUB_REPOSITORY') !== 'jontulloch/moodle-plugin-quality-framework') {
    exit(1);
}
require __DIR__ . '/../moodle/config.php';

try {
    $phase = $argv[1];
    $seed = $phase === 'seed';
    $version = $seed ? '2026120400' : '2026120401';
    if ((string) $CFG->branch !== '502' || (string) $CFG->version !== '2026042006.02' ||
            $CFG->dbtype !== 'mariadb' || $CFG->dbhost !== '127.0.0.1' || $CFG->dbname !== 'moodle' ||
            $CFG->wwwroot !== 'http://127.0.0.1:8766' ||
            $CFG->dataroot !== getenv('RUNNER_TEMP') . '/plugin-upgrade-moodledata') {
        throw new RuntimeException('Unexpected disposable environment');
    }
    $component = 'local_qualityupgrade';
    $plugin = \core_plugin_manager::instance()->get_plugin_info($component);
    if (!$plugin || (string) $plugin->versiondb !== $version ||
            (string) $plugin->versiondisk !== $version ||
            (string) get_config($component, 'version') !== $version ||
            $plugin->pluginsupported !== [502, 502]) {
        throw new RuntimeException('Unexpected installed version');
    }
    $table = new xmldb_table($component);
    $field = new xmldb_field('state');
    if ($DB->get_manager()->field_exists($table, $field) === $seed) {
        throw new RuntimeException('Unexpected schema');
    }
    $setting = 'synthetic-upgrade-setting-v1';
    if ($seed) {
        if ($DB->count_records($component) !== 0 || get_config($component, 'probe_setting') !== false) {
            throw new RuntimeException('Baseline already populated');
        }
        set_config('probe_setting', $setting, $component);
        $DB->insert_record($component, (object) ['code' => 'alpha', 'quantity' => 7]);
        $DB->insert_record($component, (object) ['code' => 'beta', 'quantity' => 13]);
    }
    if (get_config($component, 'probe_setting') !== $setting) {
        throw new RuntimeException('Setting not preserved');
    }
    if ($phase === 'verify') {
        if ($DB->count_records($component) !== 2) {
            throw new RuntimeException('Unexpected row count before creating new record');
        }
        // Omit state to exercise the new database default.
        $DB->insert_record($component, (object) ['code' => 'gamma', 'quantity' => 19]);
    }
    $expected = $seed ? ['alpha' => 7, 'beta' => 13] : ['alpha' => 7, 'beta' => 13, 'gamma' => 19];
    if ($DB->count_records($component) !== count($expected)) {
        throw new RuntimeException('Unexpected number of rows');
    }
    $ids = [];
    foreach ($expected as $code => $quantity) {
        $record = $DB->get_record($component, ['code' => $code], '*', MUST_EXIST);
        if ((int) $record->quantity !== $quantity ||
                (!$seed && $record->state !== ($code === 'gamma' ? 'pending' : 'migrated'))) {
            throw new RuntimeException('Stored values or migration incorrect');
        }
        $ids[$code] = (int) $record->id;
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
        'pluginVersion' => $version, 'supportedRange' => $plugin->pluginsupported, 'recordIds' => $ids,
        'settingsVerified' => true, 'valuesVerified' => true, 'schemaVerified' => true,
        'runtimeVerified' => true, 'migrationVerified' => !$seed, 'newRecordVerified' => !$seed,
    ], JSON_THROW_ON_ERROR), PHP_EOL;
} catch (Throwable $e) {
    fwrite(STDERR, 'Synthetic plugin upgrade verification failed: ' . get_class($e) . PHP_EOL);
    exit(1);
}
