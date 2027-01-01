<?php
// Only for two independent, disposable databases in the synthetic pilot.
define('CLI_SCRIPT', true);
if ($argc !== 2 || !in_array($argv[1], ['fresh', 'upgraded'], true) ||
        getenv('GITHUB_ACTIONS') !== 'true' ||
        getenv('GITHUB_REPOSITORY') !== 'jontulloch/moodle-plugin-quality-framework') {
    exit(1);
}
require __DIR__ . '/../moodle/config.php';

try {
    $phase = $argv[1];
    $fresh = $phase === 'fresh';
    $dbname = $fresh ? 'moodle_fresh' : 'moodle';
    $dataroot = $fresh ? '/plugin-parity-freshdata' : '/plugin-upgrade-moodledata';
    $wwwroot = $fresh ? 'http://127.0.0.1:8767' : 'http://127.0.0.1:8766';
    if ((string) $CFG->branch !== '502' || (string) $CFG->version !== '2026042006.02' ||
            $CFG->dbtype !== 'mariadb' || $CFG->dbhost !== '127.0.0.1' || $CFG->dbname !== $dbname ||
            $CFG->wwwroot !== $wwwroot || $CFG->dataroot !== getenv('RUNNER_TEMP') . $dataroot) {
        throw new RuntimeException('Unexpected isolated environment');
    }
    $component = 'local_qualityupgrade';
    $plugin = \core_plugin_manager::instance()->get_plugin_info($component);
    if (!$plugin || (string) $plugin->versiondb !== '2026120401' ||
            (string) $plugin->versiondisk !== '2026120401' ||
            (string) get_config($component, 'version') !== '2026120401' ||
            $plugin->pluginsupported !== [502, 502]) {
        throw new RuntimeException('Unexpected installed version');
    }

    // Compare actual MariaDB metadata, not just the two install.xml files.
    // Do not include generated index names, row counts, auto-increment counters or record IDs.
    $params = ['schema' => $dbname, 'tablename' => $CFG->prefix . $component];
    $columns = $DB->get_records_sql(
        "SELECT COLUMN_NAME AS name, ORDINAL_POSITION AS position, COLUMN_TYPE AS coltype,
                IS_NULLABLE AS nullable, COLUMN_DEFAULT AS defvalue, EXTRA AS extra,
                CHARACTER_SET_NAME AS charset, COLLATION_NAME AS collation
           FROM information_schema.COLUMNS
          WHERE TABLE_SCHEMA = :schema AND TABLE_NAME = :tablename
          ORDER BY ORDINAL_POSITION", $params);
    if (array_keys($columns) !== ['id', 'code', 'quantity', 'state']) {
        throw new RuntimeException('Unexpected columns');
    }
    $indexes = $DB->get_records_sql(
        "SELECT CONCAT(INDEX_NAME, ':', SEQ_IN_INDEX) AS entrykey, INDEX_NAME AS idxname,
                NON_UNIQUE AS nonunique, SEQ_IN_INDEX AS position, COLUMN_NAME AS colname,
                INDEX_TYPE AS indextype, SUB_PART AS subpart, COLLATION AS direction
           FROM information_schema.STATISTICS
          WHERE TABLE_SCHEMA = :schema AND TABLE_NAME = :tablename
          ORDER BY INDEX_NAME, SEQ_IN_INDEX", $params);
    $groups = [];
    foreach ($indexes as $index) {
        $groups[$index->idxname][] = [
            'primary' => $index->idxname === 'PRIMARY', 'unique' => (int) $index->nonunique === 0,
            'position' => (int) $index->position, 'column' => $index->colname,
            'type' => $index->indextype, 'subpart' => $index->subpart, 'direction' => $index->direction,
        ];
    }
    $normalized = array_values($groups);
    usort($normalized, static fn($a, $b) => strcmp(json_encode($a), json_encode($b)));
    $indexkeys = array_map(static fn($g) => array_intersect_key(
        $g[0], array_flip(['primary', 'unique', 'position', 'column'])), $normalized);
    if (count($normalized) !== 2 || count($indexes) !== 2 ||
            !in_array(['primary' => true, 'unique' => true, 'position' => 1, 'column' => 'id'], $indexkeys, true) ||
            !in_array(['primary' => false, 'unique' => true, 'position' => 1, 'column' => 'code'], $indexkeys, true)) {
        throw new RuntimeException('Unexpected indexes');
    }
    $table = $DB->get_record_sql(
        "SELECT TABLE_NAME AS tablename, ENGINE AS engine, TABLE_COLLATION AS collation
           FROM information_schema.TABLES
          WHERE TABLE_SCHEMA = :schema AND TABLE_NAME = :tablename", $params, MUST_EXIST);
    $constraints = $DB->get_records_sql(
        "SELECT CONSTRAINT_NAME AS name, CONSTRAINT_TYPE AS kind
           FROM information_schema.TABLE_CONSTRAINTS
          WHERE TABLE_SCHEMA = :schema AND TABLE_NAME = :tablename", $params);
    $kinds = array_map(static fn($c) => $c->kind, array_values($constraints));
    sort($kinds);
    if ($kinds !== ['PRIMARY KEY', 'UNIQUE'] || $table->engine !== 'InnoDB') {
        throw new RuntimeException('Unexpected constraints or engine');
    }
    $schema = ['columns' => array_values($columns), 'indexes' => $normalized,
               'engine' => $table->engine, 'tableCollation' => $table->collation, 'constraints' => $kinds];

    // Same operation on both paths. Historical rows intentionally differ; leave them untouched.
    $expectedCount = $fresh ? 0 : 3;
    if ($DB->count_records($component) !== $expectedCount ||
            $DB->record_exists($component, ['code' => 'parity-probe'])) {
        throw new RuntimeException('Unexpected existing rows');
    }
    $id = $DB->insert_record($component, (object) ['code' => 'parity-probe', 'quantity' => 23]);
    $record = $DB->get_record($component, ['id' => $id], '*', MUST_EXIST);
    if ($record->code !== 'parity-probe' || (int) $record->quantity !== 23 || $record->state !== 'pending') {
        throw new RuntimeException('Insert or default mismatch');
    }
    $DB->set_field($component, 'quantity', 29, ['id' => $id]);
    if ((int) $DB->get_field($component, 'quantity', ['id' => $id], MUST_EXIST) !== 29) {
        throw new RuntimeException('Update mismatch');
    }
    $DB->delete_records($component, ['id' => $id]);
    if ($DB->record_exists($component, ['id' => $id]) || $DB->count_records($component) !== $expectedCount) {
        throw new RuntimeException('Delete mismatch');
    }
    $provider = \local_qualityupgrade\privacy\provider::class;
    if (!is_subclass_of($provider, \core_privacy\local\metadata\null_provider::class) ||
            $provider::get_reason() !== 'privacy:metadata' ||
            get_string('privacy:metadata', $component) !== 'This synthetic fixture stores only nonpersonal demonstration records.') {
        throw new RuntimeException('Plugin runtime mismatch');
    }
    $info = $DB->get_server_info();
    echo json_encode([
        'phase' => $phase, 'branch' => (int) $CFG->branch, 'moodleBuild' => (string) $CFG->version,
        'moodleRelease' => $CFG->release, 'phpVersion' => PHP_VERSION, 'databaseVersion' => $info['version'],
        'pluginVersion' => '2026120401', 'supportedRange' => $plugin->pluginsupported,
        'schemaDigest' => hash('sha256', json_encode($schema, JSON_THROW_ON_ERROR)),
        'schemaVerified' => true, 'createReadVerified' => true, 'defaultVerified' => true,
        'updateVerified' => true, 'deleteVerified' => true, 'runtimeVerified' => true,
    ], JSON_THROW_ON_ERROR), PHP_EOL;
} catch (Throwable $e) {
    fwrite(STDERR, 'Synthetic parity probe failed: ' . get_class($e) . PHP_EOL);
    exit(1);
}
