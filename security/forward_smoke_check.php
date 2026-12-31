<?php
// Executed only against the disposable Moodle installation by the advisory workflow.
define('CLI_SCRIPT', true);
if ($argc !== 2 || $argv[1] !== 'moodle') {
    exit(1);
}
require __DIR__ . '/../moodle/config.php';

try {
    $branches = ['5.3' => '503', '6.0dev' => '600'];
    $target = getenv('SMOKE_TARGET');
    if (!isset($branches[$target])) {
        throw new RuntimeException('Unknown advisory target');
    }
    $plugin = \core_plugin_manager::instance()->get_plugin_info('local_qualitytest');
    if (!$plugin || (string) $plugin->versiondb !== (string) $plugin->versiondisk ||
            (string) get_config('local_qualitytest', 'version') !== (string) $plugin->versiondisk ||
            (string) $plugin->versiondisk !== '2026120400') {
        throw new RuntimeException('Plugin installation not verified');
    }
    // Verify the supported declaration was not modified merely to make the test pass.
    if ($plugin->pluginsupported !== [502, 502] || (string) $CFG->branch !== $branches[$target] ||
            $CFG->dbtype !== 'mariadb') {
        throw new RuntimeException('Unexpected declaration or environment');
    }
    $provider = \local_qualitytest\privacy\provider::class;
    if (!is_subclass_of($provider, \core_privacy\local\metadata\null_provider::class) ||
            $provider::get_reason() !== 'privacy:metadata' ||
            !get_string_manager()->string_exists('privacy:metadata', 'local_qualitytest') ||
            get_string('privacy:metadata', 'local_qualitytest') !== 'This synthetic test plugin does not store personal data.') {
        throw new RuntimeException('Plugin smoke operation failed');
    }
    $info = $DB->get_server_info();
    echo json_encode([
        'phpVersion' => PHP_VERSION,
        'databaseVersion' => $info['version'],
        'moodleRelease' => $CFG->release,
        'moodleBuild' => (string) $CFG->version,
        'branch' => (int) $CFG->branch,
        'pluginVersion' => (string) $plugin->versiondb,
        'supportedRange' => $plugin->pluginsupported,
        'installedVersionVerified' => true,
        'privacyDeclarationVerified' => true,
        'languageStringVerified' => true,
    ], JSON_THROW_ON_ERROR), PHP_EOL;
} catch (Throwable $e) {
    // Do not record exception text, configuration, database contents or stack traces.
    fwrite(STDERR, 'Synthetic plugin smoke verification failed: ' . get_class($e) . PHP_EOL);
    exit(1);
}
