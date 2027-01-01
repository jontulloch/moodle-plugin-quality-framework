<?php
// Standalone pilot probe; do not install or run this script on a real Moodle site.
define('CLI_SCRIPT', true);
if ($argc !== 2 || !in_array($argv[1], ['seed', 'verify'], true) ||
        getenv('GITHUB_ACTIONS') !== 'true' ||
        getenv('GITHUB_REPOSITORY') !== 'jontulloch/moodle-plugin-quality-framework') {
    exit(1);
}
require __DIR__ . '/../moodle/config.php';

try {
    $seed = $argv[1] === 'seed';
    $branch = $seed ? '502' : '503';
    $version = $seed ? '2026042006.02' : '2026100502.02';
    if ((string) $CFG->branch !== $branch || (string) $CFG->version !== $version ||
            $CFG->dbtype !== 'mariadb' || $CFG->dbhost !== '127.0.0.1' || $CFG->dbname !== 'moodle' ||
            $CFG->wwwroot !== 'http://127.0.0.1:8766' ||
            $CFG->dataroot !== getenv('RUNNER_TEMP') . '/upgrade-moodledata') {
        throw new RuntimeException('Unexpected disposable environment');
    }
    $plugin = \core_plugin_manager::instance()->get_plugin_info('local_qualitytest');
    if (!$plugin || (string) $plugin->versiondb !== '2026120400' ||
            (string) $plugin->versiondisk !== '2026120400' ||
            (string) get_config('local_qualitytest', 'version') !== '2026120400' ||
            $plugin->pluginsupported !== [502, 502]) {
        throw new RuntimeException('Unexpected installed plugin');
    }

    $shortname = 'synthetic-upgrade-probe';
    $fullname = 'Synthetic upgrade course';
    $setting = 'synthetic-upgrade-value-v1';
    $content = "Synthetic upgrade file v1\n";
    if ($seed) {
        require_once($CFG->dirroot . '/course/lib.php');
        \core\session\manager::set_user(get_admin());
        if ($DB->record_exists('course', ['shortname' => $shortname]) ||
                get_config('local_qualitytest', 'upgrade_probe') !== false) {
            throw new RuntimeException('Baseline already exists');
        }
        $category = \core_course_category::get_default();
        $course = create_course((object) [
            'category' => $category->id, 'fullname' => $fullname,
            'shortname' => $shortname, 'format' => 'topics',
            'summary' => 'Synthetic course summary', 'summaryformat' => FORMAT_PLAIN,
        ]);
        set_config('upgrade_probe', $setting, 'local_qualitytest');
        $context = \context_course::instance($course->id, MUST_EXIST);
        get_file_storage()->create_file_from_string([
            'contextid' => $context->id, 'component' => 'course', 'filearea' => 'summary',
            'itemid' => 0, 'filepath' => '/', 'filename' => 'synthetic-upgrade.txt',
        ], $content);
    }
    // In both phases, reread stored values instead of trusting the seed input.
    $course = $DB->get_record('course', ['shortname' => $shortname], '*', MUST_EXIST);
    $context = \context_course::instance($course->id, MUST_EXIST);
    $file = get_file_storage()->get_file($context->id, 'course', 'summary', 0, '/', 'synthetic-upgrade.txt');
    if ($course->fullname !== $fullname || $course->summary !== 'Synthetic course summary' ||
            get_config('local_qualitytest', 'upgrade_probe') !== $setting ||
            !$file || $file->get_content() !== $content) {
        throw new RuntimeException('Synthetic data did not match');
    }
    $provider = \local_qualitytest\privacy\provider::class;
    if (!is_subclass_of($provider, \core_privacy\local\metadata\null_provider::class) ||
            $provider::get_reason() !== 'privacy:metadata' ||
            get_string('privacy:metadata', 'local_qualitytest') !== 'This synthetic test plugin does not store personal data.') {
        throw new RuntimeException('Plugin runtime check failed');
    }
    $info = $DB->get_server_info();
    echo json_encode([
        'branch' => (int) $CFG->branch, 'moodleBuild' => (string) $CFG->version,
        'moodleRelease' => $CFG->release, 'phpVersion' => PHP_VERSION,
        'databaseVersion' => $info['version'], 'pluginVersion' => (string) $plugin->versiondb,
        'supportedRange' => $plugin->pluginsupported, 'courseId' => (int) $course->id,
        'contextId' => (int) $context->id, 'fileId' => (int) $file->get_id(),
        'settingVerified' => true, 'courseVerified' => true, 'fileVerified' => true,
        'pluginRuntimeVerified' => true,
    ], JSON_THROW_ON_ERROR), PHP_EOL;
} catch (Throwable $e) {
    fwrite(STDERR, 'Synthetic upgrade verification failed: ' . get_class($e) . PHP_EOL);
    exit(1);
}
