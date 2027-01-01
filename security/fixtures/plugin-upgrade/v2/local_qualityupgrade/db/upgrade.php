<?php
// Synthetic fixture only, not a distributable plugin.
defined('MOODLE_INTERNAL') || die();

/**
 * Upgrade the synthetic fixture; mark existing demonstration records migrated.
 *
 * @param int $oldversion
 * @return bool
 */
function xmldb_local_qualityupgrade_upgrade($oldversion) {
    global $DB;

    if ($oldversion < 2026120401) {
        $dbman = $DB->get_manager();
        $table = new xmldb_table('local_qualityupgrade');
        $field = new xmldb_field('state', XMLDB_TYPE_CHAR, '12', null, XMLDB_NOTNULL, null, 'pending', 'quantity');
        if (!$dbman->field_exists($table, $field)) {
            $dbman->add_field($table, $field);
        }
        // Preserve original values and IDs. Only pre-existing pending rows are migrated.
        $DB->set_field('local_qualityupgrade', 'state', 'migrated', ['state' => 'pending']);
        upgrade_plugin_savepoint(true, 2026120401, 'local', 'qualityupgrade');
    }
    return true;
}
