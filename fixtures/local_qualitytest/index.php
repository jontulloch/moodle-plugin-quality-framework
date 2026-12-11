<?php
// This file is part of Moodle - http://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <http://www.gnu.org/licenses/>.

/**
 * Synthetic feedback page for browser testing.
 *
 * @package    local_qualitytest
 * @copyright  2026 Moodle Plugin Quality Framework contributors
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

require_once(__DIR__ . '/../../config.php');

require_login();
$control = optional_param('control', false, PARAM_BOOL);
$category = optional_param('category', 'all', PARAM_ALPHA);
if (!in_array($category, ['all', 'strength', 'action'], true)) {
    $category = 'all';
}
$PAGE->set_context(context_system::instance());
$PAGE->set_url(new moodle_url('/local/qualitytest/index.php', ['category' => $category]));
$PAGE->set_pagelayout('standard');
$PAGE->set_title(get_string('feedbacktitle', 'local_qualitytest'));
$PAGE->set_heading(get_string('feedbacktitle', 'local_qualitytest'));

$options = [];
foreach (['all', 'strength', 'action'] as $key) {
    $options[$key] = get_string('category_' . $key, 'local_qualitytest');
}
echo $OUTPUT->header();
echo $OUTPUT->heading(get_string('feedbacktitle', 'local_qualitytest'));
if (!$control) {
    echo html_writer::start_tag('section', [
        'id' => 'quality-fixture',
        'aria-label' => get_string('feedbacktitle', 'local_qualitytest'),
    ]);
    echo html_writer::start_tag('form', ['method' => 'get', 'action' => new moodle_url('/local/qualitytest/index.php')]);
    echo html_writer::tag('label', get_string('categorylabel', 'local_qualitytest'), ['for' => 'quality-category']);
    echo html_writer::select($options, 'category', $category, false, ['id' => 'quality-category']);
    echo html_writer::tag('button', get_string('applyfilter', 'local_qualitytest'), [
        'type' => 'submit',
        'class' => 'btn btn-primary',
    ]);
    echo html_writer::end_tag('form');
    foreach (['strength', 'action'] as $key) {
        if ($category !== 'all' && $category !== $key) {
            continue;
        }
        echo html_writer::start_tag('article', ['class' => 'card p-3 my-3', 'data-category' => $key]);
        echo $OUTPUT->heading(get_string('category_' . $key, 'local_qualitytest'), 3);
        echo html_writer::tag('p', get_string('comment_' . $key, 'local_qualitytest'));
        echo html_writer::end_tag('article');
    }
    echo html_writer::end_tag('section');
}
echo $OUTPUT->footer();
