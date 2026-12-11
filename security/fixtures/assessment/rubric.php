<?php
// Isolated static control; never execute or install.
$manager=get_grading_manager($context,'mod_assign','submissions'); $controller=$manager->get_controller('rubric'); $controller->update_definition($definition); $DB->get_records('gradingform_rubric_criteria');
