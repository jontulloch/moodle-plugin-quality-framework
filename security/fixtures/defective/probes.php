<?php
// Deliberately unsafe patterns for static scanner detection only. Never executed.
function synthetic_probe($value) {
    eval($value);
    shell_exec($value);
    unserialize($value);
}
