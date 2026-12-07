// Deliberately unsafe patterns for static scanner detection only. Never executed.
function syntheticProbe(node, value) {
    eval(value);
    node.innerHTML = value;
}
