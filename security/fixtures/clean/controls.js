// Static scanner control only; never executed.
function syntheticControl(node, value) {
    node.textContent = value;
    return JSON.parse(value);
}
