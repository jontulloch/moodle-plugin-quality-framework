// Static scanner probe only. Never executed.
function syntheticDomProbe(node) {
    const value = window.location.hash;
    node.insertAdjacentHTML('beforeend', value);
}
