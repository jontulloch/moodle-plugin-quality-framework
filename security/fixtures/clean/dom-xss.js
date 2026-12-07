// Static scanner control only.
function syntheticSafeDom(node) {
    const value = window.location.hash;
    node.textContent = value;
}
