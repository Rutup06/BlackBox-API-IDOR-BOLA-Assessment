document.addEventListener("DOMContentLoaded", () => {
    const endpointSelect = document.getElementById("authEndpoint");
    const paramInput = document.getElementById("authParamName");
    const acctASelect = document.getElementById("authAcctA");
    const objAInput = document.getElementById("authObjA");
    const acctBSelect = document.getElementById("authAcctB");
    const objBInput = document.getElementById("authObjB");

    if (endpointSelect && paramInput) {
        endpointSelect.addEventListener("change", () => {
            const selected = endpointSelect.options[endpointSelect.selectedIndex];
            if (selected && selected.dataset.param && !paramInput.value.trim()) {
                paramInput.value = selected.dataset.param;
            }
        });
    }

    if (acctASelect && objAInput) {
        acctASelect.addEventListener("change", () => {
            const selected = acctASelect.options[acctASelect.selectedIndex];
            if (selected && selected.dataset.owner) {
                objAInput.value = selected.dataset.owner;
            }
        });
    }

    if (acctBSelect && objBInput) {
        acctBSelect.addEventListener("change", () => {
            const selected = acctBSelect.options[acctBSelect.selectedIndex];
            if (selected && selected.dataset.owner) {
                objBInput.value = selected.dataset.owner;
            }
        });
    }
});
