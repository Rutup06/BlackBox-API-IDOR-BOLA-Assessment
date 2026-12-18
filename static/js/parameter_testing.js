document.addEventListener("DOMContentLoaded", () => {
    const endpointSelect = document.getElementById("paramEndpoint");
    const paramInput = document.getElementById("paramName");
    const idsInput = document.getElementById("paramTestIds");

    if (endpointSelect && paramInput && idsInput) {
        endpointSelect.addEventListener("change", () => {
            const selected = endpointSelect.options[endpointSelect.selectedIndex];
            if (!selected) return;
            const defaultParam = selected.dataset.param || "";
            const defaultIds = selected.dataset.testIds || "";
            if (defaultParam && !paramInput.value.trim()) {
                paramInput.value = defaultParam;
            }
            if (defaultIds && !idsInput.value.trim()) {
                idsInput.value = defaultIds;
            }
        });
    }
});
