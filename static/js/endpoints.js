document.addEventListener("DOMContentLoaded", () => {
    const exampleBtn = document.getElementById("loadExampleEndpointBtn");
    if (exampleBtn) {
        exampleBtn.addEventListener("click", () => {
            document.getElementById("epUrl").value = "/api/example";
            document.getElementById("epMethod").value = "GET";
            document.getElementById("epCategory").value = "User Profile";
            document.getElementById("epPolicy").value = "owner_only";
            document.getElementById("epParamName").value = "userId";
            document.getElementById("epTestIds").value = "101, 102";
            document.getElementById("epQueryParams").value = '{"userId": "101"}';
            document.getElementById("epHeaders").value = '{"Accept": "application/json"}';
            document.getElementById("epDescription").value =
                "Example user profile endpoint requiring ownership verification for userId.";
        });
    }

    const editForm = document.getElementById("editEndpointForm");
    document.querySelectorAll(".js-edit-endpoint").forEach((btn) => {
        btn.addEventListener("click", () => {
            if (!editForm) return;
            const id = btn.dataset.id;
            editForm.action = `/endpoints/${id}/update`;
            document.getElementById("editEpTarget").value = btn.dataset.targetId || "";
            document.getElementById("editEpUrl").value = btn.dataset.url || "";
            document.getElementById("editEpMethod").value = btn.dataset.method || "GET";
            document.getElementById("editEpCategory").value = btn.dataset.category || "General";
            document.getElementById("editEpPolicy").value = btn.dataset.policy || "owner_only";
            document.getElementById("editEpParam").value = btn.dataset.param || "";
            document.getElementById("editEpTestIds").value = btn.dataset.testIds || "";
            document.getElementById("editEpQuery").value = btn.dataset.query || "{}";
            document.getElementById("editEpPath").value = btn.dataset.path || "{}";
            document.getElementById("editEpHeaders").value = btn.dataset.headers || "{}";
            document.getElementById("editEpBody").value = btn.dataset.body || "";
            document.getElementById("editEpDesc").value = btn.dataset.description || "";
        });
    });

    document.querySelectorAll(".js-confirm-delete").forEach((form) => {
        form.addEventListener("submit", (event) => {
            const msg = form.dataset.confirm || "Are you sure you want to delete this endpoint?";
            if (!window.confirm(msg)) {
                event.preventDefault();
            }
        });
    });
});
