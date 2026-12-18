document.addEventListener("DOMContentLoaded", () => {
    const editForm = document.getElementById("editTargetForm");
    document.querySelectorAll(".js-edit-target").forEach((btn) => {
        btn.addEventListener("click", () => {
            if (!editForm) return;
            const id = btn.dataset.id;
            editForm.action = `/targets/${id}/update`;
            document.getElementById("editTargetName").value = btn.dataset.name || "";
            document.getElementById("editAppUrl").value = btn.dataset.appUrl || "";
            document.getElementById("editBaseUrl").value = btn.dataset.baseUrl || "";
            document.getElementById("editTimeout").value = btn.dataset.timeout || "10";
            document.getElementById("editEnv").value = btn.dataset.env || "localhost";
            document.getElementById("editNotes").value = btn.dataset.notes || "";
            document.getElementById("editAuthConfirmed").checked = btn.dataset.confirmed === "1";
        });
    });

    document.querySelectorAll(".js-confirm-delete").forEach((form) => {
        form.addEventListener("submit", (event) => {
            const msg = form.dataset.confirm || "Are you sure you want to delete this item?";
            if (!window.confirm(msg)) {
                event.preventDefault();
            }
        });
    });
});
