document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".js-confirm-delete").forEach((form) => {
        form.addEventListener("submit", (event) => {
            const msg = form.dataset.confirm || "Are you sure you want to delete this record?";
            if (!window.confirm(msg)) {
                event.preventDefault();
            }
        });
    });

    document.querySelectorAll(".js-copy-curl").forEach((btn) => {
        btn.addEventListener("click", async () => {
            const targetId = btn.dataset.copyTarget;
            const el = document.getElementById(targetId);
            if (!el) return;
            try {
                await navigator.clipboard.writeText((el.textContent || "").trim());
                const original = btn.innerHTML;
                btn.innerHTML = '<i class="bi bi-check2 me-1"></i>Copied';
                setTimeout(() => {
                    btn.innerHTML = original;
                }, 1500);
            } catch (_err) {
                // Ignore if clipboard API is unavailable in headless mode
            }
        });
    });
});
