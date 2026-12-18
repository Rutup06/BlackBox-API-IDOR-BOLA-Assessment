document.addEventListener("DOMContentLoaded", () => {
    const AV_W = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
    const AC_W = { L: 0.77, H: 0.44 };
    const PR_U = { N: 0.85, L: 0.62, H: 0.27 };
    const PR_C = { N: 0.85, L: 0.68, H: 0.5 };
    const UI_W = { N: 0.85, R: 0.62 };
    const CIA_W = { N: 0.0, L: 0.22, H: 0.56 };

    function roundup(val) {
        const intInput = Math.round(val * 100000);
        if (intInput % 10000 === 0) return intInput / 100000;
        return (Math.floor(intInput / 10000) + 1) / 10;
    }

    function severityLabel(score) {
        if (score === 0) return "None";
        if (score <= 3.9) return "Low";
        if (score <= 6.9) return "Medium";
        if (score <= 8.9) return "High";
        return "Critical";
    }

    function recalcPreview() {
        const getVal = (code) => document.getElementById(`metric-${code}`)?.value || "N";
        const av = getVal("AV");
        const ac = getVal("AC");
        const pr = getVal("PR");
        const ui = getVal("UI");
        const s = getVal("S");
        const c = getVal("C");
        const i = getVal("I");
        const a = getVal("A");

        const iss = 1 - (1 - CIA_W[c]) * (1 - CIA_W[i]) * (1 - CIA_W[a]);
        const impact =
            s === "U"
                ? 6.42 * iss
                : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
        const prWeight = s === "U" ? PR_U[pr] : PR_C[pr];
        const exploitability = 8.22 * AV_W[av] * AC_W[ac] * prWeight * UI_W[ui];

        let score = 0.0;
        if (impact > 0) {
            score =
                s === "U"
                    ? roundup(Math.min(impact + exploitability, 10))
                    : roundup(Math.min(1.08 * (impact + exploitability), 10));
        }
        const sev = severityLabel(score);

        const scoreEl = document.getElementById("cvssLiveScore");
        const sevEl = document.getElementById("cvssLiveSeverity");
        const vecEl = document.getElementById("cvssLiveVector");
        const impEl = document.getElementById("cvssLiveImpact");
        const expEl = document.getElementById("cvssLiveExploit");

        if (scoreEl) scoreEl.textContent = score.toFixed(1);
        if (sevEl) {
            sevEl.textContent = sev;
            sevEl.className = "badge fs-6 ";
            if (sev === "Critical") sevEl.className += "bg-danger";
            else if (sev === "High") sevEl.className += "bg-danger-subtle text-danger border border-danger-subtle";
            else if (sev === "Medium") sevEl.className += "bg-warning text-dark";
            else if (sev === "Low") sevEl.className += "bg-info-subtle text-info";
            else sevEl.className += "bg-secondary";
        }
        if (vecEl) {
            vecEl.value = `CVSS:3.1/AV:${av}/AC:${ac}/PR:${pr}/UI:${ui}/S:${s}/C:${c}/I:${i}/A:${a}`;
        }
        if (impEl) impEl.textContent = Math.max(0, impact).toFixed(2);
        if (expEl) expEl.textContent = exploitability.toFixed(2);
    }

    document.querySelectorAll(".js-cvss-metric").forEach((sel) => {
        sel.addEventListener("change", () => {
            const code = sel.dataset.code;
            const chosen = sel.options[sel.selectedIndex];
            const expBox = document.getElementById(`exp-${code}`);
            const justBox = document.getElementById(`just-${code}`);
            if (expBox && chosen) {
                expBox.textContent = chosen.dataset.explanation || "";
            }
            if (justBox && chosen && chosen.dataset.explanation) {
                justBox.value = chosen.dataset.explanation;
            }
            recalcPreview();
        });
    });

    document.querySelectorAll(".js-copy-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
            const targetId = btn.dataset.copyTarget;
            const el = document.getElementById(targetId);
            if (!el) return;
            const text = el.value !== undefined ? el.value : el.textContent;
            try {
                await navigator.clipboard.writeText(text.trim());
                const prev = btn.innerHTML;
                btn.innerHTML = '<i class="bi bi-check2"></i> Copied';
                setTimeout(() => {
                    btn.innerHTML = prev;
                }, 1500);
            } catch (_err) {
                // Clipboard fallback
            }
        });
    });
});
