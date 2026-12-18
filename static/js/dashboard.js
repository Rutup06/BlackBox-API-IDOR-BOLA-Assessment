document.addEventListener("DOMContentLoaded", () => {
    const toggleBtn = document.getElementById("sidebarToggle");
    const sidebar = document.getElementById("sidebarMenu");
    if (toggleBtn && sidebar) {
        toggleBtn.addEventListener("click", () => {
            sidebar.classList.toggle("show");
        });
    }

    const chartDataEl = document.getElementById("dashboard-chart-data");
    if (!chartDataEl || typeof Chart === "undefined") {
        return;
    }

    let chartData = {};
    try {
        chartData = JSON.parse(chartDataEl.textContent || "{}");
    } catch (_err) {
        return;
    }

    Chart.defaults.color = "#94a3b8";
    Chart.defaults.borderColor = "rgba(35, 53, 84, 0.65)";

    const sev = chartData.severity_distribution || {};
    const severityCanvas = document.getElementById("severityChart");
    if (severityCanvas) {
        new Chart(severityCanvas, {
            type: "bar",
            data: {
                labels: ["Critical", "High", "Medium", "Low", "Informational"],
                datasets: [{
                    label: "Findings",
                    data: [
                        sev.Critical || 0,
                        sev.High || 0,
                        sev.Medium || 0,
                        sev.Low || 0,
                        sev.Informational || 0
                    ],
                    backgroundColor: ["#ef4444", "#f97316", "#f59e0b", "#38bdf8", "#64748b"],
                    borderRadius: 6
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: { y: { beginAtZero: true, ticks: { precision: 0 } } }
            }
        });
    }

    const resDist = chartData.result_distribution || {};
    const resLabels = Object.keys(resDist);
    const resValues = Object.values(resDist);
    const resultCanvas = document.getElementById("resultChart");
    if (resultCanvas) {
        new Chart(resultCanvas, {
            type: "doughnut",
            data: {
                labels: resLabels.length ? resLabels : ["No Results Yet"],
                datasets: [{
                    data: resValues.length ? resValues : [1],
                    backgroundColor: resLabels.length
                        ? ["#22c55e", "#ef4444", "#f59e0b", "#38bdf8", "#64748b"]
                        : ["#1e293b"],
                    borderWidth: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { position: "bottom" } }
            }
        });
    }

    const epStatus = chartData.endpoint_testing_status || { Tested: 0, Untested: 0 };
    const epCanvas = document.getElementById("endpointStatusChart");
    if (epCanvas) {
        const hasEndpoints = (epStatus.Tested || 0) + (epStatus.Untested || 0) > 0;
        new Chart(epCanvas, {
            type: "doughnut",
            data: {
                labels: hasEndpoints ? ["Tested", "Untested"] : ["No Endpoints Yet"],
                datasets: [{
                    data: hasEndpoints ? [epStatus.Tested || 0, epStatus.Untested || 0] : [1],
                    backgroundColor: hasEndpoints ? ["#38bdf8", "#334155"] : ["#1e293b"],
                    borderWidth: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { position: "bottom" } }
            }
        });
    }

    const activity = chartData.recent_activity || { labels: [], counts: [] };
    const activityCanvas = document.getElementById("activityChart");
    if (activityCanvas) {
        new Chart(activityCanvas, {
            type: "line",
            data: {
                labels: activity.labels.length ? activity.labels : ["No Runs"],
                datasets: [{
                    label: "Requests Executed",
                    data: activity.counts.length ? activity.counts : [0],
                    borderColor: "#38bdf8",
                    backgroundColor: "rgba(56, 189, 248, 0.15)",
                    fill: true,
                    tension: 0.3
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: { y: { beginAtZero: true, ticks: { precision: 0 } } }
            }
        });
    }
});
