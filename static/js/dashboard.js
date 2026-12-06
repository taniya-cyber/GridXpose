
document.addEventListener("DOMContentLoaded", () => {

    // ==========================================
    // 1. NAVIGATION DRAWER
    // ==========================================

    const drawer = document.getElementById("navDrawer");
    const toggle = document.getElementById("drawerToggle");
    const backdrop = document.getElementById("drawerBackdrop");

    const navigationLinks = document.querySelectorAll(
        ".drawer-navigation a"
    );

    function openDrawer() {
        drawer.classList.add("open");
        backdrop.classList.add("visible");

        drawer.setAttribute("aria-hidden", "false");
        backdrop.setAttribute("aria-hidden", "false");

        toggle.setAttribute("aria-expanded", "true");
        toggle.setAttribute("aria-label", "Close navigation");

        document.body.style.overflow = "hidden";
    }

    function closeDrawer() {
        drawer.classList.remove("open");
        backdrop.classList.remove("visible");

        drawer.setAttribute("aria-hidden", "true");
        backdrop.setAttribute("aria-hidden", "true");

        toggle.setAttribute("aria-expanded", "false");
        toggle.setAttribute("aria-label", "Open navigation");

        document.body.style.overflow = "";
    }

    if (drawer && toggle && backdrop) {

        toggle.addEventListener("click", () => {
            drawer.classList.contains("open")
                ? closeDrawer()
                : openDrawer();
        });

        backdrop.addEventListener("click", closeDrawer);

        navigationLinks.forEach(link => {
            link.addEventListener("click", closeDrawer);
        });

        document.addEventListener("keydown", event => {
            if (event.key === "Escape") {
                closeDrawer();
            }
        });
    }

// ==========================================
// START DEMONSTRATION
// ==========================================

const startDemoButton = document.getElementById("startDemoButton");

if (startDemoButton) {
    startDemoButton.addEventListener("click", () => {
        window.location.href = "/demonstration";
    });
}

    // ==========================================
    // 2. DASHBOARD ELEMENTS
    // ==========================================

    const statusText = document.getElementById(
        "monitoringStatusText"
    );

    const statusIndicator = document.querySelector(
        ".status-indicator"
    );

    const trafficChart = document.getElementById(
        "trafficChart"
    );

    const recentAlerts = document.getElementById(
        "recentAlerts"
    );

    // Packet counter
    let packetCounter = null;

    if (trafficChart) {

        packetCounter = document.createElement("p");

        packetCounter.className = "traffic-total";

        trafficChart.parentNode.insertBefore(
            packetCounter,
            trafficChart
        );
    }


    // ==========================================
    // 3. SAFE TEXT FORMATTING
    // ==========================================

    function escapeHTML(value) {

        return String(value ?? "").replace(
            /[&<>"']/g,
            character => ({
                "&": "&amp;",
                "<": "&lt;",
                ">": "&gt;",
                '"': "&quot;",
                "'": "&#39;"
            })[character]
        );
    }

    function formatTime(timestamp) {

        if (!timestamp) {
            return "—";
        }

        const date = new Date(timestamp);

        return Number.isNaN(date.getTime())
            ? timestamp
            : date.toLocaleTimeString();
    }


    // ==========================================
    // 4. MONITORING STATUS
    // ==========================================

    function updateMonitoringStatus(data) {

        if (!statusText || !statusIndicator) {
            return;
        }

        let message;
        let statusClass;

        if (!data.state_available) {

            message = "Detector not started";
            statusClass = "inactive";

        } else if (data.monitoring) {

            message = "Monitoring active";
            statusClass = "active";

        } else {

            message = "Monitoring inactive";
            statusClass = "inactive";
        }

        statusText.textContent = message;

        statusIndicator.classList.remove(
            "active",
            "inactive"
        );

        statusIndicator.classList.add(statusClass);
    }


    // ==========================================
    // 5. LIVE PACKET TABLE
    // ==========================================

    function renderPackets(packets) {

        if (!trafficChart) {
            return;
        }

        if (!packets || packets.length === 0) {

            trafficChart.innerHTML =
                "<p>Waiting for network packets...</p>";

            return;
        }

        // Newest packet first
        const latestPackets = [...packets]
            .reverse()
            .slice(0, 15);

        const rows = latestPackets.map(packet => {

            return `
                <tr>
                    <td>${escapeHTML(formatTime(packet.timestamp))}</td>
                    <td>${escapeHTML(packet.source_ip)}</td>
                    <td>${escapeHTML(packet.destination_ip)}</td>
                    <td>${escapeHTML(packet.protocol)}</td>
                    <td>${escapeHTML(packet.destination_port)}</td>
                    <td>${escapeHTML(packet.flags)}</td>
                    <td>${escapeHTML(packet.packet_size)} B</td>
                </tr>
            `;

        }).join("");

        trafficChart.innerHTML = `

            <div class="table-scroll">

                <table class="packet-table">

                    <thead>
                        <tr>
                            <th>Time</th>
                            <th>Source IP</th>
                            <th>Destination IP</th>
                            <th>Protocol</th>
                            <th>Port</th>
                            <th>Flags</th>
                            <th>Size</th>
                        </tr>
                    </thead>

                    <tbody>
                        ${rows}
                    </tbody>

                </table>

            </div>
        `;
    }


// ==========================================
// 6. LIVE TRAFFIC GRAPH
// ==========================================

function renderTrafficGraph(packets) {

    const graph = document.getElementById("trafficRateGraph");

    if (!graph) return;

    if (!packets || packets.length === 0) {
        graph.innerHTML = "<p>Waiting for traffic rate data...</p>";
        return;
    }

    // Group captured packets by second
    const validTimes = packets
        .map(packet => new Date(packet.timestamp).getTime())
        .filter(Number.isFinite);

    if (validTimes.length === 0) {
        graph.innerHTML = "<p>Waiting for valid timestamps...</p>";
        return;
    }

    const latestSecond =
        Math.floor(Math.max(...validTimes) / 1000) * 1000;

    const startSecond = latestSecond - 9000;

    const counts = Array(10).fill(0);

    validTimes.forEach(timestamp => {

        const second =
            Math.floor(timestamp / 1000) * 1000;

        const index =
            Math.floor((second - startSecond) / 1000);

        if (index >= 0 && index < 10) {
            counts[index]++;
        }
    });

    const maximum = Math.max(1, ...counts);

    // Generate graph coordinates
    const points = counts.map((count, index) => {

        const x = 35 + index * 58;

        const y = 155 - (count / maximum) * 115;

        return `${x},${y}`;
    }).join(" ");

    const circles = counts.map((count, index) => {

        const x = 35 + index * 58;
        const y = 155 - (count / maximum) * 115;

        return `
            <circle
                cx="${x}"
                cy="${y}"
                r="4"
                fill="#C2B28E"
            />
        `;

    }).join("");

    const gridLines = [40, 80, 120, 155].map(y => `
        <line
            x1="25"
            y1="${y}"
            x2="555"
            y2="${y}"
            stroke="rgba(194,178,142,0.16)"
            stroke-dasharray="4 5"
        />
    `).join("");

    graph.innerHTML = `

        <div class="graph-summary">
            <span>Packets / second</span>
            <strong>${Math.max(...counts)} peak</strong>
        </div>

        <svg
            viewBox="0 0 580 195"
            role="img"
            aria-label="Captured packets per second over the latest ten-second period"
        >

            ${gridLines}

            <polyline
                points="${points}"
                fill="none"
                stroke="#8FA8C8"
                stroke-width="2.5"
                stroke-linecap="round"
                stroke-linejoin="round"
            />

            ${circles}

            <line
                x1="25"
                y1="165"
                x2="555"
                y2="165"
                stroke="#C2B28E"
                stroke-opacity="0.4"
            />

        </svg>

        <div class="graph-labels">
            ${counts.map((count, index) =>
                `<span>${count}</span>`
            ).join("")}
        </div>
    `;
}


    // ==========================================
    // 6. RECENT DETECTION ALERTS
    // ==========================================

    function renderAlerts(detections) {

        if (!recentAlerts) {
            return;
        }

        if (!detections || detections.length === 0) {

            recentAlerts.innerHTML =
                "<p>No detection records yet.</p>";

            return;
        }

        const alerts = detections.slice(0, 8);

        recentAlerts.innerHTML = alerts.map(item => {

            const attackName = {
                "normal": "Normal Traffic",
                "port_scan": "Port Scan",
                "syn_flood": "SYN Flood"
            }[item.prediction] || item.prediction;

            return `

                <div class="alert-entry">

                    <div class="alert-heading">

                        <strong>
                            ${escapeHTML(attackName)}
                        </strong>

                        <span>
                            ${escapeHTML(item.vote_share)}%
                        </span>

                    </div>

                    <p>
                        Source:
                        ${escapeHTML(item.source_ip)}
                    </p>

                    <p>
                        Response:
                        ${escapeHTML(item.response)}
                    </p>

                    <small>
                        ${escapeHTML(item.timestamp)}
                    </small>

                </div>

            `;

        }).join("");
    }


// ==========================================
// 7. AUTOMATED RESPONSE DISPLAY
// ==========================================

function renderAutoResponses(detections) {

    const responseContent = document.getElementById(
        "responseContent"
    );

    if (!responseContent) return;

    if (!detections || detections.length === 0) {

        responseContent.innerHTML =
            "<p>No firewall response events recorded yet.</p>";

        return;
    }

    const recentEvents = detections.slice(0, 8);

    responseContent.innerHTML = recentEvents.map(item => {

        const response = item.response || "UNKNOWN";

        let title = response;
        let statusClass = "response-neutral";

        if (response === "BLOCKED") {
            title = "ATTACKER BLOCKED";
            statusClass = "response-blocked";
        }

        else if (response === "ALREADY_BLOCKED") {
            title = "ATTACKER ALREADY BLOCKED";
            statusClass = "response-blocked";
        }

        else if (
            response === "DETECTED_NOT_BLOCKED_LOW_CONFIDENCE"
        ) {
            title = "DETECTED — NOT BLOCKED";
            statusClass = "response-warning";
        }

        else if (response === "NO_ACTION_NORMAL") {
            title = "NORMAL TRAFFIC — NO ACTION";
            statusClass = "response-normal";
        }

        else if (response.startsWith("BLOCK_FAILED")) {
            title = "FIREWALL BLOCK FAILED";
            statusClass = "response-failed";
        }

        else if (response.startsWith("BLOCK_SKIPPED")) {
            title = "BLOCKING SKIPPED";
            statusClass = "response-warning";
        }

        return `
            <article class="response-event ${statusClass}">

                <div class="response-event-header">

                    <strong>${escapeHTML(title)}</strong>

                    <span>
                        ${escapeHTML(item.vote_share)}%
                    </span>

                </div>

                <p>
                    Attack type:
                    ${escapeHTML(item.prediction)}
                </p>

                <p>
                    Source IP:
                    ${escapeHTML(item.source_ip)}
                </p>

                <p>
                    Firewall response:
                    ${escapeHTML(response)}
                </p>

                <p>
                    Packets in window:
                    ${escapeHTML(item.packet_count)}
                </p>

                <small>
                    ${escapeHTML(item.timestamp)}
                </small>

            </article>
        `;

    }).join("");
}

    // ==========================================
    // 7. FETCH LIVE DATA FROM FLASK
    // ==========================================

    function updateSystemOverview(data) {

    const attackerElement = document.getElementById("attackerIp");
    const interfaceElement = document.getElementById("networkInterface");
    const victimElement = document.getElementById("victimIp");

    if (
        attackerElement &&
        Array.isArray(data.attacker_ips) &&
        data.attacker_ips.length > 0
    ) {
        attackerElement.textContent = data.attacker_ips.join(", ");
    }

    if (interfaceElement && data.interface) {
        interfaceElement.textContent = data.interface;
    }

    if (victimElement && data.victim_ip) {
        victimElement.textContent = data.victim_ip;
    }
}

function updateSystemInformation(data) {

    const setValue = (id, value, fallback = "—") => {
        const element = document.getElementById(id);

        if (element) {
            element.textContent = value ?? fallback;
        }
    };

    setValue("modelName", data.model_name);

    setValue(
        "supportedClasses",
        data.supported_classes?.join(", ")
    );

    setValue(
        "maliciousClasses",
        data.malicious_classes?.join(", ")
    );

    setValue(
        "detectionWindow",
        data.window_size_seconds != null
            ? `${data.window_size_seconds} second(s)`
            : null
    );

    setValue(
        "blockingThreshold",
        data.block_threshold != null
            ? `${data.block_threshold}%`
            : null
    );

    setValue(
        "automaticBlocking",
        data.automatic_blocking === true
            ? "Enabled"
            : data.automatic_blocking === false
                ? "Disabled"
                : null
    );

    setValue(
        "systemMonitoring",
        data.monitoring === true
            ? "Active"
            : "Inactive"
    );

    setValue("systemPacketCount", data.total_packets_seen ?? 0);

    setValue(
        "lastPacketReceived",
        data.last_packet_timestamp || "No packets received yet"
    );
}

    let requestInProgress = false;

    async function refreshLiveData() {

        if (requestInProgress) {
            return;
        }

        requestInProgress = true;

        try {

            const response = await fetch("/api/live", {
                cache: "no-store"
            });

            if (!response.ok) {
                throw new Error("Live API request failed.");
            }

            const data = await response.json();

            updateMonitoringStatus(data);

            updateSystemOverview(data);

            updateSystemInformation(data);

            renderPackets(data.recent_packets);

            renderTrafficGraph(data.recent_packets);

            renderAlerts(data.recent_detections);

            renderAutoResponses(data.recent_detections);

            if (packetCounter) {

                packetCounter.textContent =
                    `Total packets captured: ${data.total_packets_seen ?? 0}`;
            }

        } catch (error) {

            console.error(
                "GridXpose live-data error:",
                error
            );

            if (statusText) {
                statusText.textContent =
                    "Unable to reach detector";
            }

        } finally {

            requestInProgress = false;
        }
    }


    // Initial update and automatic refresh
    refreshLiveData();

    setInterval(refreshLiveData, 1000);

});
