
document.addEventListener("DOMContentLoaded", () => {

    const introStage = document.getElementById("introStage");
    const waitingStage = document.getElementById("waitingStage");
    const detectionStage = document.getElementById("detectionStage");
    const detectionResult = document.getElementById("detectionResult");
    const copyCommandButton = document.getElementById("copyAttackCommand");
    const attackCommand = document.getElementById("demoAttackCommand");
    const copyFeedback = document.getElementById("copyFeedback");

if (copyCommandButton && attackCommand) {

    copyCommandButton.addEventListener("click", async () => {

        try {

            await navigator.clipboard.writeText(
                attackCommand.textContent.trim()
            );

            copyFeedback.textContent = "Command copied successfully.";

        } catch (error) {

            copyFeedback.textContent =
                "Unable to copy. Please select the command manually.";

            console.error("Clipboard error:", error);
        }
    });
}

    const INTRO_DURATION = 15000;
    const TRANSITION_DURATION = 900;

    let knownDetections = new Set();
    let baselineLoaded = false;
    let attackDetected = false;
    let stageTimer = null;
    let requestInProgress = false;


    // ==========================================
    // 1. DETECTION BASELINE
    // ==========================================

    function getDetectionKey(record) {
        return [
            record.timestamp,
            record.source_ip,
            record.prediction,
            record.vote_share,
            record.response
        ].join("|");
    }

    async function getLiveData() {

        const response = await fetch("/api/live", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Unable to retrieve live detector data.");
        }

        return await response.json();
    }

    async function establishBaseline() {

        const data = await getLiveData();

        (data.recent_detections || []).forEach(record => {
            knownDetections.add(getDetectionKey(record));
        });

        baselineLoaded = true;
    }


    // ==========================================
    // 2. TRANSITION TO WAITING STAGE
    // ==========================================

    function showWaitingStage() {

        if (attackDetected) return;

        introStage.classList.add("stage-leaving");

        stageTimer = setTimeout(() => {

            if (attackDetected) return;

            introStage.hidden = true;
            waitingStage.hidden = false;
            waitingStage.classList.add("stage-entering");

        }, TRANSITION_DURATION);
    }


    // ==========================================
    // 3. ATTACK DETECTION DISPLAY
    // ==========================================


function displayDetection(record) {

    attackDetected = true;

    if (stageTimer) {
        clearTimeout(stageTimer);
    }

    introStage.hidden = true;
    waitingStage.hidden = true;
    detectionStage.hidden = false;

    const attackType = String(record.prediction || "Unknown")
        .replaceAll("_", " ")
        .toUpperCase();

    const confidence = Number(record.vote_share);

    document.getElementById("detectedAttackType").textContent =
        attackType;

    document.getElementById("detectedSourceIp").textContent =
        record.source_ip || "Unknown";

    document.getElementById("detectedConfidence").textContent =
        Number.isFinite(confidence)
            ? `${confidence.toFixed(2)}%`
            : "Unavailable";

    document.getElementById("detectedResponse").textContent =
        String(record.response || "Unknown").replaceAll("_", " ");

    detectionResult.textContent =
        `${attackType} identified by the Random Forest detection model.`;

    // Show the result before returning to the dashboard.
    setTimeout(() => {
        window.location.href = "/dashboard";
    }, 12000);
}



    // ==========================================
    // 4. WATCH FOR NEW ATTACKS
    // ==========================================

    async function checkForNewAttack() {

        if (
            !baselineLoaded ||
            attackDetected ||
            requestInProgress
        ) {
            return;
        }

        requestInProgress = true;

        try {

            const data = await getLiveData();
            const records = data.recent_detections || [];

            for (const record of records) {

                const key = getDetectionKey(record);

                if (knownDetections.has(key)) {
                    continue;
                }

                knownDetections.add(key);

                const prediction =
                    String(record.prediction).toLowerCase();

                if (
                    prediction === "port_scan" ||
                    prediction === "syn_flood"
                ) {
                    displayDetection(record);
                    return;
                }
            }

        } catch (error) {

            console.error(
                "GridXpose demonstration error:",
                error
            );

        } finally {

            requestInProgress = false;
        }
    }


    // ==========================================
    // 5. START DEMONSTRATION
    // ==========================================

    async function startDemonstration() {

        try {

            await establishBaseline();

        } catch (error) {

            console.error(
                "Unable to establish detection baseline:",
                error
            );
        }

        // Monitor for new attacks.
        setInterval(checkForNewAttack, 1000);

        // Let the cinematic title sequence play.
        stageTimer = setTimeout(() => {

            showWaitingStage();

        }, INTRO_DURATION);
    }

    startDemonstration();

});
