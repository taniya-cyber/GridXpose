
from pathlib import Path
import json
import joblib
import pandas as pd

from flask import Flask, request, render_template, render_template_string, jsonify


# ==========================================
# 1. PROJECT CONFIGURATION
# ==========================================

BASE_DIR = Path.home() / "linux-attack-detection"

MODEL_PATH = BASE_DIR / "models" / "random_forest_model.joblib"

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static")
)


# ==========================================
# 2. LOAD TRAINED ML MODEL
# ==========================================

if not MODEL_PATH.exists():
    raise FileNotFoundError(
        f"Trained model not found: {MODEL_PATH}"
    )

artifact = joblib.load(MODEL_PATH)

model = artifact["model"]
FEATURE_COLUMNS = artifact["feature_columns"]

print("Random Forest model loaded successfully!")


# ==========================================
# 3. BASIC WEB PAGE
# ==========================================

HTML_PAGE = """
<!DOCTYPE html>
<html>
<head>
    <title>Linux Attack Detection System</title>

    <style>
        body {
            font-family: Arial, sans-serif;
            background: #101827;
            color: white;
            margin: 0;
            padding: 40px 15px;
        }

        .container {
            max-width: 600px;
            margin: auto;
            background: #1d293b;
            padding: 30px;
            border-radius: 12px;
        }

        h1 {
            text-align: center;
            color: #60a5fa;
        }

        p {
            color: #cbd5e1;
            text-align: center;
        }

        label {
            display: block;
            margin-top: 18px;
            margin-bottom: 7px;
        }

        input {
            width: 100%;
            box-sizing: border-box;
            padding: 12px;
            border: 1px solid #475569;
            border-radius: 6px;
            background: #0f172a;
            color: white;
            font-size: 16px;
        }

        button {
            width: 100%;
            margin-top: 25px;
            padding: 13px;
            background: #2563eb;
            color: white;
            border: none;
            border-radius: 6px;
            font-size: 16px;
            cursor: pointer;
        }

        button:hover {
            background: #1d4ed8;
        }

        .result {
            margin-top: 25px;
            padding: 20px;
            background: #0f172a;
            border-radius: 8px;
        }

        .result h2 {
            color: #60a5fa;
        }

        .error {
            color: #f87171;
            margin-top: 15px;
        }

        .score {
            margin: 8px 0;
            color: #cbd5e1;
        }

        .note {
            font-size: 12px;
            color: #94a3b8;
            margin-top: 20px;
        }
    </style>
</head>

<body>

<div class="container">

    <h1>Linux Attack Detection System</h1>

    <p>
        Random Forest Based Network Traffic Classification
    </p>

    <form method="POST" action="/predict">

        <label>Packet Count</label>
        <input
            type="number"
            name="packet_count"
            min="1"
            required
            value="{{ values.get('packet_count', '') }}"
        >

        <label>SYN Count</label>
        <input
            type="number"
            name="syn_count"
            min="0"
            required
            value="{{ values.get('syn_count', '') }}"
        >

        <label>Unique Destination Ports</label>
        <input
            type="number"
            name="unique_dst_ports"
            min="1"
            max="65535"
            required
            value="{{ values.get('unique_dst_ports', '') }}"
        >

        <label>Total Bytes</label>
        <input
            type="number"
            name="total_bytes"
            min="1"
            required
            value="{{ values.get('total_bytes', '') }}"
        >

        <button type="submit">
            Analyse Network Traffic
        </button>

    </form>

    {% if error %}
        <div class="error">
            {{ error }}
        </div>
    {% endif %}

    {% if result %}

        <div class="result">

            <h2>Detection Result</h2>

            <h3>{{ result.label }}</h3>

            <p>
                Highest class vote share:
                {{ result.confidence }}%
            </p>

            <hr>

            <h3>Class Scores</h3>

            {% for name, score in result.scores %}
                <div class="score">
                    {{ name }}: {{ score }}%
                </div>
            {% endfor %}

        </div>

    {% endif %}

    <div class="note">
        This page classifies manually entered traffic features.
        It does not yet perform live packet detection or automatic blocking.
    </div>

</div>

</body>
</html>
"""


# ==========================================
# 4. HOME ROUTE
# ==========================================

@app.route("/")
def home():
    return render_template("intro.html")

@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")

@app.route("/demonstration")
def demonstration():
    return render_template("demonstration.html")

def detector_process_is_running():
    detector_script = str(BASE_DIR / "src" / "live_detector.py").encode()

    for cmdline_file in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            if detector_script in cmdline_file.read_bytes():
                return True
        except OSError:
            continue

    return False

@app.route("/api/live")
def api_live():

    live_state_path = BASE_DIR / "logs" / "live_state.json"

    # Return a safe default when detector has not started.
    if not live_state_path.exists():

        return jsonify({
            "state_available": False,
            "monitoring": False,
            "interface": None,
            "victim_ip": None,
            "total_packets_seen": 0,
            "last_packet_timestamp": None,
            "recent_packets": [],
            "recent_detections": [],
            "last_classification": None
        })

    try:

        with live_state_path.open("r", encoding="utf-8") as file:
            live_data = json.load(file)

        live_data["monitoring"] = detector_process_is_running()
        live_data["state_available"] = True

        return jsonify(live_data)

    except (OSError, json.JSONDecodeError) as error:

        return jsonify({
            "error": "Unable to read live detector data.",
            "details": str(error)
        }), 500



# ==========================================
# 5. PREDICTION ROUTE
# ==========================================

@app.route("/predict", methods=["POST"])
def predict():

    values = request.form.to_dict()

    try:

        # Convert user inputs into integers
        features = {
            column: int(values[column])
            for column in FEATURE_COLUMNS
        }

        packet_count = features["packet_count"]
        syn_count = features["syn_count"]
        unique_ports = features["unique_dst_ports"]
        total_bytes = features["total_bytes"]

        # Validate feature values
        if packet_count < 1:
            raise ValueError("Packet count must be positive.")

        if syn_count < 0 or syn_count > packet_count:
            raise ValueError(
                "SYN count cannot exceed packet count."
            )

        if unique_ports < 1 or unique_ports > min(
            packet_count, 65535
        ):
            raise ValueError("Invalid destination port count.")

        if total_bytes < 1:
            raise ValueError("Total bytes must be positive.")

        # Prepare model input
        input_data = pd.DataFrame(
            [features],
            columns=FEATURE_COLUMNS
        )

        # Predict traffic category
        prediction = model.predict(input_data)[0]

        probabilities = model.predict_proba(input_data)[0]

        scores = sorted(
            [
                (str(label), round(float(score) * 100, 2))
                for label, score in zip(
                    model.classes_, probabilities
                )
            ],
            key=lambda item: item[1],
            reverse=True
        )

        confidence = scores[0][1]

        display_names = {
            "normal": "Normal Traffic",
            "port_scan": "Port Scan Detected",
            "syn_flood": "SYN Flood Detected"
        }

        result = {
            "label": display_names.get(
                str(prediction), str(prediction)
            ),
            "confidence": confidence,
            "scores": scores
        }

        return render_template_string(
            HTML_PAGE,
            values=values,
            result=result,
            error=None
        )

    except (ValueError, KeyError) as error:

        return render_template_string(
            HTML_PAGE,
            values=values,
            result=None,
            error=str(error)
        )


# ==========================================
# 6. RUN FLASK APPLICATION
# ==========================================

if __name__ == "__main__":

    print("Starting Linux Attack Detection System...")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
