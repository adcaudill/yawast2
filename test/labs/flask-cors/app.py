# A small Flask API with Flask-CORS's defaults (CORS(app)), as its
# documentation starts: before 4.0.2 the default answered a preflight
# asking for private network access with
# Access-Control-Allow-Private-Network: true (CVE-2024-6221), so a public
# web page a user visits can reach the API on their network.
from flask import Flask, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app)


@app.get("/")
def home():
    return '<!doctype html><title>Devices</title><h1>Devices</h1><a href="/api/devices">Devices (JSON)</a>'


@app.get("/api/devices")
def devices():
    return jsonify([{"id": 1, "name": "thermostat"}, {"id": 2, "name": "camera"}])


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
