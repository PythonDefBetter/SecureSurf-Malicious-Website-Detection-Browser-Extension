from flask import Flask, request, jsonify
from flask_cors import CORS
import logging

from scraper import extract_data
from analysis import analyze
from database import add_to_db

# Initialize Flask app
app = Flask(__name__)
CORS(app)

# Set up logging
logging.basicConfig(level=logging.INFO)

@app.route('/')
def home():
    return "✅ Secure Surf API is running."

@app.route('/check', methods=['GET'])
def check_site():
    domain = request.args.get('domain')

    if not domain or not isinstance(domain, str):
        logging.warning("[!] Invalid or missing domain")
        return jsonify({"error": "Invalid or missing domain"}), 400

    logging.info("[*] Received domain: %s", domain)

    try:
        # Extract features
        data = extract_data(domain)
        logging.info("[*] Extracted data: %s", data)

        # Analyze verdict
        verdict = analyze(data, domain)
        logging.info("[*] Verdict: %s", verdict)

        # Try to log if malicious
        if verdict == "malicious":
            try:
                add_to_db(domain)
                logging.info("[*] Malicious domain logged: %s", domain)
            except Exception as log_error:
                logging.error("[!] Failed to log malicious domain: %s", log_error)

        return jsonify({"verdict": verdict})

    except Exception as e:
        logging.error("[!] Error in /check route: %s", e)
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
