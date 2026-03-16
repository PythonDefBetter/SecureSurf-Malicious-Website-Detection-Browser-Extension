import os
import firebase_admin
from firebase_admin import credentials, db
from datetime import datetime

# Path to service account key
cred_path = os.path.join(os.path.dirname(__file__), "serviceAccountKey.json")

# Initialize Firebase if not already initialized
if not firebase_admin._apps:
    try:
        cred = credentials.Certificate(cred_path)
        firebase_admin.initialize_app(cred, {
            'databaseURL': 'https://surf-15eba-default-rtdb.firebaseio.com/'
        })
    except Exception as e:
        print(f"[ERROR] Firebase init failed: {e}")

def add_to_db(domain):
    entry = {
        "domain": domain,
        "timestamp": datetime.now().isoformat()
    }

    # Push to Firebase (if initialized)
    try:
        if firebase_admin._apps:
            ref = db.reference("malicious")
            ref.push(entry)
            print(f"[LOG] Pushed to Firebase: {domain}")
    except Exception as e:
        print(f"[ERROR] Firebase push failed: {e}")

    # Also write to local text file
    try:
        with open("malicious_log.txt", "a", encoding="utf-8") as f:
            f.write(f"{entry['timestamp']} - {domain}\n")
        print(f"[LOG] Written to file: {domain}")
    except Exception as e:
        print(f"[ERROR] File write failed: {e}")
