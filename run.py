"""
run.py
------
Application entry point.

Development:
    python run.py

Production:
    gunicorn run:app --workers 4 --bind 0.0.0.0:8000
"""

import os
from datetime import datetime
from app import create_app

# Ensure the instance directory exists before the app tries to open the DB
os.makedirs(os.path.join(os.path.dirname(__file__), "instance"), exist_ok=True)

app = create_app()

# Make datetime.utcnow available in all templates
@app.context_processor
def inject_globals():
    return {"now": datetime.utcnow()}

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
