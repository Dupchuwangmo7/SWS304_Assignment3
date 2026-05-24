import secrets                        
import hashlib                         
from datetime import datetime, timedelta, timezone
from flask import Flask, request

app = Flask(__name__)

BASE_URL = "https://myapp.example.com" 

@app.route("/forgot", methods=["POST"])
def forgot():
    email = request.form.get("email", "").strip().lower()
    user  = db.get_user(email)

    if not user:
        return "If registered, a reset link has been sent.", 200

    raw_token  = secrets.token_urlsafe(32)                       # [5] 256-bit random token
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()   # [6] store the hash only
    expiry     = datetime.now(timezone.utc) + timedelta(minutes=15)   # [7] 15 minute expiry
    db.save_token(user.id, token_hash, expires=expiry, used=False)    # [8] single-use flag

    link = f"{BASE_URL}/reset?token={raw_token}"   # [9] safe — uses hard-coded BASE_URL
    send_email(email, link)
    return "If registered, a reset link has been sent.", 200


@app.route("/reset", methods=["POST"])
def reset():
    raw_token  = request.form.get("token", "")
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    record     = db.get_token(token_hash)

    # [10] reject if the token doesn't exist, is expired, or was already used
    if not record or record.used or record.expires < datetime.now(timezone.utc):
        return "Invalid or expired token.", 400

    db.mark_token_used(token_hash)   # [11] mark as used before touching the password
    db.update_password(record.user_id, request.form["new_password"])
    return "Password updated successfully.", 200