from flask import Flask, request
import hashlib, time, random

app = Flask(__name__)

users = {"victim@example.com": {"id": 1}}
otp_store = {}

@app.route("/forgot", methods=["POST"])
def forgot():
    email = request.form.get("email")
    user = users.get(email)
    if not user:
        return "No such user", 404
    token = hashlib.md5((email + str(int(time.time()))).encode()).hexdigest()
    link = f"http://{request.host}/reset?token={token}"
    print(f"[*] Reset link: {link}")   # simulates sending email
    return "Reset link sent", 200

@app.route("/verify-otp", methods=["POST"])
def verify_otp():
    email = request.form.get("email")
    otp   = request.form.get("otp")
    if otp_store.get(email) == otp:
        return "Password reset allowed", 200
    return "Invalid OTP", 400

@app.route("/gen-otp", methods=["POST"])
def gen_otp():
    email = request.form.get("email")
    otp = f"{random.randint(0, 999999):06d}"
    otp_store[email] = otp
    print(f"[*] OTP for {email}: {otp}")   # simulates SMS
    return "OTP sent", 200

if __name__ == "__main__":
    app.run(debug=True, port=5000)$