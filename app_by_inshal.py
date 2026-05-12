from flask import Flask, request, render_template, redirect, session
from database_by_arun import *
from alert_by_inshal import send_alert
import requests
import csv
import random
import time

print("🛡 CyberShield Security System Started")

app = Flask(__name__)
app.secret_key = "secret123"

init_db()


# 🌍 GET USER IP + LOCATION
def get_location():

    try:

        data = requests.get("https://ipinfo.io/json").json()

        ip = data.get("ip", "Unknown")

        location = data.get("country", "Unknown")

        return ip, location

    except:

        return "Unknown", "Unknown"


# 🏠 HOME
@app.route("/")
def home():

    return render_template("login.html")


# 📝 SIGNUP
@app.route("/signup", methods=["GET", "POST"])
def signup():

    if request.method == "POST":

        u = request.form["username"]

        p = request.form["password"]

        e = request.form["email"]

        if not u or not p or not e:

            return render_template(
                "signup.html",
                error="All fields are required"
            )

        if len(p) < 6:

            return render_template(
                "signup.html",
                error="Password must contain at least 6 characters"
            )

        if not create_user(u, p, e):

            return render_template(
                "signup.html",
                error="Email already exists"
            )

        return redirect("/")

    return render_template("signup.html")


# 🔐 LOGIN + OTP
@app.route("/login", methods=["POST"])
def login():

    print("➡️ Login request received")

    # 🔹 OTP VERIFICATION
    if "otp" in session:

        user_otp = request.form.get("otp")

        if user_otp:

            # OTP Expiry
            if time.time() - session["otp_time"] > 120:

                session.clear()

                return render_template(
                    "login.html",
                    error="OTP expired"
                )

            # Correct OTP
            if user_otp == session["otp"]:

                session["user"] = session["otp_user"]

                session.pop("otp", None)
                session.pop("otp_user", None)
                session.pop("otp_time", None)

                print("✅ OTP verified successfully")

                return redirect("/dashboard")

            else:

                return render_template(
                    "login.html",
                    error="Invalid OTP",
                    otp_required=True
                )

    email = request.form.get("email")

    pwd = request.form.get("password")

    ip, location = get_location()

    device = request.headers.get("User-Agent")

    print(f"🌍 IP: {ip}")
    print(f"📍 Location: {location}")

    if not email or not pwd:

        return render_template(
            "login.html",
            error="All fields are required"
        )

    user = get_user_by_email(email)

    if not user:

        return render_template(
            "login.html",
            error="User not found"
        )

    username = user[0]

    valid = check_user(username, pwd)

    role = get_user_role(username)

    # 🔹 LAST LOGIN DATA
    last_ip = get_last_ip(username)

    last_location = get_last_location(username)

    last_device = get_last_device(username)

    # 🔹 DETECTION SYSTEM
    ip_changed = last_ip is not None and last_ip != ip

    location_changed = (
        last_location is not None and
        last_location != location
    )

    device_changed = (
        last_device is not None and
        last_device != device
    )

    # 🔹 AI RISK SCORE
    risk_score = 0

    if ip_changed:
        risk_score += 40

    if location_changed:
        risk_score += 40

    if device_changed:
        risk_score += 20

    print(f"⚠ Risk Score: {risk_score}")

    # 🔹 SAVE LOGIN LOG
    log_attempt(
        username,
        ip,
        device,
        location,
        valid
    )

    # 🚨 SUSPICIOUS LOGIN DETECTION
    if role != "admin" and valid and risk_score >= 40:

        otp = str(random.randint(100000, 999999))

        print("🚨 Suspicious login detected")
        print("🔐 OTP:", otp)

        session["otp"] = otp
        session["otp_user"] = username
        session["otp_time"] = time.time()

        send_alert(
            username,
            ip,
            location,
            reason="Suspicious login attempt detected",
            otp=otp
        )

        return render_template(
            "login.html",
            otp_required=True,
            error="⚠ Suspicious login detected. OTP verification required."
        )

    # 🚨 MULTIPLE FAILED ATTEMPTS
    if (
        role != "admin"
        and not valid
        and get_failed_attempts(username) >= 3
    ):

        otp = str(random.randint(100000, 999999))

        session["otp"] = otp
        session["otp_user"] = username
        session["otp_time"] = time.time()

        send_alert(
            username,
            ip,
            location,
            reason="Multiple failed login attempts",
            otp=otp
        )

        return render_template(
            "login.html",
            otp_required=True,
            error="⚠ Multiple failed login attempts detected"
        )

    # ✅ NORMAL LOGIN
    if valid:

        session["user"] = username

        print("✅ Login successful")

        return redirect("/dashboard")

    print("❌ Invalid credentials")

    return render_template(
        "login.html",
        error="Invalid email or password"
    )


# 📊 DASHBOARD
@app.route("/dashboard")
def dashboard():

    if "user" not in session:

        return redirect("/")

    return render_template(
        "dashboard.html",
        user=session["user"]
    )


# 🛡 ADMIN PANEL
@app.route("/admin")
def admin():

    if "user" not in session:

        return redirect("/")

    return render_template(
        "admin.html",
        logs=get_logs()
    )


# 📁 EXPORT CSV
@app.route("/export")
def export():

    if "user" not in session:

        return "Access Denied"

    with open("logs.csv", "w", newline="") as f:

        writer = csv.writer(f)

        writer.writerow([
            "User",
            "IP",
            "Device",
            "Location",
            "Status",
            "Time"
        ])

        writer.writerows(get_logs())

    return "✅ Security logs exported successfully"


# 🚪 LOGOUT
@app.route("/logout")
def logout():

    session.clear()

    return redirect("/")

# 📧 OTP TEST PAGE

# 📧 OTP TEST PAGE
@app.route("/otp-test", methods=["GET", "POST"])
def otp_test():

    success = False

    generated_otp = ""

    if request.method == "POST":

        email = request.form.get("email")

        otp = str(random.randint(100000, 999999))

        generated_otp = otp

        from email.message import EmailMessage
        import smtplib

        EMAIL_SENDER = "inshal.rizwan2024@gmail.com"
        EMAIL_PASSWORD = "xzzx fepo mwfl sgve"

        email_message = EmailMessage()

        email_message["Subject"] = "CyberShield OTP Verification"

        email_message["From"] = EMAIL_SENDER

        email_message["To"] = email

        email_message.set_content(
            f"Your OTP verification code is: {otp}"
        )

        with smtplib.SMTP_SSL(
            "smtp.gmail.com",
            465
        ) as s:

            s.login(
                EMAIL_SENDER,
                EMAIL_PASSWORD
            )

            s.send_message(email_message)

        success = True

    return render_template(
        "otp_test.html",
        success=success,
        otp=generated_otp
    )

# 🛡 SECURITY STATUS
@app.route("/security-status")
def security_status():

    return render_template(
        "security_status.html"
    )


# 🌍 LOGIN MONITORING
@app.route("/login-monitoring")
def login_monitoring():

    return render_template(
        "login_monitoring.html",
        logs=get_logs()
    )


# ⚠ THREAT DETECTION
@app.route("/threat-detection")
def threat_detection():

    return render_template(
        "threat_detection.html",
        logs=get_logs()
    )
# ▶ RUN APP
if __name__ == "__main__":

    app.run(debug=True)