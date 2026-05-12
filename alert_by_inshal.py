import smtplib
import datetime
from email.message import EmailMessage
from database_by_arun import get_user_email

EMAIL_SENDER = "inshal.rizwan2024@gmail.com"
EMAIL_PASSWORD = "xzzx fepo mwfl sgve"


def send_alert(u, ip, location, reason="", otp=""):

    to = get_user_email(u)

    if not to:
        return

    current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    html_content = f"""
    <html>

    <body style="margin:0; padding:0; background:#020617; font-family:Arial;">

        <div style="
            max-width:650px;
            margin:auto;
            background:#0f172a;
            color:white;
            border-radius:12px;
            overflow:hidden;
            border:1px solid #1e293b;
        ">

            <div style="
                background:#111827;
                padding:25px;
                text-align:center;
                border-bottom:2px solid #1e293b;
            ">

                <h1 style="color:#38bdf8;">
                    🛡 CyberShield Security Alert
                </h1>

                <p style="color:#cbd5e1;">
                    Suspicious Login Detection System
                </p>

            </div>

            <div style="padding:30px;">

                <h2 style="color:#ef4444;">
                    ⚠ Suspicious Login Attempt Detected
                </h2>

                <p style="color:#cbd5e1; line-height:1.8;">

                    We detected unusual login activity on your account.
                    Please verify the login attempt using the OTP below.

                </p>

                <div style="
                    background:#1e293b;
                    padding:20px;
                    border-radius:10px;
                    margin-top:20px;
                    margin-bottom:20px;
                ">

                    <h3 style="color:#38bdf8;">Security Details</h3>

                    <p><b>Reason:</b> {reason}</p>

                    <p><b>IP Address:</b> {ip}</p>

                    <p><b>Location:</b> {location}</p>

                    <p><b>Time:</b> {current_time}</p>

                </div>

                <div style="
                    background:#2563eb;
                    padding:20px;
                    border-radius:10px;
                    text-align:center;
                    margin-top:25px;
                ">

                    <h2 style="margin:0; color:white;">
                        OTP Verification Code
                    </h2>

                    <h1 style="
                        letter-spacing:6px;
                        font-size:40px;
                        margin-top:15px;
                        color:#facc15;
                    ">
                        {otp}
                    </h1>

                </div>

                <p style="
                    margin-top:30px;
                    color:#fca5a5;
                    line-height:1.7;
                ">

                    If this login attempt was not made by you,
                    immediately change your password and secure your account.

                </p>

            </div>

            <div style="
                background:#111827;
                padding:18px;
                text-align:center;
                color:#94a3b8;
                font-size:13px;
            ">

                CyberShield Threat Monitoring System © 2026

            </div>

        </div>

    </body>

    </html>
    """

    print("📧 Sending security alert to:", to)

    email = EmailMessage()

    email["Subject"] = "⚠ CyberShield Security Alert"

    email["From"] = EMAIL_SENDER

    email["To"] = to

    email.set_content("Security Alert")

    email.add_alternative(html_content, subtype="html")

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as s:

        s.login(EMAIL_SENDER, EMAIL_PASSWORD)

        s.send_message(email)

    print("✅ Security alert email sent successfully")