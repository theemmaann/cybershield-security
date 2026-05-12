from database_by_arun import (
    get_failed_attempts,
    get_last_ip,
    get_last_device,
    get_last_location
)

import datetime


# 🛡 CYBERSHIELD AI THREAT DETECTION
def is_suspicious(username, ip, device, location):

    risk_score = 0

    reasons = []

    # 🚨 MULTIPLE FAILED ATTEMPTS
    failed_attempts = get_failed_attempts(username)

    if failed_attempts >= 3:

        risk_score += 35

        reasons.append(
            "Multiple failed login attempts"
        )

    # 🌍 IP CHANGE DETECTION
    last_ip = get_last_ip(username)

    if last_ip and last_ip != ip:

        risk_score += 30

        reasons.append(
            "IP address changed"
        )

    # 💻 DEVICE CHANGE DETECTION
    last_device = get_last_device(username)

    if last_device and last_device != device:

        risk_score += 20

        reasons.append(
            "New device detected"
        )

    # 📍 LOCATION CHANGE DETECTION
    last_location = get_last_location(username)

    if last_location and last_location != location:

        risk_score += 30

        reasons.append(
            "Location changed"
        )

    # 🌙 MIDNIGHT LOGIN DETECTION
    current_hour = datetime.datetime.now().hour

    if current_hour < 6:

        risk_score += 10

        reasons.append(
            "Unusual login time"
        )

    # 🔥 HIGH RISK
    suspicious = risk_score >= 40

    return {

        "suspicious": suspicious,

        "risk_score": risk_score,

        "reasons": reasons

    }