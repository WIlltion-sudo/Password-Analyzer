#!/usr/bin/env python3
"""
analyzer.py

Advanced Password Strength Analyzer
-----------------------------------
Features:
- Password length validation
- Character complexity checks
- zxcvbn entropy analysis
- Secure password generation
"""

import re
import secrets
import string
from zxcvbn import zxcvbn


def evaluate_password(password):
    """
    Analyze password strength.
    Returns a dictionary containing score, rating, and feedback.
    """

    score = 0
    feedback = []

    # -------------------------
    # Length Check
    # -------------------------
    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        feedback.append(
            "Password is too short (minimum 8 characters, 12+ recommended)."
        )

    # -------------------------
    # Uppercase
    # -------------------------
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Missing uppercase letter.")

    # -------------------------
    # Lowercase
    # -------------------------
    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Missing lowercase letter.")

    # -------------------------
    # Numbers
    # -------------------------
    if re.search(r"\d", password):
        score += 1
    else:
        feedback.append("Missing a digit.")

    # -------------------------
    # Special Characters
    # -------------------------
    if re.search(r"[!@#$%^&*(),.?\":{}|<>_\-+=/\\[\]]", password):
        score += 1
    else:
        feedback.append("Missing a special character.")

    # -------------------------
    # zxcvbn Analysis
    # -------------------------
    results = zxcvbn(password)
    z_score = results["score"]

    warning = results["feedback"].get("warning")
    if warning:
        feedback.append(warning)

    feedback.extend(results["feedback"].get("suggestions", []))

    total_score = score + z_score

    # -------------------------
    # Rating
    # -------------------------
    if total_score >= 9:
        rating = "Very Strong"
    elif total_score >= 7:
        rating = "Strong"
    elif total_score >= 5:
        rating = "Moderate"
    else:
        rating = "Weak"

    return {
        "rating": rating,
        "score": total_score,
        "zxcvbn_score": z_score,
        "guesses": results["guesses"],
        "crack_time": results["crack_times_display"][
            "offline_slow_hashing_1e4_per_second"
        ],
        "feedback": feedback,
    }


def generate_strong_alternative(length=14):
    """
    Generate a cryptographically secure password.
    """

    alphabet = (
        string.ascii_lowercase
        + string.ascii_uppercase
        + string.digits
        + "!@#$%^&*"
    )

    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))

        if (
            any(c.islower() for c in password)
            and any(c.isupper() for c in password)
            and sum(c.isdigit() for c in password) >= 2
            and any(c in "!@#$%^&*" for c in password)
        ):
            return password


def print_report(result):
    """
    Print a formatted analysis report.
    """

    print("\n" + "=" * 55)
    print("PASSWORD ANALYSIS REPORT")
    print("=" * 55)

    print(f"Overall Rating : {result['rating']}")
    print(f"Overall Score  : {result['score']} / 10")
    print(f"zxcvbn Score   : {result['zxcvbn_score']} / 4")
    print(f"Estimated Guesses : {result['guesses']:,}")
    print(f"Offline Crack Time : {result['crack_time']}")

    print("\nFeedback:")

    if result["feedback"]:
        for item in result["feedback"]:
            print(f" • {item}")
    else:
        print(" • Excellent password!")

    print("=" * 55)


def main():
    print("=" * 60)
    print("Advanced Password Strength Analyzer")
    print("=" * 60)

    password = input("\nEnter password to analyze: ")

    result = evaluate_password(password)

    print_report(result)

    if result["rating"] in ("Weak", "Moderate"):
        print("\nSuggested Strong Password:")
        print(generate_strong_alternative())
    else:
        print("\nYour password already appears strong.")


if __name__ == "__main__":
    main()
