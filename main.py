import argparse
import sys

# Reconfigure stdout to use UTF-8 to prevent UnicodeEncodeErrors when printing emojis on Windows
if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

from analyzer import score_password

def get_status(score: int) -> str:
    """
    Returns the visual status based on the password strength score.
    """
    if score >= 80:
        return "🟢 Strong"
    elif score >= 50:
        return "🟡 Medium"
    else:
        return "🔴 Weak"

def main():
    parser = argparse.ArgumentParser(
        description="Analyze password strength based on entropy, complexity, and breach history."
    )
    parser.add_argument(
        "password",
        type=str,
        help="The password to analyze."
    )
    args = parser.parse_args()

    password = args.password
    if not password:
        print("Error: Password cannot be empty.", file=sys.stderr)
        sys.exit(1)

    score = score_password(password)
    status = get_status(score)
    masked_password = "*" * len(password)

    print(f"Password: {masked_password}")
    print(f"Strength Score: {score}/100")
    print(f"Status: {status}")

if __name__ == "__main__":
    main()
