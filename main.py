import argparse
import logging
import sys

# Reconfigure stdout to use UTF-8 to prevent UnicodeEncodeErrors when printing emojis on Windows
if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

from analyzer import AnalysisRateLimiter, score_password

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
    parser.add_argument(
        "--username",
        type=str,
        default=None,
        help="Username to check against the password.",
    )
    parser.add_argument(
        "--email",
        type=str,
        default=None,
        help="Email address to check against the password.",
    )
    parser.add_argument(
        "--client-id",
        type=str,
        default=None,
        help="Optional client identifier for rate limiting.",
    )
    parser.add_argument(
        "--rate-limit",
        type=int,
        default=60,
        help="Maximum analyses allowed per window when rate limiting is enabled.",
    )
    parser.add_argument(
        "--rate-window",
        type=int,
        default=60,
        help="Window size in seconds for rate limiting.",
    )
    parser.add_argument(
        "--log-level",
        type=str,
        default="INFO",
        help="Logging level for analysis events.",
    )
    args = parser.parse_args()

    logging.basicConfig(level=getattr(logging, args.log_level.upper(), logging.INFO))

    password = args.password
    if not password:
        print("Error: Password cannot be empty.", file=sys.stderr)
        sys.exit(1)

    user_data = {
        "username": args.username,
        "email": args.email,
    }
    user_data = {key: value for key, value in user_data.items() if value}

    rate_limiter = None
    if args.client_id:
        rate_limiter = AnalysisRateLimiter(
            max_requests=args.rate_limit,
            window_seconds=args.rate_window,
        )

    try:
        score = score_password(
            password,
            user_data=user_data or None,
            client_id=args.client_id,
            rate_limiter=rate_limiter,
        )
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(2)

    status = get_status(score)
    masked_password = "*" * len(password)

    print(f"Password: {masked_password}")
    print(f"Strength Score: {score}/100")
    print(f"Status: {status}")

if __name__ == "__main__":
    main()
