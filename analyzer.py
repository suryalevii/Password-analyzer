import math
import logging
import re
from collections import Counter
from collections import defaultdict, deque
from time import monotonic
from typing import Optional
from dictionary import is_common_password

logger = logging.getLogger(__name__)

KEYBOARD_SEQUENCES = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "poiuytrewq",
    "lkjhgfdsa",
    "mnbvcxz",
    "1234567890",
    "0987654321",
    "1qaz2wsx",
    "qazwsxedc",
    "zaq12wsx",
)

IGNORED_USER_TOKENS = {
    "com",
    "net",
    "org",
    "email",
    "example",
    "mail",
    "user",
    "test",
}


class AnalysisRateLimiter:
    """Simple in-memory sliding-window rate limiter for password analysis."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._events = defaultdict(deque)

    def allow(self, client_id: str = "default") -> bool:
        now = monotonic()
        events = self._events[client_id]

        while events and now - events[0] >= self.window_seconds:
            events.popleft()

        if len(events) >= self.max_requests:
            return False

        events.append(now)
        return True


def _normalize_user_data(user_data):
    if not user_data:
        return set()

    if isinstance(user_data, dict):
        values = user_data.values()
    elif isinstance(user_data, (list, tuple, set)):
        values = user_data
    else:
        values = [user_data]

    tokens = set()
    for value in values:
        if value is None:
            continue

        for token in re.split(r"[^a-z0-9]+", str(value).lower()):
            if len(token) >= 4 and token not in IGNORED_USER_TOKENS:
                tokens.add(token)

    return tokens

def check_length(password: str) -> float:
    """
    Calculates the length score of the password.
    Returns a score between 0 and 60.
    """
    length = len(password)
    # Length Score (0-60): min(60, length * 3)
    # E.g., length 8 gets 24 points, length 11 gets 33 points, length 20 gets 60 points.
    return min(60.0, length * 3.0)

def check_complexity(password: str) -> float:
    """
    Checks character complexity of the password.
    Returns a score between 0 and 40 (10 points for each category present).
    """
    if not password:
        return 0.0

    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    # Symbol/special character is any character that is not alphanumeric
    has_special = any(not c.isalnum() for c in password)

    categories_present = sum([has_lower, has_upper, has_digit, has_special])
    return categories_present * 10.0

def calculate_entropy(password: str) -> float:
    """
    Calculates the Shannon entropy of the password in bits.
    Formula: H(X) = -sum(p_i * log2(p_i))
    Returns the total entropy of the password (H(X) * length).
    """
    if not password:
        return 0.0

    length = len(password)
    counts = Counter(password)
    entropy_per_char = 0.0
    
    for count in counts.values():
        p = count / length
        entropy_per_char -= p * math.log2(p)
        
    return entropy_per_char * length

def check_common_patterns(password: str) -> bool:
    """
    Checks if the password is a common password or contains obvious weak patterns.
    Returns True if a common pattern is found, False otherwise.
    """
    # Check if password is in the downloaded 10k common password list
    if is_common_password(password):
        return True

    if check_repeated_characters(password):
        return True

    if check_keyboard_patterns(password):
        return True

    return False


def check_repeated_characters(password: str) -> bool:
    """Detects repeated-character runs such as 'aaaa' or '1111'."""
    return bool(re.search(r"(.)\1{2,}", password))


def check_keyboard_patterns(password: str) -> bool:
    """Detects common keyboard walks such as 'qwerty' or 'asdfgh'."""
    normalized_password = password.lower()
    for sequence in KEYBOARD_SEQUENCES:
        for minimum_length in range(4, len(sequence) + 1):
            if sequence[:minimum_length] in normalized_password:
                return True
    return False


def check_user_data(password: str, user_data=None) -> bool:
    """Flags passwords that contain the user's own identifiers or email parts."""
    normalized_password = password.lower()
    for token in _normalize_user_data(user_data):
        if token in normalized_password:
            return True
    return False

def score_password(password: str, user_data=None, client_id: Optional[str] = None, rate_limiter: Optional[AnalysisRateLimiter] = None) -> int:
    """
    Calculates the final strength score of the password between 0 and 100.
    """
    if not password:
        return 0

    if rate_limiter is not None:
        current_client_id = client_id or "default"
        if not rate_limiter.allow(current_client_id):
            raise RuntimeError("Rate limit exceeded for password analysis")

    # Calculate individual components
    len_score = check_length(password)
    comp_score = check_complexity(password)
    
    # Entropy score (0-40): total Shannon entropy divided by 3.0, capped at 40.
    # Dividing by 3.0 maps an entropy of 120 bits (a very strong, long, random password) to 40.
    total_entropy = calculate_entropy(password)
    ent_score = min(40.0, total_entropy / 3.0)
    
    penalties = 0.0
    if is_common_password(password):
        penalties -= 50.0
    if check_repeated_characters(password):
        penalties -= 20.0
    if check_keyboard_patterns(password):
        penalties -= 20.0
    if check_user_data(password, user_data):
        penalties -= 30.0

    # Final score is the sum, clamped to 0-100
    final_score = len_score + comp_score + ent_score + penalties
    final_score = max(0, min(100, round(final_score)))

    logger.info(
        "analyzed password length=%s score=%s flags=%s",
        len(password),
        final_score,
        ",".join(
            flag for flag, active in (
                ("common", is_common_password(password)),
                ("repeated", check_repeated_characters(password)),
                ("keyboard", check_keyboard_patterns(password)),
                ("user-data", check_user_data(password, user_data)),
            )
            if active
        ) or "none",
    )

    return final_score
