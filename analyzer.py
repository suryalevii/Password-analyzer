import math
from collections import Counter
from dictionary import is_common_password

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
    Checks if the password is a common password from the 10k list or contains
    obvious weak patterns (e.g. all characters are the same).
    Returns True if a common pattern is found, False otherwise.
    """
    # Check if password is in the downloaded 10k common password list
    if is_common_password(password):
        return True

    # Check for simple repetition patterns (e.g. "aaaaa", "11111")
    if len(password) >= 3 and len(set(password)) == 1:
        return True

    return False

def score_password(password: str) -> int:
    """
    Calculates the final strength score of the password between 0 and 100.
    """
    if not password:
        return 0

    # Calculate individual components
    len_score = check_length(password)
    comp_score = check_complexity(password)
    
    # Entropy score (0-40): total Shannon entropy divided by 3.0, capped at 40.
    # Dividing by 3.0 maps an entropy of 120 bits (a very strong, long, random password) to 40.
    total_entropy = calculate_entropy(password)
    ent_score = min(40.0, total_entropy / 3.0)
    
    # Common words/patterns penalty
    penalty = -50.0 if check_common_patterns(password) else 0.0

    # Final score is the sum, clamped to 0-100
    final_score = len_score + comp_score + ent_score + penalty
    return max(0, min(100, round(final_score)))
