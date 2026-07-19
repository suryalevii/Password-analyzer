import os
import urllib.request

# The URL to the 10K most common passwords list on SecLists
PASSWORD_LIST_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10k-most-common.txt"
LOCAL_FILENAME = "10k-most-common.txt"

# Resolve the path relative to dictionary.py
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOCAL_FILEPATH = os.path.join(BASE_DIR, LOCAL_FILENAME)

_common_passwords = None

def download_wordlist():
    """
    Downloads the 10k common passwords wordlist from SecLists raw GitHub URL
    and saves it to the local directory.
    """
    print(f"Downloading common password list from {PASSWORD_LIST_URL}...")
    try:
        # Use urllib.request to download without external dependencies
        with urllib.request.urlopen(PASSWORD_LIST_URL) as response:
            content = response.read().decode('utf-8')
        
        # Save to local file
        with open(LOCAL_FILEPATH, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"Successfully downloaded and saved to {LOCAL_FILEPATH}")
    except Exception as e:
        print(f"Error downloading password list: {e}")
        raise

def load_wordlist():
    """
    Loads the 10k common passwords from the local file.
    If the file does not exist, downloads it first.
    Returns a set of common passwords in lowercase.
    """
    global _common_passwords
    if _common_passwords is not None:
        return _common_passwords

    if not os.path.exists(LOCAL_FILEPATH):
        download_wordlist()

    try:
        with open(LOCAL_FILEPATH, "r", encoding="utf-8") as f:
            # Strip whitespace and store lowercase versions for case-insensitive lookup
            _common_passwords = {line.strip().lower() for line in f if line.strip()}
        return _common_passwords
    except Exception as e:
        print(f"Error loading password list from {LOCAL_FILEPATH}: {e}")
        return set()

def is_common_password(password):
    """
    Checks if the password (case-insensitive) is present in the common passwords set.
    """
    wordlist = load_wordlist()
    return password.strip().lower() in wordlist
