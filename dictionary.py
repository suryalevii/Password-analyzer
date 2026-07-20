import os
import urllib.request
from urllib.parse import urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

WORDLIST_SOURCES = (
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10k-most-common.txt",
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt",
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt",
)

_common_passwords = None

def _local_filepath_for(url):
    filename = os.path.basename(urlparse(url).path)
    return os.path.join(BASE_DIR, filename)

def download_wordlist(url):
    """
    Downloads a common-password wordlist from a SecLists raw GitHub URL
    and saves it to the local directory.
    """
    local_filepath = _local_filepath_for(url)
    print(f"Downloading common password list from {url}...")
    try:
        # Use urllib.request to download without external dependencies
        with urllib.request.urlopen(url) as response:
            content = response.read().decode('utf-8')
        
        # Save to local file
        with open(local_filepath, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"Successfully downloaded and saved to {local_filepath}")
        return local_filepath
    except Exception as e:
        print(f"Error downloading password list: {e}")
        return None

def load_wordlist():
    """
    Loads the bundled 10k common passwords and merges any larger SecLists
    caches that are already available or can be downloaded.
    Returns a set of common passwords in lowercase.
    """
    global _common_passwords
    if _common_passwords is not None:
        return _common_passwords

    common_passwords = set()

    for source_url in WORDLIST_SOURCES:
        local_filepath = _local_filepath_for(source_url)
        if not os.path.exists(local_filepath):
            download_wordlist(source_url)

        if not os.path.exists(local_filepath):
            continue

        try:
            with open(local_filepath, "r", encoding="utf-8") as f:
                common_passwords.update(
                    line.strip().lower() for line in f if line.strip()
                )
        except Exception as e:
            print(f"Error loading password list from {local_filepath}: {e}")

    _common_passwords = common_passwords
    return _common_passwords

def is_common_password(password):
    """
    Checks if the password (case-insensitive) is present in the common passwords set.
    """
    wordlist = load_wordlist()
    return password.strip().lower() in wordlist
