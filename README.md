# Password Analyzer

> Caution: This project is for educational purposes only. Do not use it to evaluate, test, or store real passwords without proper authorization.

A simple Python command-line tool for evaluating the strength of a password based on several factors:

- password length
- character complexity
- Shannon entropy
- common password and weak pattern detection
- keyboard-walk detection
- repeated-character detection
- checks against the user's own data when provided

## Features

- Scores passwords from 0 to 100
- Classifies results as Strong, Medium, or Weak
- Uses the bundled 10k wordlist plus larger SecLists wordlists when available
- Can flag passwords that contain username or email fragments
- Includes reusable rate-limiting and logging hooks for API-style integration
- Includes basic unit tests

## Project Files

- `main.py` - command-line entry point for analyzing a password
- `analyzer.py` - core password scoring logic
- `dictionary.py` - downloads and loads the common-password wordlist
- `tests.py` - unit tests for the analyzer
- `10k-most-common.txt` - local copy of the common password list
- `requirements.txt` - Python dependencies for the project

## Requirements

This project uses Python 3 and the following packages:

- `requests`
- `pytest`

Install them with:

```bash
pip install -r requirements.txt
```

## Usage

Run the analyzer from the project folder:

```bash
python main.py "YourPassword123!"
```

Optional user data checks:

```bash
python main.py "alex2024!" --username alex --email alex@example.com
```

Optional rate limiting and logging controls:

```bash
python main.py "YourPassword123!" --client-id user-123 --rate-limit 30 --rate-window 60 --log-level INFO
```

Example output:

```bash
Password: **************
Strength Score: 85/100
Status: 🟢 Strong
```

## Testing

Run the test suite with:

```bash
python -m pytest tests.py
```

## Notes

- The tool downloads the common password list from SecLists if the local file is missing.
- Larger SecLists password lists such as `xato-net-10-million-passwords-100000.txt` and `xato-net-10-million-passwords-1000000.txt` are loaded when available, with graceful fallback if they cannot be fetched.
- Passwords are evaluated heuristically, so results are meant to be informative rather than perfect.
- Passwords are never written to the log output; only masked or summary information is recorded.
