# Password Analyzer

> Caution: This project is for educational purposes only. Do not use it to evaluate, test, or store real passwords without proper authorization.

A simple Python command-line tool for evaluating the strength of a password based on several factors:

- password length
- character complexity
- Shannon entropy
- common password and weak pattern detection

## Features

- Scores passwords from 0 to 100
- Classifies results as Strong, Medium, or Weak
- Uses a local copy of a common-password wordlist when available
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
- Passwords are evaluated heuristically, so results are meant to be informative rather than perfect.
