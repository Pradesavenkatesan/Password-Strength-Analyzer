# Password Strength Analyzer with Database and Hashing

import hashlib
import sqlite3


# -------------------------
# Password Strength Analysis
# -------------------------
def analyze_password(password):

    score = 0
    suggestions = []

    # Length Check
    if len(password) >= 8:
        score += 20
    else:
        suggestions.append("Increase password length to at least 8 characters")

    # Uppercase Check
    if any(char.isupper() for char in password):
        score += 20
    else:
        suggestions.append("Add at least one uppercase letter")

    # Lowercase Check
    if any(char.islower() for char in password):
        score += 20
    else:
        suggestions.append("Add at least one lowercase letter")

    # Number Check
    if any(char.isdigit() for char in password):
        score += 20
    else:
        suggestions.append("Add at least one number")

    # Special Character Check
    special_chars = "!@#$%^&*()_+-=[]{}|;:,.<>?/"

    if any(char in special_chars for char in password):
        score += 20
    else:
        suggestions.append("Add at least one special character")

    # Strength Rating
    if score <= 40:
        strength = "Weak"
    elif score <= 60:
        strength = "Medium"
    elif score <= 80:
        strength = "Strong"
    else:
        strength = "Very Strong"

    return score, strength, suggestions


# -------------------------
# Common Password Check
# -------------------------
def is_common_password(password):

    try:
        with open("common_passwords.txt", "r") as file:
            common_passwords = file.read().splitlines()

        return password.lower() in common_passwords

    except FileNotFoundError:
        print("\ncommon_passwords.txt file not found!")
        return False


# -------------------------
# Password Hashing
# -------------------------
def hash_password(password):

    return hashlib.sha256(password.encode()).hexdigest()


# -------------------------
# Database Creation
# -------------------------
def create_database():

    conn = sqlite3.connect("passwords.db")

    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS passwords(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        password_hash TEXT UNIQUE
    )
    """)

    conn.commit()
    conn.close()


# -------------------------
# Check Password Reuse
# -------------------------
def password_exists(hash_value):

    conn = sqlite3.connect("passwords.db")

    cursor = conn.cursor()

    cursor.execute(
        "SELECT * FROM passwords WHERE password_hash=?",
        (hash_value,)
    )

    result = cursor.fetchone()

    conn.close()

    return result


# -------------------------
# Save Password Hash
# -------------------------
def save_password(hash_value):

    conn = sqlite3.connect("passwords.db")

    cursor = conn.cursor()

    cursor.execute(
        "INSERT INTO passwords(password_hash) VALUES(?)",
        (hash_value,)
    )

    conn.commit()
    conn.close()


# =========================
# MAIN PROGRAM
# =========================

# Create database automatically
create_database()

# Get password from user
password = input("Enter Password: ")

# Analyze strength
score, strength, suggestions = analyze_password(password)

print("\n----- Password Analysis -----")
print("Score:", score, "/100")
print("Strength:", strength)

# Common Password Check
if is_common_password(password):
    print("\nWARNING: This is a commonly used password!")

# Suggestions
if suggestions:
    print("\nSuggestions:")
    for suggestion in suggestions:
        print("-", suggestion)
else:
    print("\nExcellent Password!")

# Hash Password
hashed_password = hash_password(password)

print("\nPassword Hash:")
print(hashed_password)

# Reuse Detection
if password_exists(hashed_password):
    print("\nPassword Reuse Detected!")
    print("This password has already been used before.")
else:
    save_password(hashed_password)
    print("\nPassword accepted and securely stored.")