import re
import hashlib
import getpass
from datetime import datetime


class PasswordStrengthChecker:
    """
    A comprehensive password strength checker that evaluates
    passwords based on multiple security rules and provides
    detailed feedback.
    """

    def __init__(self):
        self.min_length = 8
        self.max_length = 32
        self.common_passwords = [
            "password", "123456", "qwerty", "admin",
            "welcome", "password123", "abc123"
        ]

    def check_length(self, password):
        return self.min_length <= len(password) <= self.max_length

    def check_uppercase(self, password):
        return bool(re.search(r"[A-Z]", password))

    def check_lowercase(self, password):
        return bool(re.search(r"[a-z]", password))

    def check_digit(self, password):
        return bool(re.search(r"[0-9]", password))

    def check_special_char(self, password):
        return bool(re.search(r"[!@#$%^&*(),.?\":{}|<>]", password))

    def check_common_password(self, password):
        return password.lower() not in self.common_passwords

    def calculate_strength_score(self, password):
        score = 0

        if self.check_length(password):
            score += 1
        if self.check_uppercase(password):
            score += 1
        if self.check_lowercase(password):
            score += 1
        if self.check_digit(password):
            score += 1
        if self.check_special_char(password):
            score += 1
        if self.check_common_password(password):
            score += 1

        return score

    def strength_level(self, score):
        if score <= 2:
            return "WEAK ❌"
        elif 3 <= score <= 4:
            return "MEDIUM ⚠️"
        elif 5 <= score <= 6:
            return "STRONG ✅"

    def suggestions(self, password):
        suggestions = []

        if len(password) < self.min_length:
            suggestions.append(f"Use at least {self.min_length} characters.")
        elif len(password) > self.max_length:
            suggestions.append(f"Password cannot exceed {self.max_length} characters.")
        if not self.check_uppercase(password):
            suggestions.append("Add at least one uppercase letter.")
        if not self.check_lowercase(password):
            suggestions.append("Add at least one lowercase letter.")
        if not self.check_digit(password):
            suggestions.append("Add at least one number.")
        if not self.check_special_char(password):
            suggestions.append("Add at least one special character.")
        if not self.check_common_password(password):
            suggestions.append("Avoid common passwords.")

        return suggestions

    def hash_password(self, password):
        return hashlib.sha256(password.encode()).hexdigest()

    def log_result(self, strength):
        with open("password_log.txt", "a", encoding="utf-8") as file:
            file.write(
                f"{datetime.now()} - Password Strength: {strength}\n"
            )


def main():
    print("=" * 45)
    print("      ADVANCED PASSWORD STRENGTH CHECKER")
    print("=" * 45)

    checker = PasswordStrengthChecker()

    # Secure password input (hidden)
    password = getpass.getpass("Enter your password: ")

    score = checker.calculate_strength_score(password)
    strength = checker.strength_level(score)

    print("\nPassword Strength Result:")
    print("-------------------------")
    print(f"Strength Level : {strength}")
    print(f"Score          : {score}/6")

    improvement = checker.suggestions(password)
    if improvement:
        print("\nSuggestions to Improve Password:")
        for i, tip in enumerate(improvement, 1):
            print(f"{i}. {tip}")
    else:
        print("\nExcellent! Your password meets all security standards.")

    # Hashing password (not storing plain text)
    hashed_password = checker.hash_password(password)
    print("\nPassword securely hashed using SHA-256.")

    # Log result
    checker.log_result(strength)
    print("Result logged successfully.")

    print("\nThank you for using the Password Strength Checker!")


if __name__ == "__main__":
    main()
