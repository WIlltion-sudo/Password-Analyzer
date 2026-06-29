import sys
from analyzer import evaluate_password, generate_strong_alternative
from database import init_db, is_password_reused, store_password

def main():
    init_db()
    print("=== Cybersecurity Portfolio: Password Strength Analyzer ===")
    
    username = input("Enter username: ").strip()
    if not username:
        print("Username cannot be empty.")
        sys.exit(1)

    while True:
        password = input("\nEnter a password to test (or type 'exit' to quit): ").strip()
        if password.lower() == 'exit':
            break

        # Step 1: Check Database History
        if is_password_reused(username, password):
            print("❌ Security Alert: You have used this password before! Please choose a new one.")
            print(f"💡 Try this secure alternative instead: {generate_strong_alternative()}")
            continue

        # Step 2: Evaluate Strength
        analysis = evaluate_password(password)
        print(f"\n--- Analysis Summary ---")
        print(f"Overall Rating: {analysis['rating']}")
        
        if analysis['feedback']:
            print("Weaknesses/Suggestions:")
            for tip in analysis['feedback']:
                print(f" - {tip}")

        # Step 3: Actionable Output
        if analysis['rating'] in ["Weak", "Moderate"]:
            alt = generate_strong_alternative()
            print(f"💡 Recommendation: Upgrade to a stronger password like: {alt}")
        else:
            save_choice = input("Password looks great! Do you want to save this to your history? (y/n): ")
            if save_choice.lower() == 'y':
                store_password(username, password)
                print("🔒 Password securely hashed and archived in historical database.")

if __name__ == "__main__":
    main()
