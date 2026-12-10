from .config import initialize

MESSAGES = {"created": "Configuration créée.", "upgraded": "Compte opérateur ajouté à la configuration existante.",
            None: "Configuration existante conservée."}

if __name__ == "__main__":
    print(MESSAGES[initialize()])
    print("Identifiants dans ACCESS_LOCAL.md (ne pas publier).")
