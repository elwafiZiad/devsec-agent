from .config import initialize

MESSAGES = {"created": "Configuration créée.", "upgraded": "Configuration existante mise à jour (compte opérateur, clé des actions ou port PostgreSQL).",
            None: "Configuration existante conservée."}

if __name__ == "__main__":
    print(MESSAGES[initialize()])
    print("Identifiants dans ACCESS_LOCAL.md (ne pas publier).")
