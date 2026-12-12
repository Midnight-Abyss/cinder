import os
from cryptography.fernet import Fernet

# Tests use an ephemeral key; production must inject its own managed secret.
os.environ.setdefault(
    "MALWAREFORGE_QUARANTINE_FERNET_KEY",
    Fernet.generate_key().decode("ascii"),
)
