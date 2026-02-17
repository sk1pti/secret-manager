# Secret Manager

Securely store and retrieve secrets from CLI.

## Features

- 🔐 AES-256 encryption
- 🔑 Master password
- 📋 Copy to clipboard
- 🏷️ Tag-based organization
- 🚫 No plaintext storage

## Usage

```bash
# Set master password
secret init

# Add secret
secret add github --value "my-token" --tag "api"

# Get secret
secret get github

# Copy to clipboard
secret copy github

# List secrets
secret list --tag api

# Generate random secret
secret generate --length 32

# Delete
secret remove github
```

## Install

```bash
pip install secret-manager
```

## Warning

Secrets are encrypted with master password. Don't lose it!

## License

MIT
