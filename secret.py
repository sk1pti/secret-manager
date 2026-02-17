import json
import base64
import secrets
from pathlib import Path
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import typer
import pyperclip
from rich import print
from rich.table import Table

app = typer.Typer()
SECRETS_DIR = Path.home() / ".secrets"
MASTER_KEY_FILE = SECRETS_DIR / ".master.key"
SECRETS_FILE = SECRETS_DIR / "secrets.json.enc"


def derive_key(password: str) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"secret-manager", iterations=480000)
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def get_fernet(password: str) -> Fernet:
    key = derive_key(password)
    return Fernet(key)


def load_secrets(password: str):
    if not SECRETS_FILE.exists():
        return {}
    try:
        f = get_fernet(password)
        data = SECRETS_FILE.read_text()
        decrypted = f.decrypt(data.encode())
        return json.loads(decrypted)
    except Exception:
        print("[red]Wrong password or corrupted data[/]")
        raise typer.Exit(1)


def save_secrets(data: dict, password: str):
    SECRETS_DIR.mkdir(exist_ok=True)
    f = get_fernet(password)
    encrypted = f.encrypt(json.dumps(data).encode())
    SECRETS_FILE.write_text(encrypted.decode())


def get_password():
    import getpass
    return getpass.getpass("Master password: ")


@app.command()
def init():
    """Initialize secret manager."""
    if MASTER_KEY_FILE.exists():
        print("[yellow]Already initialized[/]")
        return
    password = typer.prompt("Set master password", hide_input=True)
    confirm = typer.prompt("Confirm password", hide_input=True)
    if password != confirm:
        print("[red]Passwords don't match[/]")
        raise typer.Exit(1)
    MASTER_KEY_FILE.write_text("initialized")
    print("[green]Secret manager initialized[/]")


@app.command()
def add(name: str, value: str = None, tag: str = None):
    """Add a secret."""
    if not MASTER_KEY_FILE.exists():
        print("[red]Run 'secret init' first[/]")
        raise typer.Exit(1)
    password = get_password()
    secrets = load_secrets(password)
    value = value or typer.prompt("Enter secret value", hide_input=True)
    secrets[name] = {"value": value, "tag": tag}
    save_secrets(secrets, password)
    print(f"[green]Added secret: {name}[/]")


@app.command()
def get(name: str):
    """Get a secret (displayed)."""
    password = get_password()
    secrets = load_secrets(password)
    if name in secrets:
        print(f"[green]{name}:[/] {secrets[name]['value']}")
    else:
        print("[red]Secret not found[/]")


@app.command()
def copy(name: str):
    """Copy secret to clipboard."""
    password = get_password()
    secrets = load_secrets(password)
    if name in secrets:
        pyperclip.copy(secrets[name]["value"])
        print(f"[green]Copied {name} to clipboard[/]")
    else:
        print("[red]Secret not found[/]")


@app.command()
def list(tag: str = None):
    """List secrets."""
    password = get_password()
    secrets = load_secrets(password)
    
    table = Table(title="🔐 Secrets")
    table.add_column("Name", style="cyan")
    table.add_column("Tag", style="yellow")
    
    for name, info in secrets.items():
        if tag and info.get("tag") != tag:
            continue
        table.add_row(name, info.get("tag", "-"))
    print(table)


@app.command()
def generate(length: int = 32):
    """Generate random secret."""
    token = secrets.token_urlsafe(length)
    print(f"[green]Generated:[/] {token}")
    pyperclip.copy(token)
    print("[green]Copied to clipboard[/]")


@app.command()
def remove(name: str):
    """Remove a secret."""
    password = get_password()
    secrets = load_secrets(password)
    if name in secrets:
        del secrets[name]
        save_secrets(secrets, password)
        print(f"[green]Removed: {name}[/]")
    else:
        print("[red]Secret not found[/]")
