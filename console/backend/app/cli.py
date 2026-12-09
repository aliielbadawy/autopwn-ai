"""python -m app.cli create-admin you@example.com   (prompts for the password)"""
import getpass
import sys

from sqlalchemy import insert

from .db import engine
from .models import users
from .security import hash_password


def main() -> None:
    if len(sys.argv) != 3 or sys.argv[1] != "create-admin":
        sys.exit("usage: python -m app.cli create-admin EMAIL")
    pw = getpass.getpass("Password (12+ chars): ")
    if len(pw) < 12 or pw != getpass.getpass("Repeat: "):
        sys.exit("Password too short or mismatch")
    with engine().begin() as c:
        c.execute(insert(users).values(email=sys.argv[2].lower(), password_hash=hash_password(pw),
                                       role="admin", is_active=True))
    print("admin created")


if __name__ == "__main__":
    main()
