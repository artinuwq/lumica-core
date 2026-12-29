"""TOTP администратора сайта поддержки: python scripts/support_mfa.py <telegram_id> [--reset]."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lumica.infra import ENV_FILE, load_dotenv  # noqa: E402

load_dotenv(ENV_FILE)

from lumica.domain.models import User  # noqa: E402
from lumica.infra.db import SessionLocal  # noqa: E402
from lumica.services.support import identity  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("telegram_id")
    parser.add_argument("--reset", action="store_true", help="заменить уже настроенный секрет")
    args = parser.parse_args()
    with SessionLocal() as db:
        user = db.query(User).filter(User.telegram_id == args.telegram_id).first()
        if not identity.is_admin(user):
            print("Администратор с таким Telegram ID не найден")
            return 1
        row = identity.mfa_row(db, user.id)
        if row and row.confirmed and not args.reset:
            print("MFA уже настроена, для замены добавьте --reset")
            return 1
        secret = identity.start_mfa(db, user.id)
        identity.revoke_sessions(db, user.id)
        db.commit()
    print(f"Добавьте в приложение-аутентификатор ключ: {secret}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
