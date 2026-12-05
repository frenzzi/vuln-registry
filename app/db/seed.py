"""Совместимость с командой python -m app.db.seed."""

from seed_demo import DEBUG_PASSWORDS, main, seed_database

__all__ = ["DEBUG_PASSWORDS", "main", "seed_database"]


if __name__ == "__main__":
    main()
