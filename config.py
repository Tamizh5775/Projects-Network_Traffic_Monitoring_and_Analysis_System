"""Environment based application configuration."""
from dataclasses import dataclass
import os

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    db_host: str = os.getenv("DB_HOST", "localhost")
    db_port: int = int(os.getenv("DB_PORT", "3306"))
    db_user: str = os.getenv("DB_USER", "")
    db_password: str = os.getenv("DB_PASSWORD", "")
    db_name: str = os.getenv("DB_NAME", "network_traffic")

    def validate(self) -> None:
        if not self.db_user:
            raise ValueError("DB_USER is not configured. Copy .env.example to .env and set database credentials.")
        if not 1 <= self.db_port <= 65535:
            raise ValueError("DB_PORT must be between 1 and 65535.")
        if not self.db_name.replace("_", "").isalnum():
            raise ValueError("DB_NAME may contain only letters, numbers, and underscores.")


settings = Settings()
