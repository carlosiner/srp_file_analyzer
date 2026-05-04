import logging
from typing import Optional

LOGGER_NAME = "srp_file_analyzer"

def get_logger() -> logging.Logger:
    return logging.getLogger(LOGGER_NAME)

def configure_logging(level: str = "INFO") -> None:
    numeric = getattr(logging, level.upper(), logging.INFO)
    logging.basicConfig(
        level=numeric,
        format="%(asctime)s %(levelname)s %(name)s - %(message)s",
    )