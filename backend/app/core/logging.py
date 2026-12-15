import contextlib
import logging
import re
import sys

REDACT_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"(authorization\s*[:=]\s*).+",
        r"(refresh[_-]?token\s*[:=]\s*)\S+",
        r"(csrf[_-]?token\s*[:=]\s*)\S+",
        r"(api[_-]?key\s*[:=]\s*)\S+",
        r"(password\s*[:=]\s*)\S+",
        r"(bearer\s+).+",
        r"(lw_refresh=)[^;\s]+",
        r"(set-cookie\s*[:=]\s*).+",
    )
]


class SecretRedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        with contextlib.suppress(Exception):
            message = record.getMessage()
            for pattern in REDACT_PATTERNS:
                message = pattern.sub(r"\1[REDACTED]", message)
            record.msg = message
            record.args = None
        return True


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.addFilter(SecretRedactingFilter())
    handler.setFormatter(
        logging.Formatter(
            '{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":%(message)s}'
        )
    )
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level.upper())
