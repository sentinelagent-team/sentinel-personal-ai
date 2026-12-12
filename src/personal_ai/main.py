"""CLI and HTTP server entrypoint for Sentinel Personal AI."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import uvicorn

from personal_ai.api.app import create_app
from personal_ai.config.settings import Settings
from personal_ai.core.command_processor.centre import PersonalAICommandCentre
from personal_ai.security.redaction import SecretRedactingFilter


def main(argv: list[str] | None = None) -> int:
    settings = Settings.from_env(base_dir=Path.cwd())
    logging.basicConfig(
        level=getattr(logging, settings.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    redactor = SecretRedactingFilter(settings.secret_values())
    root_logger = logging.getLogger()
    root_logger.addFilter(redactor)
    for handler in root_logger.handlers:
        handler.addFilter(redactor)

    centre = PersonalAICommandCentre(settings)
    app = create_app(centre)

    print("Sentinel Personal AI starting...")
    print(f"Dashboard URL: http://{settings.host}:{settings.port}/")
    if settings.operator_token_ephemeral:
        print(f"Ephemeral Operator Token (paste into UI Connect box): {settings.operator_token}")
    else:
        print("Using configured PERSONAL_AI_OPERATOR_TOKEN from environment.")

    try:
        uvicorn.run(app, host=settings.host, port=settings.port, log_level=settings.log_level.lower())
    finally:
        centre.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
