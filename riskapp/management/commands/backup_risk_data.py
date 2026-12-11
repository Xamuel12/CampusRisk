import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError
from django.db import connection


class Command(BaseCommand):
    help = "Create a consistent local SQLite backup without overwriting an existing file."

    def add_arguments(self, parser):
        parser.add_argument(
            "--output",
            required=True,
            help="Destination path for the backup file.",
        )

    def handle(self, *args, **options):
        if connection.vendor != "sqlite":
            raise CommandError("This backup command currently supports SQLite databases only.")

        source_name = str(connection.settings_dict["NAME"])
        if not source_name or source_name == ":memory:" or source_name.startswith("file:"):
            raise CommandError("The configured SQLite database must be a file-backed database.")

        source = Path(source_name).resolve()
        destination = Path(options["output"]).expanduser().resolve()
        if not source.is_file():
            raise CommandError("The configured SQLite database file does not exist.")
        if source == destination:
            raise CommandError("The backup destination must differ from the live database.")
        if destination.exists():
            raise CommandError(f"Backup destination already exists: {destination}")

        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = None
        try:
            with tempfile.NamedTemporaryFile(
                prefix=f"{destination.name}.",
                suffix=".tmp",
                dir=destination.parent,
                delete=False,
            ) as temporary_file:
                temporary_path = Path(temporary_file.name)

            with closing(sqlite3.connect(str(source))) as source_db:
                with closing(sqlite3.connect(str(temporary_path))) as backup_db:
                    source_db.backup(backup_db)

            os.replace(temporary_path, destination)
            temporary_path = None
        finally:
            if temporary_path and temporary_path.exists():
                temporary_path.unlink()

        self.stdout.write(self.style.SUCCESS(f"Database backup created: {destination}"))
