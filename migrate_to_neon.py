
import os
import getpass
import pathlib
import sys

from sqlalchemy import (
    create_engine, MetaData, Table, select, func, inspect, text
)

BASE = pathlib.Path(__file__).resolve().parent
SOURCE_DB = BASE / "building_predeploy_export.db"

if not SOURCE_DB.exists():
    print("ERROR: building.db not found!")
    sys.exit(1)

print("Source SQLite database:", SOURCE_DB)
print("The source database will NOT be modified.")

database_url = getpass.getpass(
    "Paste Neon DATABASE_URL (input hidden): "
).strip()

if not database_url:
    print("ERROR: DATABASE_URL is empty.")
    sys.exit(1)

if database_url.startswith("postgres://"):
    database_url = database_url.replace(
        "postgres://", "postgresql://", 1
    )

if not database_url.startswith("postgresql://"):
    print("ERROR: A PostgreSQL connection string is required.")
    sys.exit(1)

os.environ["DATABASE_URL"] = database_url
os.environ["SECRET_KEY"] = "temporary-migration-only"

from app import app, db

source_engine = create_engine(
    "sqlite:///" + str(SOURCE_DB),
    connect_args={"check_same_thread": False}
)

try:
    with app.app_context():

        # Create missing tables in Neon; never drop existing tables.
        db.create_all()

        destination_engine = db.engine
        tables = db.metadata.sorted_tables

        source_inspector = inspect(source_engine)
        source_names = set(source_inspector.get_table_names())

        required_names = {table.name for table in tables}
        missing = required_names - source_names

        if missing:
            raise RuntimeError(
                f"Source SQLite is missing tables: {sorted(missing)}"
            )

        print("\nChecking source and destination...")

        source_counts = {}
        for table in tables:
            source_table = Table(
                table.name, MetaData(), autoload_with=source_engine
            )
            with source_engine.connect() as conn:
                count = conn.execute(
                    select(func.count()).select_from(source_table)
                ).scalar_one()
            source_counts[table.name] = count
            print(f"SQLite {table.name}: {count} rows")

        # Refuse to merge into a destination that already has data.
        with destination_engine.connect() as conn:
            nonempty = []
            for table in tables:
                count = conn.execute(
                    select(func.count()).select_from(table)
                ).scalar_one()
                if count:
                    nonempty.append((table.name, count))

        if nonempty:
            raise RuntimeError(
                "Neon already contains data. Migration stopped safely: "
                + str(nonempty)
            )

        print("\nStarting migration...")

        # All inserts happen in one transaction.
        with source_engine.connect() as src, destination_engine.begin() as dst:

            for table in tables:
                source_table = Table(
                    table.name, MetaData(), autoload_with=src
                )

                rows = src.execute(
                    select(source_table)
                ).mappings().all()

                if not rows:
                    print(f"Skipped empty table: {table.name}")
                    continue

                destination_columns = set(table.columns.keys())

                prepared_rows = [
                    {
                        key: value
                        for key, value in dict(row).items()
                        if key in destination_columns
                    }
                    for row in rows
                ]

                dst.execute(table.insert(), prepared_rows)

                print(
                    f"Migrated {table.name}: {len(prepared_rows)} rows"
                )

            # Reset PostgreSQL auto-increment sequences after preserving IDs.
            preparer = destination_engine.dialect.identifier_preparer

            for table in tables:
                if "id" not in table.columns:
                    continue

                quoted_table = preparer.quote(table.name)

                dst.execute(
                    text(
                        f"""
                        SELECT setval(
                            pg_get_serial_sequence(
                                :qualified_name, 'id'
                            ),
                            COALESCE(MAX(id), 1),
                            MAX(id) IS NOT NULL
                        )
                        FROM {quoted_table}
                        """
                    ),
                    {
                        "qualified_name": f'public."{table.name}"'
                    }
                )

        print("\nVerifying migration...")

        with destination_engine.connect() as conn:
            for table in tables:
                count = conn.execute(
                    select(func.count()).select_from(table)
                ).scalar_one()

                expected = source_counts[table.name]

                print(
                    f"{table.name}: SQLite={expected}, Neon={count}"
                )

                if count != expected:
                    raise RuntimeError(
                        f"Verification failed for {table.name}"
                    )

        print("\nSUCCESS: All table row counts verified.")
        print("Old SQLite database was not changed.")

except Exception as error:
    print("\nMIGRATION STOPPED:", str(error))
    print("Check the error before attempting anything again.")
    sys.exit(1)

finally:
    source_engine.dispose()
