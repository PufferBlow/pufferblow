#!/usr/bin/env python3
"""
Storage migration script for Pufferblow.

Supports:
- local -> local / s3
- s3 -> local / s3
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

# Add the project root to Python path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pufferblow.api.storage.migrator import StorageMigrator
from pufferblow.core.bootstrap import APIInitializer


async def main() -> None:
    """Main migration function."""
    import argparse

    parser = argparse.ArgumentParser(description="Migrate Pufferblow storage backend")
    parser.add_argument(
        "--source-provider",
        required=True,
        choices=["local", "s3"],
        help="Source storage provider",
    )
    parser.add_argument(
        "--target-provider",
        required=True,
        choices=["local", "s3"],
        help="Target storage provider",
    )
    parser.add_argument("--source-path", help="Source storage path (for local)")
    parser.add_argument("--target-path", help="Target storage path (for local)")
    parser.add_argument("--source-bucket", help="Source S3 bucket name")
    parser.add_argument("--target-bucket", help="Target S3 bucket name")
    parser.add_argument("--source-region", default="us-east-1", help="Source S3 region")
    parser.add_argument("--target-region", default="us-east-1", help="Target S3 region")
    parser.add_argument(
        "--batch-size", type=int, default=10, help="Batch size for migration"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Analyze without migrating"
    )
    parser.add_argument("--config", help="Path to config file")

    args = parser.parse_args()

    if args.config:
        os.environ["PUFFERBLOW_CONFIG"] = args.config

    api_init = APIInitializer()
    api_init.load_objects()

    source_config = {
        "provider": args.source_provider,
        "storage_path": args.source_path or api_init.config.STORAGE_PATH,
        "base_url": api_init.config.STORAGE_BASE_URL,
        "allocated_space_gb": api_init.config.STORAGE_ALLOCATED_GB,
        "api_host": api_init.config.API_HOST,
        "api_port": api_init.config.API_PORT,
        "bucket_name": args.source_bucket or api_init.config.S3_BUCKET_NAME,
        "region": args.source_region or api_init.config.S3_REGION,
        "access_key": api_init.config.S3_ACCESS_KEY,
        "secret_key": api_init.config.S3_SECRET_KEY,
        "endpoint_url": api_init.config.S3_ENDPOINT_URL,
    }

    target_config = {
        "provider": args.target_provider,
        "storage_path": args.target_path or api_init.config.STORAGE_PATH,
        "base_url": api_init.config.STORAGE_BASE_URL,
        "allocated_space_gb": api_init.config.STORAGE_ALLOCATED_GB,
        "api_host": api_init.config.API_HOST,
        "api_port": api_init.config.API_PORT,
        "bucket_name": args.target_bucket or api_init.config.S3_BUCKET_NAME,
        "region": args.target_region or api_init.config.S3_REGION,
        "access_key": api_init.config.S3_ACCESS_KEY,
        "secret_key": api_init.config.S3_SECRET_KEY,
        "endpoint_url": api_init.config.S3_ENDPOINT_URL,
    }

    migrator = StorageMigrator(
        source_config=source_config,
        target_config=target_config,
        database_handler=api_init.database_handler,
    )

    stats = await migrator.migrate_all_files(
        batch_size=args.batch_size,
        dry_run=args.dry_run,
    )

    print("\nMigration completed!")
    print(f"Total files: {stats['total_files']}")
    print(f"Migrated: {stats['migrated_files']}")
    print(f"Failed: {stats['failed_files']}")
    print(f"Skipped: {stats['skipped_files']}")
    print(f"Total size: {stats['total_size'] / (1024**3):.2f} GB")
    print(f"Migrated size: {stats['migrated_size'] / (1024**3):.2f} GB")


if __name__ == "__main__":
    asyncio.run(main())
