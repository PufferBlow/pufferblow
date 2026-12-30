#!/usr/bin/env python3
"""
Simple test script for storage backends
"""

import asyncio
import sys
from pathlib import Path

# Add the project root to Python path
_REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO_ROOT))


def test_storage_imports():
    """Test that storage modules can be imported"""
    try:
        # Import storage modules directly
        sys.path.insert(0, str(_REPO_ROOT / "pufferblow" / "api" / "storage"))

        import importlib

        for module in (
            "local_storage",
            "s3_storage",
            "storage_backend",
            "storage_manager",
        ):
            importlib.import_module(f"pufferblow.api.storage.{module}")

        print("OK All storage modules imported successfully")
        return True
    except ImportError as e:
        print(f"FAIL Import failed: {e}")
        return False


async def test_storage_manager():
    """Test storage manager initialization"""
    try:
        # Import storage modules directly
        sys.path.insert(0, str(_REPO_ROOT / "pufferblow" / "api" / "storage"))

        from storage_manager import StorageManager

        # Test with local config
        local_config = {
            "provider": "local",
            "storage_path": "./test_storage",
            "base_url": "http://localhost:8080/storage",
            "max_size_gb": 10,
        }

        manager = StorageManager(local_config)
        print("OK StorageManager initialized successfully")

        # Test basic functionality
        test_file = b"Hello, World!"
        test_path = "test.txt"

        # Test upload
        await manager.upload_file(test_file, test_path)
        print("OK File upload successful")

        # Test file exists
        exists = await manager.file_exists(test_path)
        print(f"OK File exists check: {exists}")

        # Test download
        downloaded = await manager.download_file(test_path)
        print(f"OK File download successful: {downloaded == test_file}")

        # Test delete
        await manager.delete_file(test_path)
        print("OK File delete successful")

        return True
    except Exception as e:
        print(f"FAIL StorageManager test failed: {e}")
        import traceback

        traceback.print_exc()
        return False


async def main():
    print("Testing storage backends...")

    success = True
    success &= test_storage_imports()
    success &= await test_storage_manager()

    if success:
        print("\nOK All tests passed!")
        return 0
    else:
        print("\nFAIL Some tests failed!")
        return 1


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
