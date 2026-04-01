import os
from pathlib import Path

def create_project_structure():
    # Define the root directory
    root = Path("port_scanner_pro")

    # Define all files to be created (folders are inferred from these paths)
    files = [
        "core/__init__.py",
        "core/logger.py",
        "core/exceptions.py",
        "scanner/__init__.py",
        "scanner/port_scanner.py",
        "scanner/models.py",
        "utils/__init__.py",
        "utils/validators.py",
        "utils/formatters.py",
        "reports/__init__.py",
        "reports/generator.py",
        "config/__init__.py",
        "config/settings.py",
        "cli.py",
        "requirements.txt",
        "main.py",
        "README.md",
    ]

    print(f"--- Building Project: {root} ---")

    for file_path in files:
        # Combine root with the relative file path
        full_path = root / file_path
        
        # Create the parent directories if they don't exist
        full_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Create the empty file
        full_path.touch(exist_ok=True)
        print(f"Created: {full_path}")

    print("\nProject structure created successfully!")

if __name__ == "__main__":
    create_project_structure()