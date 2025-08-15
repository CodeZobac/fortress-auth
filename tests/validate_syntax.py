#!/usr/bin/env python3
"""
Simple syntax validation for password reset service.
"""

import ast
import sys

def validate_python_file(filepath):
    """Validate Python file syntax."""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            source = f.read()
        
        # Parse the AST to check for syntax errors
        ast.parse(source)
        print(f"✓ {filepath} - Syntax is valid")
        return True
        
    except SyntaxError as e:
        print(f"❌ {filepath} - Syntax error: {e}")
        print(f"   Line {e.lineno}: {e.text}")
        return False
    except Exception as e:
        print(f"❌ {filepath} - Error: {e}")
        return False

def main():
    """Validate all relevant files."""
    files_to_check = [
        'app/services/password_reset_service.py',
        'app/models/requests.py',
        'app/models/responses.py',
        'main.py'
    ]
    
    all_valid = True
    
    for filepath in files_to_check:
        if not validate_python_file(filepath):
            all_valid = False
    
    if all_valid:
        print("\n✅ All files have valid syntax!")
    else:
        print("\n❌ Some files have syntax errors!")
    
    return all_valid

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)