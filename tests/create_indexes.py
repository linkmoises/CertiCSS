"""
Script to create database indexes for survey completion tracking

This script imports the app module which triggers index creation
at application startup.
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

print("Importing app module to trigger index creation...")
print("=" * 60)

try:
    # Import app which will trigger index creation
    import app
    print("\n✅ App module imported successfully!")
    print("Indexes should have been created during app initialization.")
    
except Exception as e:
    print(f"\n❌ Error importing app: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print("\nNow running index verification test...")
print("=" * 60)

# Now run the index verification test
from tests.test_indexes import test_encuestas_v2_indexes

try:
    success = test_encuestas_v2_indexes()
    sys.exit(0 if success else 1)
except Exception as e:
    print(f"\n❌ Error during index verification: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
