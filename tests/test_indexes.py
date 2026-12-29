"""
Test script to verify database indexes are created correctly

This script tests that the indexes for survey completion tracking
are created properly in the collection_encuestas_v2 collection.
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from pymongo import MongoClient
from config import config

def test_encuestas_v2_indexes():
    """Test that all required indexes exist on collection_encuestas_v2"""
    
    print("Connecting to MongoDB...")
    client = MongoClient(config.MONGO_URI)
    db = client['certi_css']
    collection_encuestas_v2 = db['encuestas_v2']
    
    print("Fetching indexes from collection_encuestas_v2...")
    indexes = collection_encuestas_v2.index_information()
    
    print(f"\nFound {len(indexes)} indexes:")
    for index_name, index_info in indexes.items():
        print(f"  - {index_name}: {index_info}")
    
    # Check for required indexes
    required_indexes = {
        'cedula_evento_unique': {
            'keys': [('cedula', 1), ('codigo_evento', 1)],
            'unique': True
        },
        'codigo_evento_idx': {
            'keys': [('codigo_evento', 1)],
            'unique': False
        },
        'cedula_idx': {
            'keys': [('cedula', 1)],
            'unique': False
        }
    }
    
    print("\nVerifying required indexes...")
    all_passed = True
    
    for index_name, expected in required_indexes.items():
        if index_name in indexes:
            index_info = indexes[index_name]
            
            # Check keys
            actual_keys = index_info.get('key', [])
            expected_keys = expected['keys']
            
            if actual_keys == expected_keys:
                print(f"  ✓ {index_name}: Keys match {expected_keys}")
            else:
                print(f"  ✗ {index_name}: Keys mismatch. Expected {expected_keys}, got {actual_keys}")
                all_passed = False
            
            # Check uniqueness
            is_unique = index_info.get('unique', False)
            if is_unique == expected['unique']:
                print(f"    Unique: {is_unique} ✓")
            else:
                print(f"    Unique: Expected {expected['unique']}, got {is_unique} ✗")
                all_passed = False
        else:
            print(f"  ✗ {index_name}: Index not found!")
            all_passed = False
    
    client.close()
    
    if all_passed:
        print("\n✅ All required indexes are present and correct!")
        return True
    else:
        print("\n❌ Some indexes are missing or incorrect!")
        return False


if __name__ == '__main__':
    print("Testing database indexes for survey completion tracking\n")
    print("=" * 60)
    
    try:
        success = test_encuestas_v2_indexes()
        sys.exit(0 if success else 1)
    except Exception as e:
        print(f"\n❌ Error during testing: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
