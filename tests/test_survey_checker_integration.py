"""
Integration tests for survey_checker module

Tests the survey completion tracking functionality with MongoDB integration.
These tests require a running MongoDB instance.
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.survey_checker import (
    has_completed_survey_v2,
    record_survey_completion,
    is_participant_registered,
    requires_survey_completion
)
from pymongo import MongoClient
from config import config
from datetime import datetime


def setup_test_data():
    """Setup test data in MongoDB"""
    client = MongoClient(config.MONGO_URI)
    db = client['certi_css']
    
    # Clean up any existing test data
    db['encuestas_v2'].delete_many({'codigo_evento': 'TEST_EVENT_001'})
    db['participantes'].delete_many({'codigo_evento': 'TEST_EVENT_001'})
    db['eventos'].delete_many({'codigo': 'TEST_EVENT_001'})
    
    # Insert test event
    db['eventos'].insert_one({
        'codigo': 'TEST_EVENT_001',
        'nombre': 'Test Event',
        'instrumento': 'encuesta_v2',
        'fecha_inicio': datetime.now()
    })
    
    # Insert test participant
    db['participantes'].insert_one({
        'cedula': '8-888-8888',
        'codigo_evento': 'TEST_EVENT_001',
        'nombres': 'Test',
        'apellidos': 'User',
        'rol': 'participante'
    })
    
    print("✓ Test data setup complete")
    return client, db


def cleanup_test_data(client, db):
    """Clean up test data from MongoDB"""
    db['encuestas_v2'].delete_many({'codigo_evento': 'TEST_EVENT_001'})
    db['participantes'].delete_many({'codigo_evento': 'TEST_EVENT_001'})
    db['eventos'].delete_many({'codigo': 'TEST_EVENT_001'})
    client.close()
    print("✓ Test data cleanup complete")


def test_is_participant_registered_integration():
    """Test participant registration check with real database"""
    client, db = setup_test_data()
    
    try:
        # Test registered participant
        result = is_participant_registered('8-888-8888', 'TEST_EVENT_001')
        assert result == True, "Should find registered participant"
        
        # Test unregistered participant
        result = is_participant_registered('9-999-9999', 'TEST_EVENT_001')
        assert result == False, "Should not find unregistered participant"
        
        print("✓ is_participant_registered integration test passed")
        
    finally:
        cleanup_test_data(client, db)


def test_survey_completion_workflow():
    """Test complete survey completion workflow"""
    client, db = setup_test_data()
    
    try:
        cedula = '8-888-8888'
        codigo_evento = 'TEST_EVENT_001'
        
        # Initially, survey should not be completed
        result = has_completed_survey_v2(cedula, codigo_evento)
        assert result == False, "Survey should not be completed initially"
        
        # Record survey completion
        respuestas = {
            'D1': 'Masculino',
            'D2': '31-40',
            'E1': '5',
            'E2': '5'
        }
        
        success = record_survey_completion(cedula, codigo_evento, respuestas)
        assert success == True, "Survey completion should be recorded successfully"
        
        # Now survey should be completed
        result = has_completed_survey_v2(cedula, codigo_evento)
        assert result == True, "Survey should be completed after recording"
        
        # Attempt duplicate submission
        success = record_survey_completion(cedula, codigo_evento, respuestas)
        assert success == False, "Duplicate survey submission should be rejected"
        
        print("✓ Survey completion workflow test passed")
        
    finally:
        cleanup_test_data(client, db)


def test_requires_survey_completion_with_db():
    """Test requires_survey_completion with real event from database"""
    client, db = setup_test_data()
    
    try:
        # Get test event from database
        evento = db['eventos'].find_one({'codigo': 'TEST_EVENT_001'})
        
        # Should require survey completion
        result = requires_survey_completion(evento)
        assert result == True, "Test event should require survey completion"
        
        print("✓ requires_survey_completion database test passed")
        
    finally:
        cleanup_test_data(client, db)


if __name__ == '__main__':
    print("Running survey_checker integration tests...\n")
    print("Note: These tests require a running MongoDB instance\n")
    
    try:
        test_is_participant_registered_integration()
        test_survey_completion_workflow()
        test_requires_survey_completion_with_db()
        
        print("\n✅ All integration tests passed successfully!")
        
    except Exception as e:
        print(f"\n❌ Integration test failed: {e}")
        import traceback
        traceback.print_exc()
