"""
Test for the updated survey route with cedula parameter handling

Tests the survey completion logic to ensure:
- Cedula parameter is required
- Unregistered participants are rejected
- Duplicate submissions are prevented
- Survey completion is recorded with cedula

Note: These are logic tests that verify the core functionality.
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.survey_checker import (
    has_completed_survey_v2,
    record_survey_completion,
    is_participant_registered
)
from pymongo import MongoClient
from config import config
from datetime import datetime, timedelta


def setup_test_data():
    """Setup test data in MongoDB"""
    client = MongoClient(config.MONGO_URI)
    db = client['certi_css']
    
    # Clean up any existing test data
    db['encuestas_v2'].delete_many({'codigo_evento': 'TEST_ROUTE_001'})
    db['participantes'].delete_many({'codigo_evento': 'TEST_ROUTE_001'})
    db['eventos'].delete_many({'codigo': 'TEST_ROUTE_001'})
    
    # Insert test event with encuesta_v2
    db['eventos'].insert_one({
        'codigo': 'TEST_ROUTE_001',
        'nombre': 'Test Route Event',
        'instrumento': 'encuesta_v2',
        'fecha_inicio': datetime.now() - timedelta(days=1),
        'fecha_fin': datetime.now() + timedelta(days=1)
    })
    
    # Insert test participant
    db['participantes'].insert_one({
        'cedula': '7-777-7777',
        'codigo_evento': 'TEST_ROUTE_001',
        'nombres': 'Route',
        'apellidos': 'Test',
        'rol': 'participante'
    })
    
    print("✓ Test data setup complete")
    return client, db


def cleanup_test_data(client, db):
    """Clean up test data from MongoDB"""
    db['encuestas_v2'].delete_many({'codigo_evento': 'TEST_ROUTE_001'})
    db['participantes'].delete_many({'codigo_evento': 'TEST_ROUTE_001'})
    db['eventos'].delete_many({'codigo': 'TEST_ROUTE_001'})
    client.close()
    print("✓ Test data cleanup complete")


def test_cedula_validation_logic():
    """Test that cedula validation logic works correctly"""
    client, db = setup_test_data()
    
    try:
        # Test registered participant
        is_registered = is_participant_registered('7-777-7777', 'TEST_ROUTE_001')
        assert is_registered == True, "Registered participant should be found"
        
        # Test unregistered participant
        is_registered = is_participant_registered('9-999-9999', 'TEST_ROUTE_001')
        assert is_registered == False, "Unregistered participant should not be found"
        
        print("✓ Cedula validation logic test passed")
        
    finally:
        cleanup_test_data(client, db)


def test_survey_completion_check_logic():
    """Test that survey completion check logic works correctly"""
    client, db = setup_test_data()
    
    try:
        cedula = '7-777-7777'
        codigo_evento = 'TEST_ROUTE_001'
        
        # Initially not completed
        is_completed = has_completed_survey_v2(cedula, codigo_evento)
        assert is_completed == False, "Survey should not be completed initially"
        
        # Record completion
        respuestas = {'D1': 'Masculino', 'E1': '5'}
        success = record_survey_completion(cedula, codigo_evento, respuestas)
        assert success == True, "Survey completion should be recorded"
        
        # Now should be completed
        is_completed = has_completed_survey_v2(cedula, codigo_evento)
        assert is_completed == True, "Survey should be completed after recording"
        
        print("✓ Survey completion check logic test passed")
        
    finally:
        cleanup_test_data(client, db)


def test_duplicate_submission_prevention_logic():
    """Test that duplicate submission prevention logic works correctly"""
    client, db = setup_test_data()
    
    try:
        cedula = '7-777-7777'
        codigo_evento = 'TEST_ROUTE_001'
        respuestas = {'D1': 'Masculino', 'E1': '5'}
        
        # First submission should succeed
        success = record_survey_completion(cedula, codigo_evento, respuestas)
        assert success == True, "First submission should succeed"
        
        # Second submission should fail
        success = record_survey_completion(cedula, codigo_evento, respuestas)
        assert success == False, "Duplicate submission should be rejected"
        
        print("✓ Duplicate submission prevention logic test passed")
        
    finally:
        cleanup_test_data(client, db)


def test_survey_record_includes_cedula():
    """Test that survey completion records include cedula"""
    client, db = setup_test_data()
    
    try:
        cedula = '7-777-7777'
        codigo_evento = 'TEST_ROUTE_001'
        respuestas = {'D1': 'Masculino', 'E1': '5'}
        
        # Record survey completion
        success = record_survey_completion(cedula, codigo_evento, respuestas)
        assert success == True, "Survey completion should be recorded"
        
        # Verify record in database includes cedula
        record = db['encuestas_v2'].find_one({
            'cedula': cedula,
            'codigo_evento': codigo_evento
        })
        
        assert record is not None, "Survey record should exist"
        assert record['cedula'] == cedula, "Record should include cedula"
        assert record['codigo_evento'] == codigo_evento, "Record should include codigo_evento"
        assert record['respuestas'] == respuestas, "Record should include respuestas"
        assert 'fecha' in record, "Record should include fecha"
        
        print("✓ Survey record includes cedula test passed")
        
    finally:
        cleanup_test_data(client, db)


if __name__ == '__main__':
    print("Running survey route logic tests...\n")
    print("Note: These tests require a running MongoDB instance\n")
    
    try:
        test_cedula_validation_logic()
        test_survey_completion_check_logic()
        test_duplicate_submission_prevention_logic()
        test_survey_record_includes_cedula()
        
        print("\n✅ All survey route logic tests passed successfully!")
        
    except Exception as e:
        print(f"\n❌ Survey route logic test failed: {e}")
        import traceback
        traceback.print_exc()
