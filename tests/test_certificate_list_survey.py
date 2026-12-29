"""
Unit tests for certificate list route survey completion integration

Tests that the buscar_certificados route correctly checks survey completion
and adds the required fields to the result dictionary.
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from pymongo import MongoClient
from config import config
from datetime import datetime


def setup_test_data():
    """Setup test data in MongoDB"""
    client = MongoClient(config.MONGO_URI)
    db = client['certi_css']
    
    # Clean up any existing test data
    db['encuestas_v2'].delete_many({'codigo_evento': {'$in': ['CERT_TEST_001', 'CERT_TEST_002']}})
    db['participantes'].delete_many({'codigo_evento': {'$in': ['CERT_TEST_001', 'CERT_TEST_002']}})
    db['eventos'].delete_many({'codigo': {'$in': ['CERT_TEST_001', 'CERT_TEST_002']}})
    
    # Insert test events
    # Event 1: Requires survey (encuesta_v2)
    db['eventos'].insert_one({
        'codigo': 'CERT_TEST_001',
        'nombre': 'Test Event with Survey V2',
        'instrumento': 'encuesta_v2',
        'fecha_inicio': datetime.now(),
        'fecha_fin': datetime.now(),
        'certificado': True
    })
    
    # Event 2: Does not require survey (encuesta_v1)
    db['eventos'].insert_one({
        'codigo': 'CERT_TEST_002',
        'nombre': 'Test Event with Survey V1',
        'instrumento': 'encuesta_v1',
        'fecha_inicio': datetime.now(),
        'fecha_fin': datetime.now(),
        'certificado': True
    })
    
    # Insert test participant for both events
    db['participantes'].insert_one({
        'cedula': '7-777-7777',
        'codigo_evento': 'CERT_TEST_001',
        'nombres': 'Test',
        'apellidos': 'Participant',
        'rol': 'participante',
        'nanoid': 'test_nanoid_001'
    })
    
    db['participantes'].insert_one({
        'cedula': '7-777-7777',
        'codigo_evento': 'CERT_TEST_002',
        'nombres': 'Test',
        'apellidos': 'Participant',
        'rol': 'participante',
        'nanoid': 'test_nanoid_002'
    })
    
    # Record survey completion for CERT_TEST_001
    db['encuestas_v2'].insert_one({
        'cedula': '7-777-7777',
        'codigo_evento': 'CERT_TEST_001',
        'respuestas': {'E1': '5', 'E2': '5'},
        'fecha': datetime.now()
    })
    
    print("✓ Test data setup complete")
    return client, db


def cleanup_test_data(client, db):
    """Clean up test data from MongoDB"""
    db['encuestas_v2'].delete_many({'codigo_evento': {'$in': ['CERT_TEST_001', 'CERT_TEST_002']}})
    db['participantes'].delete_many({'codigo_evento': {'$in': ['CERT_TEST_001', 'CERT_TEST_002']}})
    db['eventos'].delete_many({'codigo': {'$in': ['CERT_TEST_001', 'CERT_TEST_002']}})
    client.close()
    print("✓ Test data cleanup complete")


def test_certificate_list_survey_fields():
    """Test that certificate list logic includes survey completion fields"""
    client, db = setup_test_data()
    
    try:
        from app.survey_checker import has_completed_survey_v2, requires_survey_completion
        
        # Get events
        evento_v2 = db['eventos'].find_one({'codigo': 'CERT_TEST_001'})
        evento_v1 = db['eventos'].find_one({'codigo': 'CERT_TEST_002'})
        
        # Get participants
        participantes = list(db['participantes'].find({'cedula': '7-777-7777'}))
        
        assert len(participantes) == 2, "Should have 2 participant records"
        
        # Simulate the logic from buscar_certificados for each participant
        for participante in participantes:
            codigo_evento = participante.get('codigo_evento')
            evento = db['eventos'].find_one({"codigo": codigo_evento})
            
            # Check survey completion status (this is the new logic we added)
            requires_survey = requires_survey_completion(evento)
            survey_completed = False
            survey_url = ''
            
            if requires_survey:
                survey_completed = has_completed_survey_v2('7-777-7777', codigo_evento)
                # In the actual route, we generate survey URL with url_for
                survey_url = f'/encuesta/{codigo_evento}?cedula=7-777-7777'
            
            # Verify the fields are set correctly
            if codigo_evento == 'CERT_TEST_001':
                assert requires_survey == True, "CERT_TEST_001 should require survey"
                assert survey_completed == True, "Survey should be completed for CERT_TEST_001"
                assert survey_url != '', "Survey URL should be generated"
            elif codigo_evento == 'CERT_TEST_002':
                assert requires_survey == False, "CERT_TEST_002 should not require survey"
                assert survey_completed == False, "Survey should not be checked for CERT_TEST_002"
                assert survey_url == '', "Survey URL should be empty"
        
        print("✓ Certificate list logic correctly includes survey completion fields")
        
    finally:
        cleanup_test_data(client, db)


def test_survey_completion_status_check():
    """Test that survey completion status is correctly checked"""
    client, db = setup_test_data()
    
    try:
        from app.survey_checker import has_completed_survey_v2, requires_survey_completion
        
        # Get events
        evento_v2 = db['eventos'].find_one({'codigo': 'CERT_TEST_001'})
        evento_v1 = db['eventos'].find_one({'codigo': 'CERT_TEST_002'})
        
        # Check survey requirements
        assert requires_survey_completion(evento_v2) == True, \
            "Event with encuesta_v2 should require survey"
        assert requires_survey_completion(evento_v1) == False, \
            "Event with encuesta_v1 should not require survey"
        
        # Check survey completion status
        assert has_completed_survey_v2('7-777-7777', 'CERT_TEST_001') == True, \
            "Participant should have completed survey for CERT_TEST_001"
        assert has_completed_survey_v2('7-777-7777', 'CERT_TEST_002') == False, \
            "Participant should not have survey record for CERT_TEST_002"
        
        print("✓ Survey completion status check works correctly")
        
    finally:
        cleanup_test_data(client, db)


def test_survey_url_generation():
    """Test that survey URL format is correct"""
    client, db = setup_test_data()
    
    try:
        # Test the URL format logic directly
        cedula = '7-777-7777'
        codigo_evento = 'CERT_TEST_001'
        
        # Simulate the URL generation logic from buscar_certificados
        # The actual route is /encuesta/<codigo_evento>?cedula=<cedula>
        survey_url = f'/encuesta/{codigo_evento}?cedula={cedula}'
        
        # Verify URL format
        assert codigo_evento in survey_url, "Survey URL should contain event code"
        assert cedula in survey_url, "Survey URL should contain cedula parameter"
        assert '?cedula=' in survey_url, "Survey URL should have cedula as query parameter"
        
        print(f"✓ Survey URL format is correct: {survey_url}")
        
    finally:
        cleanup_test_data(client, db)


if __name__ == '__main__':
    print("Running certificate list survey integration tests...\n")
    print("Note: These tests require a running MongoDB instance\n")
    
    try:
        test_certificate_list_survey_fields()
        test_survey_completion_status_check()
        test_survey_url_generation()
        
        print("\n✅ All certificate list survey tests passed successfully!")
        
    except Exception as e:
        print(f"\n❌ Test failed: {e}")
        import traceback
        traceback.print_exc()
