"""
Unit tests for certificate download route with survey validation

Tests the survey completion requirement enforcement for certificado downloads.
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import unittest
import importlib.util
from unittest.mock import patch, MagicMock
from flask import Flask
from pymongo import MongoClient
from config import config

# Load app.py (root module) as main_app, same as wsgi.py does
_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'app.py'))
_spec = importlib.util.spec_from_file_location("main_app", _SRC)
main_app = importlib.util.module_from_spec(_spec)
sys.modules["main_app"] = main_app
_spec.loader.exec_module(main_app)

flask_app = main_app.app


def _fake_send_file(pdf_file, **kwargs):
    return "FAKE_PDF_RESPONSE"


class TestCertificateDownloadSurvey(unittest.TestCase):
    """Test certificate download with survey validation"""
    
    @classmethod
    def setUpClass(cls):
        """Set up test client and database connection"""
        cls.app = flask_app
        cls.app.config['TESTING'] = True
        cls.client = cls.app.test_client()
        
        # Connect to test database
        cls.mongo_client = MongoClient(config.MONGO_URI)
        cls.db = cls.mongo_client['certi_css']
        cls.collection_participantes = cls.db['participantes']
        cls.collection_eventos = cls.db['eventos']
        cls.collection_encuestas_v2 = cls.db['encuestas_v2']
    
    def setUp(self):
        """Clean up test data before each test"""
        # Remove any existing test data
        self.collection_eventos.delete_many({'codigo': {'$regex': '^TEST_CERT_'}})
        self.collection_participantes.delete_many({'nanoid': {'$regex': '^test_nanoid_'}})
        self.collection_encuestas_v2.delete_many({'codigo_evento': {'$regex': '^TEST_CERT_'}})
    
    def test_certificado_download_requires_survey_v2_event(self):
        """Test that Survey_V2 events require survey completion for certificado download"""
        
        # Create test event with encuesta_v2 and a valid certificate path
        test_evento = {
            'codigo': 'TEST_CERT_V2',
            'nombre': 'Test Event V2',
            'instrumento': 'encuesta_v2',
            'certificado': 'test_certificate.pdf'  # Will be checked before file access
        }
        self.collection_eventos.insert_one(test_evento)
        
        # Create test participant
        test_participante = {
            'nanoid': 'test_nanoid_cert_v2',
            'cedula': '8-888-8888',
            'nombres': 'Test',
            'apellidos': 'User',
            'codigo_evento': 'TEST_CERT_V2',
            'rol': 'participante'
        }
        self.collection_participantes.insert_one(test_participante)
        
        try:
            # Attempt to download certificate without completing survey
            with self.client.session_transaction() as sess:
                sess['_flashes'] = []
            
            response = self.client.get('/certificado/test_nanoid_cert_v2', follow_redirects=False)
            
            # Should redirect to certificate list (survey validation happens before file check)
            self.assertEqual(response.status_code, 302, "Should redirect when survey not completed")
            self.assertIn('/buscar_certificados', response.location, "Should redirect to certificate list")
        finally:
            # Clean up
            self.collection_eventos.delete_one({'codigo': 'TEST_CERT_V2'})
            self.collection_participantes.delete_one({'nanoid': 'test_nanoid_cert_v2'})
    
    def test_certificado_download_allows_with_completed_survey(self):
        """Test that certificado download works when survey is completed"""
        
        # Create test event with encuesta_v2
        test_evento = {
            'codigo': 'TEST_CERT_COMPLETED',
            'nombre': 'Test Event Completed',
            'instrumento': 'encuesta_v2',
            'certificado': 'test_certificate.pdf'
        }
        self.collection_eventos.insert_one(test_evento)
        
        # Create test participant
        test_participante = {
            'nanoid': 'test_nanoid_completed',
            'cedula': '9-999-9999',
            'nombres': 'Test',
            'apellidos': 'Completed',
            'codigo_evento': 'TEST_CERT_COMPLETED',
            'rol': 'participante'
        }
        self.collection_participantes.insert_one(test_participante)
        
        # Record survey completion
        survey_record = {
            'cedula': '9-999-9999',
            'codigo_evento': 'TEST_CERT_COMPLETED',
            'respuestas': {'E1': '5'},
            'fecha': '2024-01-01'
        }
        self.collection_encuestas_v2.insert_one(survey_record)
        
        try:
            # Attempt to download certificate with completed survey
            # Generation is mocked so we only verify the survey validation passes.
            with patch.object(main_app, 'generar_pdf_participante', return_value='/tmp/x.pdf'), \
                 patch.object(main_app, 'send_file', side_effect=_fake_send_file):
                response = self.client.get('/certificado/test_nanoid_completed', follow_redirects=False)
            
            # Should NOT redirect to certificate list (survey check passed)
            self.assertNotEqual(response.status_code, 302, "Should not redirect when survey is completed")
        finally:
            # Clean up
            self.collection_eventos.delete_one({'codigo': 'TEST_CERT_COMPLETED'})
            self.collection_participantes.delete_one({'nanoid': 'test_nanoid_completed'})
            self.collection_encuestas_v2.delete_one({'cedula': '9-999-9999', 'codigo_evento': 'TEST_CERT_COMPLETED'})
    
    def test_certificado_download_legacy_event_no_survey_check(self):
        """Test that legacy events (encuesta_v1) don't require survey completion"""
        
        # Create test event with encuesta_v1
        test_evento = {
            'codigo': 'TEST_CERT_LEGACY',
            'nombre': 'Test Legacy Event',
            'instrumento': 'encuesta_v1',
            'certificado': 'test_certificate.pdf'
        }
        self.collection_eventos.insert_one(test_evento)
        
        # Create test participant
        test_participante = {
            'nanoid': 'test_nanoid_legacy',
            'cedula': '7-777-7777',
            'nombres': 'Test',
            'apellidos': 'Legacy',
            'codigo_evento': 'TEST_CERT_LEGACY',
            'rol': 'participante'
        }
        self.collection_participantes.insert_one(test_participante)
        
        try:
            # Attempt to download certificate without survey (should work for legacy events)
            with patch.object(main_app, 'generar_pdf_participante', return_value='/tmp/x.pdf'), \
                 patch.object(main_app, 'send_file', side_effect=_fake_send_file):
                response = self.client.get('/certificado/test_nanoid_legacy', follow_redirects=False)
            
            # Should NOT redirect to certificate list (survey check should be skipped)
            self.assertNotEqual(response.status_code, 302, "Should not redirect for legacy events")
        finally:
            # Clean up
            self.collection_eventos.delete_one({'codigo': 'TEST_CERT_LEGACY'})
            self.collection_participantes.delete_one({'nanoid': 'test_nanoid_legacy'})
    
    def test_certificado_download_no_instrumento_field(self):
        """Test that events without instrumento field don't require survey completion"""
        
        # Create test event without instrumento field
        test_evento = {
            'codigo': 'TEST_CERT_NO_INSTR',
            'nombre': 'Test Event No Instrumento',
            'certificado': 'test_certificate.pdf'
        }
        self.collection_eventos.insert_one(test_evento)
        
        # Create test participant
        test_participante = {
            'nanoid': 'test_nanoid_no_instr',
            'cedula': '6-666-6666',
            'nombres': 'Test',
            'apellidos': 'NoInstrumento',
            'codigo_evento': 'TEST_CERT_NO_INSTR',
            'rol': 'participante'
        }
        self.collection_participantes.insert_one(test_participante)
        
        try:
            # Attempt to download certificate without survey (should work)
            with patch.object(main_app, 'generar_pdf_participante', return_value='/tmp/x.pdf'), \
                 patch.object(main_app, 'send_file', side_effect=_fake_send_file):
                response = self.client.get('/certificado/test_nanoid_no_instr', follow_redirects=False)
            
            # Should NOT redirect to certificate list
            self.assertNotEqual(response.status_code, 302, "Should not redirect for events without instrumento")
        finally:
            # Clean up
            self.collection_eventos.delete_one({'codigo': 'TEST_CERT_NO_INSTR'})
            self.collection_participantes.delete_one({'nanoid': 'test_nanoid_no_instr'})


if __name__ == '__main__':
    print("Running certificate download survey validation tests...\n")
    unittest.main(verbosity=2)
