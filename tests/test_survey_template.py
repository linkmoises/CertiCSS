"""
Unit tests for survey form template rendering
Tests task 8: Update survey form template to handle cedula parameter
"""
import unittest
import sys
import os

# Add parent directory to path to import app
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import Flask, render_template_string
from jinja2 import Template


class TestSurveyTemplate(unittest.TestCase):
    """Test survey template rendering with different states"""
    
    def setUp(self):
        """Set up Flask test app"""
        self.app = Flask(__name__, template_folder='../templates')
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        
        # Read the template file
        with open('templates/encuesta.html', 'r') as f:
            self.template_content = f.read()
    
    def render_template(self, **context):
        """Helper to render template with Flask context"""
        with self.app.test_request_context():
            return render_template_string(self.template_content, **context)
    
    def test_template_renders_with_cedula(self):
        """Test template renders with cedula parameter"""
        context = {
            'evento': {'nombre': 'Test Event'},
            'cedula': '8-123-456',
            'encuesta_disponible': True,
            'already_completed': False,
            'unregistered': False,
            'cedula_required': False
        }
        
        rendered = self.render_template(**context)
        
        # Check hidden cedula field is present
        self.assertIn('name="cedula"', rendered)
        self.assertIn('value="8-123-456"', rendered)
    
    def test_template_shows_completion_message(self):
        """Test template shows completion message when survey already completed"""
        context = {
            'evento': {'nombre': 'Test Event'},
            'cedula': '8-123-456',
            'encuesta_disponible': False,
            'already_completed': True,
            'unregistered': False,
            'cedula_required': False
        }
        
        rendered = self.render_template(**context)
        
        # Check completion message is present
        self.assertIn('Encuesta completada', rendered)
        self.assertIn('Ya ha completado esta encuesta', rendered)
        self.assertIn('Ir a Mis Certificados', rendered)
    
    def test_template_shows_unregistered_error(self):
        """Test template shows error when cedula not registered"""
        context = {
            'evento': {'nombre': 'Test Event'},
            'cedula': '8-999-999',
            'encuesta_disponible': False,
            'already_completed': False,
            'unregistered': True,
            'cedula_required': False
        }
        
        rendered = self.render_template(**context)
        
        # Check unregistered error message is present
        self.assertIn('Cédula no registrada', rendered)
        self.assertIn('no está registrada para este evento', rendered)
    
    def test_template_shows_cedula_required_message(self):
        """Test template shows message when cedula is required"""
        context = {
            'evento': {'nombre': 'Test Event'},
            'encuesta_disponible': False,
            'already_completed': False,
            'unregistered': False,
            'cedula_required': True
        }
        
        rendered = self.render_template(**context)
        
        # Check cedula required message is present
        self.assertIn('Cédula requerida', rendered)
        self.assertIn('Debe proporcionar su cédula', rendered)
    
    def test_template_shows_form_when_available(self):
        """Test template shows survey form when available and valid"""
        context = {
            'evento': {'nombre': 'Test Event'},
            'cedula': '8-123-456',
            'encuesta_disponible': True,
            'already_completed': False,
            'unregistered': False,
            'cedula_required': False
        }
        
        rendered = self.render_template(**context)
        
        # Check form elements are present
        self.assertIn('<form', rendered)
        self.assertIn('name="D1"', rendered)
        self.assertIn('name="E1"', rendered)
        self.assertIn('Enviar Encuesta', rendered)


if __name__ == '__main__':
    unittest.main()
