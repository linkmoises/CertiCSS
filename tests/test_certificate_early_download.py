"""
Tests for early certificate download by authorized staff.

Verifies that logged-in users with edit permission over an event (administrador,
denadoi, autor o coorganizador) can download certificates before the event ends,
while anonymous users and non-authorized logged-in users remain blocked and
participants still need to pass the exam / complete the survey after the event.
"""

import sys
import os
import importlib.util

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import unittest
from unittest.mock import patch
from bson.objectid import ObjectId
from datetime import datetime, timedelta

# Load app.py (root module) as main_app, same as wsgi.py does
_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'app.py'))
_spec = importlib.util.spec_from_file_location("main_app", _SRC)
main_app = importlib.util.module_from_spec(_spec)
sys.modules["main_app"] = main_app
_spec.loader.exec_module(main_app)


def fake_send_file(pdf_file, **kwargs):
    return "FAKE_PDF_RESPONSE"


class TestCertificateEarlyDownload(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = main_app.app
        cls.app.config['TESTING'] = True
        cls.client = cls.app.test_client()
        cls.col_u = main_app.collection_usuarios
        cls.col_e = main_app.collection_eventos
        cls.col_p = main_app.collection_participantes
        cls.col_enc = main_app.collection_encuestas_v2
        cls.col_eva = main_app.collection_eva
        cls.col_ex = main_app.collection_exam_results

    def setUp(self):
        self.col_u.delete_many({'email': {'$regex': '^test_early_'}})
        self.col_e.delete_many({'codigo': {'$regex': '^TEST_EARLY_'}})
        self.col_p.delete_many({'nanoid': {'$regex': '^test_early_'}})
        self.col_enc.delete_many({'codigo_evento': {'$regex': '^TEST_EARLY_'}})
        self.col_eva.delete_many({'codigo_evento': {'$regex': '^TEST_EARLY_'}})
        self.col_ex.delete_many({'codigo_evento': {'$regex': '^TEST_EARLY_'}})

    def _insert_user(self, email, rol, cedula):
        user_id = ObjectId()
        self.col_u.insert_one({
            '_id': user_id, 'email': email, 'password': 'x',
            'rol': rol, 'nombres': 'Nombre', 'apellidos': 'Apellido',
            'cedula': cedula
        })
        return user_id

    def _insert_future_event(self, codigo, autor_id=None):
        futuro = (datetime.now() + timedelta(days=30)).strftime('%Y-%m-%d %H:%M:%S')
        evento = {
            'codigo': codigo, 'nombre': 'Evento Early',
            'instrumento': 'encuesta_v2', 'lms_activo': True,
            'certificado': 'fake.pdf',
            'fecha_inicio': futuro, 'fecha_fin': futuro,
            'region': 'panama'
        }
        if autor_id:
            evento['autor'] = str(autor_id)
        self.col_e.insert_one(evento)

    def test_anonymous_blocked_before_event_end(self):
        self._insert_future_event('TEST_EARLY_1')
        self.col_p.insert_one({
            'nanoid': 'test_early_1', 'cedula': '3-333-3333',
            'nombres': 'Part', 'apellidos': 'Uno',
            'codigo_evento': 'TEST_EARLY_1', 'rol': 'participante'
        })
        with patch.object(main_app, 'generar_pdf_participante', return_value='/tmp/x.pdf'), \
             patch.object(main_app, 'send_file', side_effect=fake_send_file):
            response = self.client.get('/certificado/test_early_1', follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn('/buscar_certificados', response.location)

    def test_regular_logged_user_blocked_before_event_end(self):
        autor_id = self._insert_user('test_early_autor@x.com', 'denadoi', '1-111-1111')
        self._insert_future_event('TEST_EARLY_2', autor_id=autor_id)
        self.col_p.insert_one({
            'nanoid': 'test_early_2', 'cedula': '3-333-3333',
            'nombres': 'Part', 'apellidos': 'Dos',
            'codigo_evento': 'TEST_EARLY_2', 'rol': 'participante'
        })
        user_id = self._insert_user('test_early_user@x.com', 'participante', '2-222-2222')
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user_id)
        with patch.object(main_app, 'generar_pdf_participante', return_value='/tmp/x.pdf'), \
             patch.object(main_app, 'send_file', side_effect=fake_send_file):
            response = self.client.get('/certificado/test_early_2', follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn('/buscar_certificados', response.location)

    def test_admin_downloads_before_event_end_bypassing_survey_and_exam(self):
        admin_id = self._insert_user('test_early_admin@x.com', 'administrador', '1-111-1111')
        self._insert_future_event('TEST_EARLY_3', autor_id=admin_id)
        self.col_p.insert_one({
            'nanoid': 'test_early_3', 'cedula': '3-333-3333',
            'nombres': 'Part', 'apellidos': 'Tres',
            'codigo_evento': 'TEST_EARLY_3', 'rol': 'participante'
        })
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(admin_id)
        with patch.object(main_app, 'generar_pdf_participante', return_value='/tmp/x.pdf'), \
             patch.object(main_app, 'send_file', side_effect=fake_send_file):
            response = self.client.get('/certificado/test_early_3', follow_redirects=False)
        self.assertEqual(response.status_code, 200)

    def test_event_author_downloads_before_event_end(self):
        autor_id = self._insert_user('test_early_autor2@x.com', 'denadoi', '1-111-1111')
        self._insert_future_event('TEST_EARLY_4', autor_id=autor_id)
        self.col_p.insert_one({
            'nanoid': 'test_early_4', 'cedula': '3-333-3333',
            'nombres': 'Part', 'apellidos': 'Cuatro',
            'codigo_evento': 'TEST_EARLY_4', 'rol': 'participante'
        })
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(autor_id)
        with patch.object(main_app, 'generar_pdf_participante', return_value='/tmp/x.pdf'), \
             patch.object(main_app, 'send_file', side_effect=fake_send_file):
            response = self.client.get('/certificado/test_early_4', follow_redirects=False)
        self.assertEqual(response.status_code, 200)

    def test_participant_still_blocked_after_event_end_without_survey_or_exam(self):
        pasado = (datetime.now() - timedelta(days=5)).strftime('%Y-%m-%d %H:%M:%S')
        self.col_e.insert_one({
            'codigo': 'TEST_EARLY_5', 'nombre': 'Evento Early',
            'instrumento': 'encuesta_v2', 'lms_activo': True,
            'certificado': 'fake.pdf',
            'fecha_inicio': pasado, 'fecha_fin': pasado, 'region': 'panama'
        })
        self.col_p.insert_one({
            'nanoid': 'test_early_5', 'cedula': '3-333-3333',
            'nombres': 'Part', 'apellidos': 'Cinco',
            'codigo_evento': 'TEST_EARLY_5', 'rol': 'participante'
        })
        with patch.object(main_app, 'generar_pdf_participante', return_value='/tmp/x.pdf'), \
             patch.object(main_app, 'send_file', side_effect=fake_send_file):
            response = self.client.get('/certificado/test_early_5', follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn('/buscar_certificados', response.location)

    def test_participant_allowed_after_event_end_with_survey_and_exam(self):
        pasado = (datetime.now() - timedelta(days=5)).strftime('%Y-%m-%d %H:%M:%S')
        self.col_e.insert_one({
            'codigo': 'TEST_EARLY_6', 'nombre': 'Evento Early',
            'instrumento': 'encuesta_v2', 'lms_activo': True,
            'certificado': 'fake.pdf',
            'fecha_inicio': pasado, 'fecha_fin': pasado, 'region': 'panama'
        })
        self.col_p.insert_one({
            'nanoid': 'test_early_6', 'cedula': '3-333-3333',
            'nombres': 'Part', 'apellidos': 'Seis',
            'codigo_evento': 'TEST_EARLY_6', 'rol': 'participante'
        })
        self.col_enc.insert_one({
            'cedula': '3-333-3333', 'codigo_evento': 'TEST_EARLY_6',
            'respuestas': {'E1': '5'}, 'fecha': datetime.now()
        })
        self.col_eva.insert_one({
            'codigo_evento': 'TEST_EARLY_6', 'tipo': 'examen', 'orden': 1,
            'qbank_config': 'formativo=no'
        })
        self.col_ex.insert_one({
            'codigo_evento': 'TEST_EARLY_6', 'cedula_participante': '3-333-3333',
            'orden_examen': 1, 'calificacion': 95
        })
        with patch.object(main_app, 'generar_pdf_participante', return_value='/tmp/x.pdf'), \
             patch.object(main_app, 'send_file', side_effect=fake_send_file):
            response = self.client.get('/certificado/test_early_6', follow_redirects=False)
        self.assertEqual(response.status_code, 200)


if __name__ == '__main__':
    unittest.main(verbosity=2)
