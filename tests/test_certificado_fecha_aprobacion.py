"""
Regla: en los eventos del catálogo abierto (`registro_abierto`) el certificado
muestra UNA sola fecha, la de aprobación del examen, en lugar del rango
inicio-fin de la ventana de inscripción.

Cubre:
- `obtener_fecha_aprobacion` para eventos abiertos sin `lms_activo`.
- La página pública de validación (`/validar_certificado`).
- La lista de certificados (`/buscar_certificados`).

Requiere MongoDB corriendo (mongodb://localhost:27017).
Ejecutar:  ./venv/bin/python tests/test_certificado_fecha_aprobacion.py
"""

import sys
import os
import unittest
import subprocess
import importlib.util
from datetime import datetime, date

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from pymongo import MongoClient
from config import config

# Cargar app.py (módulo raíz) igual que wsgi.py
_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'app.py'))
_spec = importlib.util.spec_from_file_location("main_app", _SRC)
main_app = importlib.util.module_from_spec(_spec)
sys.modules["main_app"] = main_app
_spec.loader.exec_module(main_app)

from app.pdf_utils import obtener_fecha_aprobacion, generar_pdf_participante

COD_ABIERTO = 'TEST_FECHA_AB01'
COD_REGULAR = 'TEST_FECHA_RE01'
CEDULA = '9-888-7777'
NANOID_ABIERTO = 'testfechaab01'
NANOID_REGULAR = 'testfechare01'

FECHA_APROBACION = datetime(2026, 9, 12, 20, 30)
TEXTO_APROBACION = '12 de septiembre de 2026'
TEXTO_RANGO_ABIERTO = '01 al 30 de septiembre de 2026'
TEXTO_RANGO_REGULAR = '01 - 03 de septiembre de 2026'


class TestFechaCertificadoAbierto(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.client = main_app.app.test_client()
        cls.client.application.config['TESTING'] = True
        cls.mongo = MongoClient(config.MONGO_URI)
        cls.db = cls.mongo['certi_css']

    @classmethod
    def tearDownClass(cls):
        cls._limpiar()
        cls.mongo.close()

    @classmethod
    def _limpiar(cls):
        codigos = [COD_ABIERTO, COD_REGULAR]
        cls.db['eventos'].delete_many({'codigo': {'$in': codigos}})
        cls.db['participantes'].delete_many({'codigo_evento': {'$in': codigos}})
        cls.db['eva'].delete_many({'codigo_evento': {'$in': codigos}})
        cls.db['exam_results'].delete_many({'codigo_evento': {'$in': codigos}})

    def setUp(self):
        self._limpiar()

        # Evento del catálogo abierto: ventana de inscripción 1-30 sep.
        # `lms_activo` desactivado a propósito: los exámenes se cargan igual.
        self.db['eventos'].insert_one({
            'codigo': COD_ABIERTO,
            'nombre': 'Curso abierto de prueba',
            'unidad_ejecutora': 'CSS',
            'region': 'panama',
            'modalidad': 'Virtual asincrónica',
            'lms_activo': False,
            'registro_abierto': True,
            'certificado': 'plantilla.pdf',
            'carga_horaria': 4,
            'tipo': 'General',
            'estado_evento': 'publicado',
            'instrumento': 'encuesta_v1',
            'fecha_inicio': datetime(2026, 9, 1, 8, 0),
            'fecha_fin': datetime(2026, 9, 30, 23, 59),
        })
        self.db['participantes'].insert_one({
            'nombres': 'Ana', 'apellidos': 'Prueba',
            'cedula': CEDULA, 'rol': 'participante',
            'codigo_evento': COD_ABIERTO,
            'nanoid': NANOID_ABIERTO,
            'timestamp': datetime.now(),
        })
        examen = self.db['eva'].insert_one({
            'codigo_evento': COD_ABIERTO,
            'tipo': 'examen',
            'orden': 1,
            'qbank_config': '[QB1 preguntas=3 aleatorio=no formativo=no '
                            'persistencia=no evaluable=si]',
        })
        self.db['exam_results'].insert_one({
            'codigo_evento': COD_ABIERTO,
            'cedula_participante': CEDULA,
            'examen_id': str(examen.inserted_id),
            'orden_examen': 1,
            'calificacion': 95,
            'fecha_envio': FECHA_APROBACION,
        })

        # Evento regular (no abierto): conserva el rango asistencia.
        self.db['eventos'].insert_one({
            'codigo': COD_REGULAR,
            'nombre': 'Curso regular de prueba',
            'unidad_ejecutora': 'CSS',
            'region': 'panama',
            'modalidad': 'Presencial',
            'lms_activo': False,
            'registro_abierto': False,
            'certificado': 'plantilla.pdf',
            'carga_horaria': 6,
            'tipo': 'General',
            'estado_evento': 'publicado',
            'instrumento': 'encuesta_v1',
            'fecha_inicio': datetime(2026, 9, 1, 8, 0),
            'fecha_fin': datetime(2026, 9, 3, 17, 0),
        })
        self.db['participantes'].insert_one({
            'nombres': 'Luis', 'apellidos': 'Prueba',
            'cedula': CEDULA, 'rol': 'participante',
            'codigo_evento': COD_REGULAR,
            'nanoid': NANOID_REGULAR,
            'timestamp': datetime.now(),
        })

    def test_obtener_fecha_aprobacion_evento_abierto_sin_lms(self):
        evento = self.db['eventos'].find_one({'codigo': COD_ABIERTO})
        fecha = obtener_fecha_aprobacion(evento, CEDULA, COD_ABIERTO)
        self.assertIsNotNone(fecha)
        self.assertEqual(fecha.date(), date(2026, 9, 12))

    def test_validacion_certificado_abierto_muestra_fecha_aprobacion(self):
        resp = self.client.post('/validar_certificado',
                                data={'nanoid': NANOID_ABIERTO})
        self.assertEqual(resp.status_code, 200)
        cuerpo = resp.get_data(as_text=True)
        self.assertIn(TEXTO_APROBACION, cuerpo)
        self.assertNotIn(TEXTO_RANGO_ABIERTO, cuerpo)

    def test_lista_certificados_abierto_muestra_fecha_aprobacion(self):
        resp = self.client.post('/buscar_certificados', data={'cedula': CEDULA})
        self.assertEqual(resp.status_code, 200)
        cuerpo = resp.get_data(as_text=True)
        self.assertIn(TEXTO_APROBACION, cuerpo)
        self.assertNotIn(TEXTO_RANGO_ABIERTO, cuerpo)

    def test_lista_certificados_regular_conserva_rango(self):
        resp = self.client.post('/buscar_certificados', data={'cedula': CEDULA})
        self.assertEqual(resp.status_code, 200)
        cuerpo = resp.get_data(as_text=True)
        self.assertIn(TEXTO_RANGO_REGULAR, cuerpo)

    def test_pdf_abierto_sin_lms_solo_fecha_aprobacion(self):
        plantilla = os.path.join(os.path.dirname(__file__), 'plantilla_test.pdf')
        participante = self.db['participantes'].find_one({'nanoid': NANOID_ABIERTO})
        pdf = generar_pdf_participante(participante, plantilla)
        try:
            texto = subprocess.run(['pdftotext', '-layout', pdf, '-'],
                                   capture_output=True, text=True).stdout
        finally:
            if os.path.exists(pdf):
                os.remove(pdf)
        self.assertIn(TEXTO_APROBACION, texto)
        self.assertNotIn('Asistencia:', texto)


if __name__ == '__main__':
    unittest.main()
