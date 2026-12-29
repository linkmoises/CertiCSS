"""
Regla: en un evento de varios días, el certificado de un expositor
(ponente, tallerista, instructor, organizador...) muestra la fecha de
participación guardada al registrarlo (`fecha_evento`), no el rango ni la
fecha de fin del evento.

Cubre además lo que debe conservarse:
- Sin fecha guardada se mantiene el rango/fin del evento.
- El certificado de un participante sigue mostrando su asistencia y la fecha
  de fin del evento en la línea "Dado en...".

No requiere MongoDB: las colecciones se sustituyen por dobles.
Ejecutar:  ./venv/bin/python tests/test_certificado_fecha_expositor.py
"""

import os
import subprocess
import sys
import unittest
from datetime import datetime
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app import pdf_utils

PLANTILLA = os.path.join(os.path.dirname(__file__), 'plantilla_test.pdf')

CODIGO = 'TEST_FECHA_EXPO01'
FECHA_PARTICIPACION = '18 de noviembre de 2026'
RANGO_EVENTO = '17 al 19 de noviembre de 2026'
FIN_EVENTO = '19 de noviembre de 2026'

EVENTO = {
    'codigo': CODIGO,
    'nombre': 'Jornada de Actualización',
    'unidad_ejecutora': 'CSS',
    'region': 'panama',
    'modalidad': 'Presencial',
    'lms_activo': False,
    'registro_abierto': False,
    'carga_horaria': 6,
    'tipo': 'General',
    'certificado': PLANTILLA,
    'fecha_inicio': datetime(2026, 11, 17, 8, 0),
    'fecha_fin': datetime(2026, 11, 19, 17, 0),
}


class _ColeccionEventos:
    def __init__(self, evento):
        self.evento = evento

    def find_one(self, query, *args, **kwargs):
        if query.get('codigo') == self.evento['codigo']:
            return dict(self.evento)
        return None

    def find(self, *args, **kwargs):
        return []


class _ColeccionParticipantes:
    def __init__(self, registros):
        self.registros = registros

    def find(self, query, *args, **kwargs):
        return [dict(r) for r in self.registros]

    def find_one(self, query, *args, **kwargs):
        return None


def _participante(rol, **extra):
    registro = {
        'nombres': 'Ana',
        'apellidos': 'Prueba',
        'cedula': '4-123-456',
        'rol': rol,
        'codigo_evento': CODIGO,
        'nanoid': f'testfechaexpo{rol}',
        'titulo_ponencia': 'Tema de prueba',
        'fecha_evento': '2026-11-18',
        'indice_registro': '20261118',
    }
    registro.update(extra)
    return registro


def _texto_certificado(participante, registros=()):
    with patch.object(pdf_utils, 'collection_eventos', _ColeccionEventos(EVENTO)), \
         patch.object(pdf_utils, 'collection_participantes',
                      _ColeccionParticipantes(registros)), \
         patch.object(pdf_utils, 'collection_posters', None):
        pdf = pdf_utils.generar_pdf_participante(participante, PLANTILLA)
    try:
        return subprocess.run(['pdftotext', '-layout', pdf, '-'],
                              capture_output=True, text=True).stdout
    finally:
        if os.path.exists(pdf):
            os.remove(pdf)


class TestFechaCertificadoExpositor(unittest.TestCase):

    def test_tallerista_muestra_fecha_de_participacion(self):
        texto = _texto_certificado(_participante('tallerista'))
        self.assertIn(FECHA_PARTICIPACION, texto)
        self.assertNotIn(RANGO_EVENTO, texto)

    def test_instructor_muestra_fecha_de_participacion(self):
        texto = _texto_certificado(_participante('instructor'))
        self.assertIn(FECHA_PARTICIPACION, texto)
        self.assertNotIn(RANGO_EVENTO, texto)

    def test_ponente_no_lleva_fecha_de_fin_de_evento(self):
        texto = _texto_certificado(_participante('ponente'))
        self.assertIn(FECHA_PARTICIPACION, texto)
        self.assertNotIn(FIN_EVENTO, texto)

    def test_sin_fecha_guardada_conserva_rango_del_evento(self):
        texto = _texto_certificado(
            _participante('tallerista', fecha_evento=None, indice_registro=None)
        )
        self.assertIn(RANGO_EVENTO, texto)

    def test_participante_conserva_fin_de_evento(self):
        registros = [_participante('participante')]
        texto = _texto_certificado(_participante('participante'), registros)
        self.assertIn(f'Asistencia: {FECHA_PARTICIPACION}', texto)
        self.assertIn(FIN_EVENTO, texto)


if __name__ == '__main__':
    unittest.main(verbosity=2)
