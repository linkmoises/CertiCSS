"""
Tests de la fecha en que las horas se acreditan en /buscar_certificados.

Regla: las horas de una actividad se acreditan el día en que el participante
aprueba todas sus evaluaciones (>=80), no al cerrar el evento. Sin aprobación
no hay acreditación. Los eventos sin evaluación (o con rol exento) conservan
la fecha de fin del evento.

Requiere MongoDB corriendo (mongodb://localhost:27017).
Ejecutar:  python tests/test_horas_acreditacion.py
"""

import sys
import os
import unittest
import importlib.util
from datetime import datetime, date

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from pymongo import MongoClient
from flask import template_rendered
from config import config

# Cargar app.py (módulo raíz) igual que wsgi.py
_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'app.py'))
_spec = importlib.util.spec_from_file_location("main_app", _SRC)
main_app = importlib.util.module_from_spec(_spec)
sys.modules["main_app"] = main_app
_spec.loader.exec_module(main_app)

from app.auth import generate_token

PREFIJO = 'TEST_ACRED_'
CEDULA = '9-777-6666'
NANOID = 'testacred01'
QB_SUMATIVO = '[QB1 preguntas=3 aleatorio=no formativo=no persistencia=no evaluable=si]'


def _periodos_referencia():
    """Mismos límites que calcula /buscar_certificados (sep - ago)."""
    hoy = date.today()
    if hoy.month >= 9:
        inicio_actual = date(hoy.year, 9, 1)
    else:
        inicio_actual = date(hoy.year - 1, 9, 1)
    fin_anterior = date(inicio_actual.year, 8, 31)
    return inicio_actual, fin_anterior


class TestAcreditacionHoras(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.client = main_app.app.test_client()
        main_app.app.config['TESTING'] = True
        cls.mongo = MongoClient(config.MONGO_URI)
        cls.db = cls.mongo['certi_css']

    @classmethod
    def tearDownClass(cls):
        cls._limpiar()
        cls.mongo.close()

    @classmethod
    def _limpiar(cls):
        cls.db['eventos'].delete_many({'codigo': {'$regex': '^' + PREFIJO}})
        cls.db['participantes'].delete_many({'codigo_evento': {'$regex': '^' + PREFIJO}})
        cls.db['eva'].delete_many({'codigo_evento': {'$regex': '^' + PREFIJO}})
        cls.db['exam_results'].delete_many({'codigo_evento': {'$regex': '^' + PREFIJO}})
        cls.db['certificados_externos'].delete_many({'cedula': CEDULA})
        cls.db['tokens'].delete_many({'cedula': CEDULA})

    def setUp(self):
        self._limpiar()

    def tearDown(self):
        self._limpiar()

    # ------------------------------------------------------------------ helpers

    def _evento(self, codigo, carga_horaria, tipo, fecha_fin, fecha_inicio=None):
        self.db['eventos'].insert_one({
            'codigo': codigo,
            'nombre': f'Evento {codigo}',
            'unidad_ejecutora': 'CSS',
            'region': 'panama',
            'modalidad': 'Virtual asincrónica',
            'lms_activo': True,
            'registro_abierto': True,
            'certificado': 'plantilla.pdf',
            'carga_horaria': carga_horaria,
            'tipo': tipo,
            'estado_evento': 'publicado',
            'instrumento': 'encuesta_v1',
            'fecha_inicio': fecha_inicio or fecha_fin.replace(hour=8),
            'fecha_fin': fecha_fin,
        })

    def _participante(self, codigo_evento):
        self.db['participantes'].insert_one({
            'nombres': 'Ana', 'apellidos': 'Prueba',
            'cedula': CEDULA, 'rol': 'participante',
            'codigo_evento': codigo_evento,
            'nanoid': NANOID,
            'timestamp': datetime.now(),
        })

    def _examen(self, codigo_evento, orden=1):
        return self.db['eva'].insert_one({
            'codigo_evento': codigo_evento,
            'tipo': 'examen',
            'orden': orden,
            'qbank_config': QB_SUMATIVO,
        })

    def _leer_periodos(self):
        capturado = {}

        def _record(sender, template, context, **extra):
            if 'periodos' in context:
                capturado['periodos'] = context['periodos']

        with template_rendered.connected_to(_record, main_app.app):
            token = generate_token(CEDULA)
            respuesta = self.client.get(
                '/buscar_certificados',
                query_string={'cedula': CEDULA, 'token': token},
            )
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn('periodos', capturado)
        return capturado['periodos']

    # -------------------------------------------------------------------- tests

    def test_horas_se_acreditan_en_el_periodo_de_aprobacion(self):
        """Aprobó hoy un evento que cerró en el período anterior: cuenta hoy."""
        _, fin_anterior = _periodos_referencia()
        codigo = PREFIJO + 'A'
        self._evento(
            codigo, carga_horaria=4, tipo='General',
            fecha_fin=datetime(fin_anterior.year, fin_anterior.month,
                               fin_anterior.day, 17, 0),
        )
        self._participante(codigo)
        examen = self._examen(codigo)
        self.db['exam_results'].insert_one({
            'codigo_evento': codigo,
            'cedula_participante': CEDULA,
            'examen_id': str(examen.inserted_id),
            'orden_examen': 1,
            'calificacion': 95,
            'fecha_envio': datetime.now(),
        })

        periodos = self._leer_periodos()

        self.assertEqual(periodos[0]['sumas_por_rol'].get('General', 0), 4.0)
        self.assertEqual(periodos[1]['sumas_por_rol'].get('General', 0), 0)

    def test_sin_aprobacion_no_acredita_horas(self):
        """Inscrito pero sin aprobar la evaluación: no suma horas."""
        _, fin_anterior = _periodos_referencia()
        codigo = PREFIJO + 'B'
        self._evento(
            codigo, carga_horaria=8, tipo='General',
            fecha_fin=datetime(fin_anterior.year, fin_anterior.month,
                               fin_anterior.day, 17, 0),
        )
        self._participante(codigo)
        self._examen(codigo)
        # Sin exam_results: nunca aprobó.

        periodos = self._leer_periodos()

        self.assertEqual(sum(periodos[0]['sumas_por_rol'].values()), 0)
        self.assertEqual(sum(periodos[1]['sumas_por_rol'].values()), 0)

    def test_evaluacion_parcial_no_acredita_horas(self):
        """Aprobó 1 de 2 evaluaciones: todavía no acredita."""
        _, fin_anterior = _periodos_referencia()
        codigo = PREFIJO + 'D'
        self._evento(
            codigo, carga_horaria=6, tipo='General',
            fecha_fin=datetime(fin_anterior.year, fin_anterior.month,
                               fin_anterior.day, 17, 0),
        )
        self._participante(codigo)
        examen_1 = self._examen(codigo, orden=1)
        self._examen(codigo, orden=2)
        self.db['exam_results'].insert_one({
            'codigo_evento': codigo,
            'cedula_participante': CEDULA,
            'examen_id': str(examen_1.inserted_id),
            'orden_examen': 1,
            'calificacion': 90,
            'fecha_envio': datetime.now(),
        })

        periodos = self._leer_periodos()

        self.assertEqual(sum(periodos[0]['sumas_por_rol'].values()), 0)
        self.assertEqual(sum(periodos[1]['sumas_por_rol'].values()), 0)

    def test_evento_sin_evaluacion_conserva_fecha_fin(self):
        """Sin evaluación la acreditación sigue siendo la fecha de fin."""
        _, fin_anterior = _periodos_referencia()
        codigo = PREFIJO + 'C'
        self._evento(
            codigo, carga_horaria=3, tipo='Taller',
            fecha_fin=datetime(fin_anterior.year, fin_anterior.month,
                               fin_anterior.day, 17, 0),
        )
        self._participante(codigo)

        periodos = self._leer_periodos()

        self.assertEqual(periodos[1]['sumas_por_rol'].get('Taller', 0), 3.0)
        self.assertEqual(periodos[0]['sumas_por_rol'].get('Taller', 0), 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
