"""
Regla: los resultados históricos del LMS se enlazan por examen_id/tarea_id
usando el título (coincidencia única; el orden solo desempata títulos
repetidos). Así dejan de depender del orden mutable de los contenidos.

Requiere MongoDB corriendo (mongodb://localhost:27017).
Ejecutar:  ./venv/bin/python tests/test_backfill_lms_fks.py
"""

import importlib.util
import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from bson.objectid import ObjectId

_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'app.py'))
_spec = importlib.util.spec_from_file_location("main_app", _SRC)
main_app = importlib.util.module_from_spec(_spec)
sys.modules["main_app"] = main_app
_spec.loader.exec_module(main_app)

from app.mantenimiento_lms import backfill_enlaces_lms, contar_sin_enlace  # noqa: E402

PREFIJO = 'TEST_BFK_'


class TestBackfillEnlacesLMS(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.col_eventos = main_app.collection_eventos
        cls.col_eva = main_app.collection_eva
        cls.col_examenes = main_app.collection_exam_results
        cls.col_tareas = main_app.collection_tarea_entregas

    def setUp(self):
        for coleccion in (self.col_eventos, self.col_eva, self.col_examenes,
                          self.col_tareas):
            coleccion.delete_many({'$or': [
                {'codigo': {'$regex': '^' + PREFIJO}},
                {'codigo_evento': {'$regex': '^' + PREFIJO}},
            ]})

    def _evento(self, codigo):
        self.col_eventos.insert_one({
            'codigo': codigo,
            'nombre': f'Evento {codigo}',
            'lms_activo': True,
        })

    def _contenido(self, codigo, orden, titulo, tipo='examen', **extra):
        contenido = {
            'codigo_evento': codigo,
            'orden': orden,
            'titulo': titulo,
            'tipo': tipo,
        }
        contenido.update(extra)
        self.col_eva.insert_one(contenido)
        return contenido

    def _resultado(self, codigo, **extra):
        resultado = {
            'codigo_evento': codigo,
            'orden_examen': 1,
            'calificacion': 80,
            'cedula_participante': '9-999-9999',
            'fecha_envio': datetime.now(),
        }
        resultado.update(extra)
        self.col_examenes.insert_one(resultado)
        return resultado

    def _entrega(self, codigo, **extra):
        entrega = {
            'codigo_evento': codigo,
            'orden_tarea': 1,
            'cedula_participante': '9-999-9999',
            'calificacion': None,
        }
        entrega.update(extra)
        self.col_tareas.insert_one(entrega)
        return entrega

    # ------------------------------------------------------------------
    # Ensayo / aplicación
    # ------------------------------------------------------------------
    def test_ensayo_no_escribe(self):
        codigo = PREFIJO + 'DRY'
        self._evento(codigo)
        examen = self._contenido(codigo, 2, 'HTA')
        resultado = self._resultado(
            codigo, orden_examen=2, titulo_examen='HTA'
        )

        reporte = backfill_enlaces_lms(codigo_evento=codigo, aplicar=False)
        self.assertEqual(reporte['examenes']['actualizables'], 1)
        self.assertEqual(reporte['examenes']['actualizados'], 0)
        self.assertNotIn(
            'examen_id', self.col_examenes.find_one({'_id': resultado['_id']})
        )

    def test_aplica_enlace_unico_por_titulo(self):
        codigo = PREFIJO + 'APPLY'
        self._evento(codigo)
        examen = self._contenido(codigo, 2, 'HTA')
        resultado = self._resultado(
            codigo, orden_examen=99, titulo_examen='HTA'
        )

        reporte = backfill_enlaces_lms(codigo_evento=codigo, aplicar=True)
        self.assertEqual(reporte['examenes']['actualizados'], 1)
        guardado = self.col_examenes.find_one({'_id': resultado['_id']})
        self.assertEqual(guardado['examen_id'], str(examen['_id']))
        self.assertEqual(guardado['orden_examen'], 2)
        self.assertEqual(guardado['_remap_orden_previo'], 99)

    def test_desempata_titulos_repetidos_por_orden(self):
        codigo = PREFIJO + 'TIE'
        self._evento(codigo)
        self._contenido(codigo, 2, 'Evaluación')
        examen_ocho = self._contenido(codigo, 8, 'Evaluación')
        resultado = self._resultado(
            codigo, orden_examen=8, titulo_examen='Evaluación'
        )

        reporte = backfill_enlaces_lms(codigo_evento=codigo, aplicar=True)
        self.assertEqual(reporte['examenes']['actualizados'], 1)
        guardado = self.col_examenes.find_one({'_id': resultado['_id']})
        self.assertEqual(guardado['examen_id'], str(examen_ocho['_id']))

    def test_titulo_ambiguo_sin_desempate_se_reporta(self):
        codigo = PREFIJO + 'AMB'
        self._evento(codigo)
        self._contenido(codigo, 2, 'Evaluación')
        self._contenido(codigo, 8, 'Evaluación')
        resultado = self._resultado(
            codigo, orden_examen=5, titulo_examen='Evaluación'
        )

        reporte = backfill_enlaces_lms(codigo_evento=codigo, aplicar=True)
        self.assertEqual(reporte['examenes']['actualizados'], 0)
        self.assertEqual(len(reporte['examenes']['ambiguos']), 1)
        self.assertNotIn(
            'examen_id', self.col_examenes.find_one({'_id': resultado['_id']})
        )

    def test_sin_titulo_se_reporta(self):
        codigo = PREFIJO + 'SINTIT'
        self._evento(codigo)
        self._contenido(codigo, 2, 'HTA')
        self._resultado(codigo, orden_examen=2)

        reporte = backfill_enlaces_lms(codigo_evento=codigo, aplicar=True)
        self.assertEqual(len(reporte['examenes']['sin_titulo']), 1)
        self.assertEqual(reporte['examenes']['actualizados'], 0)

    def test_unico_examen_con_titulo_cambiado(self):
        codigo = PREFIJO + 'SINMATCH'
        self._evento(codigo)
        examen = self._contenido(codigo, 2, 'Examen')
        resultado = self._resultado(
            codigo, orden_examen=2, titulo_examen='Título viejo'
        )

        reporte = backfill_enlaces_lms(codigo_evento=codigo, aplicar=True)
        self.assertEqual(reporte['examenes']['actualizados'], 1)
        guardado = self.col_examenes.find_one({'_id': resultado['_id']})
        self.assertEqual(guardado['examen_id'], str(examen['_id']))

    def test_varios_examenes_sin_match_se_reporta(self):
        codigo = PREFIJO + 'SINMATCH2'
        self._evento(codigo)
        self._contenido(codigo, 2, 'HTA')
        self._contenido(codigo, 4, 'DM2')
        resultado = self._resultado(
            codigo, orden_examen=2, titulo_examen='Título viejo'
        )

        reporte = backfill_enlaces_lms(codigo_evento=codigo, aplicar=True)
        self.assertEqual(len(reporte['examenes']['sin_coincidencia']), 1)
        self.assertEqual(reporte['examenes']['actualizados'], 0)
        self.assertNotIn(
            'examen_id', self.col_examenes.find_one({'_id': resultado['_id']})
        )

    def test_ya_enlazado_no_se_toca(self):
        codigo = PREFIJO + 'YA'
        self._evento(codigo)
        examen = self._contenido(codigo, 2, 'HTA')
        self._resultado(
            codigo,
            orden_examen=2,
            titulo_examen='HTA',
            examen_id=str(examen['_id']),
        )

        reporte = backfill_enlaces_lms(codigo_evento=codigo, aplicar=True)
        self.assertEqual(reporte['examenes']['revisados'], 0)
        self.assertEqual(contar_sin_enlace(codigo), (0, 0))

    def test_tarea_por_titulo(self):
        codigo = PREFIJO + 'TAREA'
        self._evento(codigo)
        tarea = self._contenido(codigo, 3, 'Ensayo clínico', tipo='tarea')
        entrega = self._entrega(
            codigo, orden_tarea=3, titulo_tarea='Ensayo clínico'
        )

        reporte = backfill_enlaces_lms(codigo_evento=codigo, aplicar=True)
        self.assertEqual(reporte['tareas']['actualizados'], 1)
        guardada = self.col_tareas.find_one({'_id': entrega['_id']})
        self.assertEqual(guardada['tarea_id'], str(tarea['_id']))

    def test_idempotente(self):
        codigo = PREFIJO + 'IDEMP'
        self._evento(codigo)
        self._contenido(codigo, 2, 'HTA')
        self._resultado(codigo, orden_examen=2, titulo_examen='HTA')

        primero = backfill_enlaces_lms(codigo_evento=codigo, aplicar=True)
        segundo = backfill_enlaces_lms(codigo_evento=codigo, aplicar=True)
        self.assertEqual(primero['examenes']['actualizados'], 1)
        self.assertEqual(segundo['examenes']['revisados'], 0)

    def test_filtra_por_evento(self):
        codigo_a = PREFIJO + 'EV_A'
        codigo_b = PREFIJO + 'EV_B'
        self._evento(codigo_a)
        self._evento(codigo_b)
        self._contenido(codigo_a, 1, 'HTA')
        self._contenido(codigo_b, 1, 'HTA')
        self._resultado(codigo_a, orden_examen=1, titulo_examen='HTA')
        self._resultado(codigo_b, orden_examen=1, titulo_examen='HTA')

        reporte = backfill_enlaces_lms(codigo_evento=codigo_a, aplicar=True)
        self.assertEqual(reporte['examenes']['actualizados'], 1)
        self.assertEqual(contar_sin_enlace(codigo_a), (0, 0))
        self.assertEqual(contar_sin_enlace(codigo_b), (1, 0))

    def test_contar_sin_enlace_incluye_examenes_y_tareas(self):
        codigo = PREFIJO + 'CONTAR'
        self._evento(codigo)
        self._contenido(codigo, 1, 'HTA')
        self._contenido(codigo, 2, 'Tarea', tipo='tarea')
        self._resultado(codigo, orden_examen=1, titulo_examen='HTA')
        self._entrega(codigo, orden_tarea=2, titulo_tarea='Tarea')

        self.assertEqual(contar_sin_enlace(codigo), (1, 1))


if __name__ == '__main__':
    unittest.main(verbosity=2)
