"""
Regla: en el tablero LMS se puede insertar un contenido en cualquier posición
("después de X") y mover un contenido existente a una posición elegida, sin
usar las flechas una por una.

Cubre creación en medio/final, movimiento arriba/abajo/inicio/final, rechazos,
aviso de calificaciones históricas y que los archivos subidos no se pisen al
renumerar.

Requiere MongoDB corriendo (mongodb://localhost:27017).
Ejecutar:  ./venv/bin/python tests/test_lms_reordenar.py
"""

import importlib.util
import io
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from bson.objectid import ObjectId

from app.mantenimiento_lms import backfill_enlaces_lms

_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'app.py'))
_spec = importlib.util.spec_from_file_location("main_app", _SRC)
main_app = importlib.util.module_from_spec(_spec)
sys.modules["main_app"] = main_app
_spec.loader.exec_module(main_app)

PREFIJO = 'TEST_ORD_'
VIDEO_URL = 'https://www.youtube.com/embed/abcdefghijk'
PDF_BYTES = b'%PDF-1.4\n1 0 obj\n<<>>\nendobj\n'


class TestReordenarLMS(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = main_app.app
        cls.app.config['TESTING'] = True
        cls.client = cls.app.test_client()
        cls.col_eventos = main_app.collection_eventos
        cls.col_eva = main_app.collection_eva
        cls.col_usuarios = main_app.collection_usuarios
        cls.col_examenes = main_app.collection_exam_results
        cls.col_tareas = main_app.collection_tarea_entregas

    def setUp(self):
        for coleccion in (self.col_eventos, self.col_eva, self.col_usuarios,
                          self.col_examenes, self.col_tareas):
            coleccion.delete_many({'$or': [
                {'codigo': {'$regex': '^' + PREFIJO}},
                {'codigo_evento': {'$regex': '^' + PREFIJO}},
            ]})
        with self.client.session_transaction() as sess:
            sess.clear()
        self.upload_dir = tempfile.mkdtemp(prefix='certicss-orden-')
        self._upload_original = self.app.config.get('UPLOAD_FOLDER')
        self.app.config['UPLOAD_FOLDER'] = self.upload_dir
        self.addCleanup(self._restaurar_upload)
        self._login(self._usuario_admin())

    def _restaurar_upload(self):
        self.app.config['UPLOAD_FOLDER'] = self._upload_original
        shutil.rmtree(self.upload_dir, ignore_errors=True)

    def _login(self, user_id):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user_id)
            sess['_fresh'] = True

    def _usuario_admin(self):
        user_id = ObjectId()
        self.col_usuarios.insert_one({
            '_id': user_id, 'email': f'{user_id}@test.local', 'password': 'x',
            'rol': 'administrador', 'nombres': 'Admin', 'apellidos': 'Prueba',
            'cedula': '1-111-1111',
        })
        return user_id

    def _evento(self, codigo):
        ahora = datetime.now()
        self.col_eventos.insert_one({
            'codigo': codigo,
            'nombre': f'Evento {codigo}',
            'descripcion': '',
            'region': 'panama',
            'modalidad': 'Virtual asincrónica',
            'lms_activo': True,
            'registro_abierto': False,
            'fecha_inicio': ahora,
            'fecha_fin': ahora,
        })

    def _contenido(self, codigo, orden, titulo, tipo='texto', **extra):
        contenido = {
            'codigo_evento': codigo,
            'orden': orden,
            'titulo': titulo,
            'tipo': tipo,
        }
        if tipo == 'texto':
            contenido['contenido_texto'] = 'Texto'
        elif tipo == 'video':
            contenido['url_video'] = VIDEO_URL
        elif tipo == 'documento':
            contenido['documento'] = f'{codigo}/documento-{codigo}-deadbeef.pdf'
        contenido.update(extra)
        self.col_eva.insert_one(contenido)
        return contenido

    def _ordenes(self, codigo):
        return [
            (c['orden'], c['titulo'])
            for c in self.col_eva.find({'codigo_evento': codigo}).sort('orden', 1)
        ]

    def _crear(self, codigo, **datos):
        base = {
            'titulo': 'Nuevo',
            'descripcion': '',
            'tipo': 'texto',
            'contenido_texto': 'Texto nuevo',
        }
        base.update(datos)
        return self.client.post(
            f'/tablero/eventos/{codigo}/lms/nuevo',
            data=base,
            content_type='multipart/form-data',
            follow_redirects=False,
        )

    def _mover(self, codigo, mover, destino):
        return self.client.post(
            f'/tablero/eventos/{codigo}/lms/reordenar',
            data={'mover_orden': mover, 'destino': destino},
            follow_redirects=False,
        )

    # ------------------------------------------------------------------
    # Insertar en una posición
    # ------------------------------------------------------------------
    def test_insertar_despues_de_un_contenido(self):
        codigo = PREFIJO + 'INSERTA'
        self._evento(codigo)
        self._contenido(codigo, 1, 'A')
        self._contenido(codigo, 2, 'B')
        self._contenido(codigo, 3, 'C')

        respuesta = self._crear(codigo, posicion='despues:1')
        self.assertEqual(respuesta.status_code, 302)
        self.assertEqual(self._ordenes(codigo), [
            (1, 'A'), (2, 'Nuevo'), (3, 'B'), (4, 'C')
        ])

    def test_insertar_al_final_por_defecto(self):
        codigo = PREFIJO + 'FINAL'
        self._evento(codigo)
        self._contenido(codigo, 1, 'A')
        self._contenido(codigo, 2, 'B')

        self._crear(codigo)
        self.assertEqual(self._ordenes(codigo), [
            (1, 'A'), (2, 'B'), (3, 'Nuevo')
        ])

    def test_insertar_despues_del_ultimo(self):
        codigo = PREFIJO + 'ULTIMO'
        self._evento(codigo)
        self._contenido(codigo, 1, 'A')
        self._contenido(codigo, 2, 'B')

        self._crear(codigo, posicion='despues:2')
        self.assertEqual(self._ordenes(codigo), [
            (1, 'A'), (2, 'B'), (3, 'Nuevo')
        ])

    def test_insertar_posicion_inexistente_no_crea(self):
        codigo = PREFIJO + 'INEXISTENTE'
        self._evento(codigo)
        self._contenido(codigo, 1, 'A')

        respuesta = self._crear(codigo, posicion='despues:99')
        self.assertEqual(respuesta.status_code, 302)
        self.assertEqual(self._ordenes(codigo), [(1, 'A')])

    def test_insertar_con_huecos_conserva_el_orden(self):
        codigo = PREFIJO + 'HUECOS_INS'
        self._evento(codigo)
        self._contenido(codigo, 1, 'A')
        self._contenido(codigo, 5, 'B')
        self._contenido(codigo, 9, 'C')

        self._crear(codigo, posicion='despues:1')
        self.assertEqual(self._ordenes(codigo), [
            (1, 'A'), (2, 'Nuevo'), (6, 'B'), (10, 'C')
        ])

    def test_mover_con_huecos_conserva_el_orden(self):
        codigo = PREFIJO + 'HUECOS_MOV'
        self._evento(codigo)
        self._contenido(codigo, 1, 'A')
        self._contenido(codigo, 5, 'B')
        self._contenido(codigo, 9, 'C')

        self._mover(codigo, 1, 'despues:5')
        self.assertEqual(self._ordenes(codigo), [
            (4, 'B'), (5, 'A'), (9, 'C')
        ])

    def test_error_de_validacion_no_desplaza_ordenes(self):
        codigo = PREFIJO + 'VALIDACION'
        self._evento(codigo)
        for orden, titulo in enumerate(['A', 'B', 'C'], start=1):
            self._contenido(codigo, orden, titulo)

        respuesta = self._crear(
            codigo,
            tipo='caso_chatgpt',
            titulo='Caso',
            posicion='despues:1',
            json_caso='{json invalido',
        )
        self.assertEqual(respuesta.status_code, 302)
        self.assertEqual(self._ordenes(codigo), [
            (1, 'A'), (2, 'B'), (3, 'C')
        ])

    # ------------------------------------------------------------------
    # Mover un contenido existente
    # ------------------------------------------------------------------
    def test_mover_hacia_abajo(self):
        codigo = PREFIJO + 'ABAJO'
        self._evento(codigo)
        for orden, titulo in enumerate(['A', 'B', 'C', 'D'], start=1):
            self._contenido(codigo, orden, titulo)

        respuesta = self._mover(codigo, 1, 'despues:3')
        self.assertEqual(respuesta.status_code, 302)
        self.assertEqual(self._ordenes(codigo), [
            (1, 'B'), (2, 'C'), (3, 'A'), (4, 'D')
        ])

    def test_mover_hacia_arriba(self):
        codigo = PREFIJO + 'ARRIBA'
        self._evento(codigo)
        for orden, titulo in enumerate(['A', 'B', 'C', 'D'], start=1):
            self._contenido(codigo, orden, titulo)

        self._mover(codigo, 4, 'despues:1')
        self.assertEqual(self._ordenes(codigo), [
            (1, 'A'), (2, 'D'), (3, 'B'), (4, 'C')
        ])

    def test_mover_al_inicio(self):
        codigo = PREFIJO + 'INICIO'
        self._evento(codigo)
        for orden, titulo in enumerate(['A', 'B', 'C'], start=1):
            self._contenido(codigo, orden, titulo)

        self._mover(codigo, 3, 'inicio')
        self.assertEqual(self._ordenes(codigo), [
            (1, 'C'), (2, 'A'), (3, 'B')
        ])

    def test_mover_al_final(self):
        codigo = PREFIJO + 'ALFINAL'
        self._evento(codigo)
        for orden, titulo in enumerate(['A', 'B', 'C'], start=1):
            self._contenido(codigo, orden, titulo)

        self._mover(codigo, 1, 'final')
        self.assertEqual(self._ordenes(codigo), [
            (2, 'B'), (3, 'C'), (4, 'A')
        ])

    def test_mover_despues_de_si_mismo_no_cambia(self):
        codigo = PREFIJO + 'MISMO'
        self._evento(codigo)
        for orden, titulo in enumerate(['A', 'B'], start=1):
            self._contenido(codigo, orden, titulo)

        respuesta = self._mover(codigo, 1, 'despues:1')
        self.assertEqual(respuesta.status_code, 302)
        self.assertEqual(self._ordenes(codigo), [(1, 'A'), (2, 'B')])

    def test_mover_destino_invalido_no_cambia(self):
        codigo = PREFIJO + 'DESTINO'
        self._evento(codigo)
        for orden, titulo in enumerate(['A', 'B'], start=1):
            self._contenido(codigo, orden, titulo)

        self._mover(codigo, 1, 'despues:99')
        self.assertEqual(self._ordenes(codigo), [(1, 'A'), (2, 'B')])

    # ------------------------------------------------------------------
    # Archivos al renumerar
    # ------------------------------------------------------------------
    def _escribir_archivo(self, ruta_relativa):
        ruta = os.path.join(self.upload_dir, ruta_relativa)
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, 'wb') as archivo:
            archivo.write(PDF_BYTES)
        return ruta

    def test_insertar_documento_no_pisa_el_archivo_existente(self):
        codigo = PREFIJO + 'DOC'
        self._evento(codigo)
        original = f'{codigo}/documento-{codigo}-deadbeef.pdf'
        self._contenido(codigo, 1, 'A', tipo='texto')
        self._contenido(codigo, 2, 'Doc', tipo='documento', documento=original)
        ruta_original = self._escribir_archivo(original)

        self._crear(
            codigo,
            tipo='documento',
            titulo='Doc nuevo',
            posicion='despues:1',
            documento=(io.BytesIO(PDF_BYTES), 'nuevo.pdf'),
        )

        documentos = list(
            self.col_eva.find({'codigo_evento': codigo, 'tipo': 'documento'})
        )
        self.assertEqual(len(documentos), 2)
        nuevo = next(d for d in documentos if d['titulo'] == 'Doc nuevo')
        self.assertNotEqual(nuevo['documento'], original)
        self.assertTrue(os.path.exists(ruta_original))
        self.assertTrue(os.path.exists(
            os.path.join(self.upload_dir, nuevo['documento'])
        ))

    def test_insertar_video_con_presentacion_no_pisa_la_existente(self):
        codigo = PREFIJO + 'VIDEO'
        self._evento(codigo)
        original = f'{codigo}/presentacion-{codigo}-deadbeef.pdf'
        self._contenido(codigo, 1, 'A', tipo='texto')
        self._contenido(
            codigo, 2, 'Video', tipo='video',
            material_pdf=original, material_pdf_nombre='Viejo.pdf',
        )
        ruta_original = self._escribir_archivo(original)

        self._crear(
            codigo,
            tipo='video',
            titulo='Video nuevo',
            posicion='despues:1',
            url_video=VIDEO_URL,
            material_pdf=(io.BytesIO(PDF_BYTES), 'Nuevo.pdf'),
        )

        videos = list(
            self.col_eva.find({'codigo_evento': codigo, 'tipo': 'video'})
        )
        self.assertEqual(len(videos), 2)
        nuevo = next(v for v in videos if v['titulo'] == 'Video nuevo')
        self.assertNotEqual(nuevo['material_pdf'], original)
        self.assertTrue(os.path.exists(ruta_original))
        self.assertTrue(os.path.exists(
            os.path.join(self.upload_dir, nuevo['material_pdf'])
        ))

    # ------------------------------------------------------------------
    # Aviso de calificaciones históricas
    # ------------------------------------------------------------------
    def test_formulario_crear_muestra_posicion(self):
        codigo = PREFIJO + 'FORM'
        self._evento(codigo)
        self._contenido(codigo, 1, 'A')
        respuesta = self.client.get(f'/tablero/eventos/{codigo}/lms/nuevo')
        self.assertEqual(respuesta.status_code, 200)
        html = respuesta.get_data(as_text=True)
        self.assertIn('name="posicion"', html)

    def test_reordenar_bloquea_con_calificaciones_historicas(self):
        codigo = PREFIJO + 'LEGACY'
        self._evento(codigo)
        for orden, titulo in enumerate(['A', 'B', 'C'], start=1):
            self._contenido(codigo, orden, titulo)
        self.col_examenes.insert_one({
            'codigo_evento': codigo,
            'orden_examen': 1,
            'calificacion': 80,
            'cedula_participante': '9-999-9999',
        })

        respuesta = self.client.post(
            f'/tablero/eventos/{codigo}/lms/reordenar',
            data={'mover_orden': 1, 'destino': 'final'},
            follow_redirects=True,
        )
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn('sin enlace estable', respuesta.get_data(as_text=True))
        self.assertEqual(self._ordenes(codigo), [
            (1, 'A'), (2, 'B'), (3, 'C')
        ])

    def test_insertar_en_posicion_bloquea_con_historicos(self):
        codigo = PREFIJO + 'LEGACY_INS'
        self._evento(codigo)
        self._contenido(codigo, 1, 'A')
        self._contenido(codigo, 2, 'B')
        self.col_examenes.insert_one({
            'codigo_evento': codigo,
            'orden_examen': 1,
            'calificacion': 80,
        })

        respuesta = self._crear(codigo, posicion='despues:1')
        self.assertEqual(respuesta.status_code, 302)
        self.assertEqual(self._ordenes(codigo), [(1, 'A'), (2, 'B')])

    def test_agregar_al_final_se_permite_con_historicos(self):
        codigo = PREFIJO + 'LEGACY_FIN'
        self._evento(codigo)
        self._contenido(codigo, 1, 'A')
        self.col_examenes.insert_one({
            'codigo_evento': codigo,
            'orden_examen': 1,
            'calificacion': 80,
        })

        self._crear(codigo)
        self.assertEqual(self._ordenes(codigo), [(1, 'A'), (2, 'Nuevo')])

    def test_flechas_bloquean_con_historicos(self):
        codigo = PREFIJO + 'LEGACY_FLECHAS'
        self._evento(codigo)
        self._contenido(codigo, 1, 'A')
        self._contenido(codigo, 2, 'B')
        self.col_examenes.insert_one({
            'codigo_evento': codigo,
            'orden_examen': 1,
            'calificacion': 80,
        })

        respuesta = self.client.post(
            f'/tablero/eventos/{codigo}/lms/1/mover/abajo',
            follow_redirects=True,
        )
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn('sin enlace estable', respuesta.get_data(as_text=True))
        self.assertEqual(self._ordenes(codigo), [(1, 'A'), (2, 'B')])

    def test_reordenar_funciona_despues_del_backfill(self):
        codigo = PREFIJO + 'LEGACY_FIX'
        self._evento(codigo)
        self._contenido(codigo, 1, 'A')
        self._contenido(codigo, 2, 'HTA', tipo='examen')
        self._contenido(codigo, 3, 'C')
        self.col_examenes.insert_one({
            'codigo_evento': codigo,
            'orden_examen': 2,
            'titulo_examen': 'HTA',
            'calificacion': 80,
        })

        reporte = backfill_enlaces_lms(codigo_evento=codigo, aplicar=True)
        self.assertEqual(reporte['examenes']['actualizados'], 1)

        self._mover(codigo, 1, 'despues:2')
        self.assertEqual(self._ordenes(codigo), [
            (1, 'HTA'), (2, 'A'), (3, 'C')
        ])


if __name__ == '__main__':
    unittest.main(verbosity=2)
