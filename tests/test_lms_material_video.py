"""
Regla: un video del LMS puede llevar una presentación PDF opcional. Si existe,
la página del video muestra un botón de descarga; si no, no muestra nada.

Cubre creación, edición (subir, conservar, eliminar, rechazar no-PDF),
renderizado y visualización previa.

Requiere MongoDB corriendo (mongodb://localhost:27017).
Ejecutar:  ./venv/bin/python tests/test_lms_material_video.py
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

_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'app.py'))
_spec = importlib.util.spec_from_file_location("main_app", _SRC)
main_app = importlib.util.module_from_spec(_spec)
sys.modules["main_app"] = main_app
_spec.loader.exec_module(main_app)

PREFIJO = 'TEST_MAT_'
VIDEO_URL = 'https://www.youtube.com/embed/abcdefghijk'
PDF_BYTES = b'%PDF-1.4\n1 0 obj\n<<>>\nendobj\n'


class TestMaterialVideo(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = main_app.app
        cls.app.config['TESTING'] = True
        cls.client = cls.app.test_client()
        cls.col_eventos = main_app.collection_eventos
        cls.col_eva = main_app.collection_eva
        cls.col_usuarios = main_app.collection_usuarios

    def setUp(self):
        for coleccion in (self.col_eventos, self.col_eva, self.col_usuarios):
            coleccion.delete_many({'$or': [
                {'codigo': {'$regex': '^' + PREFIJO}},
                {'codigo_evento': {'$regex': '^' + PREFIJO}},
            ]})
        with self.client.session_transaction() as sess:
            sess.clear()
        self.upload_dir = tempfile.mkdtemp(prefix='certicss-upload-')
        self._upload_original = self.app.config.get('UPLOAD_FOLDER')
        self.app.config['UPLOAD_FOLDER'] = self.upload_dir
        self.addCleanup(self._restaurar_upload)
        self.admin_id = self._usuario_admin()
        self._login(self.admin_id)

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
            'descripcion': 'Evento de prueba',
            'region': 'panama',
            'modalidad': 'Virtual asincrónica',
            'lms_activo': True,
            'registro_abierto': False,
            'fecha_inicio': ahora,
            'fecha_fin': ahora,
        })

    def _video(self, codigo, orden=1, **extra):
        contenido = {
            'codigo_evento': codigo,
            'orden': orden,
            'titulo': 'Video de prueba',
            'tipo': 'video',
            'url_video': VIDEO_URL,
        }
        contenido.update(extra)
        resultado = self.col_eva.insert_one(contenido)
        contenido['_id'] = resultado.inserted_id
        return contenido

    def _url_ver(self, codigo, orden=1):
        return f'/plataforma/{codigo}/{orden}'

    def _url_editar(self, codigo, orden=1):
        return f'/tablero/eventos/{codigo}/lms/{orden}/editar'

    # ------------------------------------------------------------------
    # Renderizado
    # ------------------------------------------------------------------
    def test_video_con_material_muestra_boton(self):
        codigo = PREFIJO + 'CON'
        self._evento(codigo)
        self._video(
            codigo,
            material_pdf=f'{codigo}/presentacion-{codigo}-01.pdf',
            material_pdf_nombre='Clase 1.pdf',
        )
        html = self.client.get(self._url_ver(codigo)).get_data(as_text=True)
        self.assertIn('Descargar presentación', html)
        self.assertIn(f'uploads/{codigo}/presentacion-{codigo}-01.pdf', html)
        self.assertIn('Clase 1.pdf', html)

    def test_video_sin_material_no_muestra_boton(self):
        codigo = PREFIJO + 'SIN'
        self._evento(codigo)
        self._video(codigo)
        html = self.client.get(self._url_ver(codigo)).get_data(as_text=True)
        self.assertNotIn('Descargar presentación', html)

    def test_previsualizacion_muestra_boton(self):
        codigo = PREFIJO + 'PREV'
        self._evento(codigo)
        self._video(
            codigo,
            material_pdf=f'{codigo}/presentacion-{codigo}-01.pdf',
            material_pdf_nombre='Clase 1.pdf',
        )
        html = self.client.get(
            f'/tablero/eventos/{codigo}/lms/1/previsualizar'
        ).get_data(as_text=True)
        self.assertIn('Descargar presentación', html)

    # ------------------------------------------------------------------
    # Subida desde el formulario
    # ------------------------------------------------------------------
    def test_formulario_editar_renderiza_campo_material(self):
        codigo = PREFIJO + 'FORM_EDIT'
        self._evento(codigo)
        self._video(codigo)
        respuesta = self.client.get(self._url_editar(codigo))
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn('name="material_pdf"', respuesta.get_data(as_text=True))

    def _datos_video(self, **extra):
        datos = {
            'titulo': 'Video de prueba',
            'descripcion': '',
            'tipo': 'video',
            'url_video': VIDEO_URL,
        }
        datos.update(extra)
        return datos

    def test_crear_video_con_pdf(self):
        codigo = PREFIJO + 'CREAR'
        self._evento(codigo)
        datos = self._datos_video(
            material_pdf=(io.BytesIO(PDF_BYTES), 'Clase 1.pdf')
        )
        respuesta = self.client.post(
            f'/tablero/eventos/{codigo}/lms/nuevo',
            data=datos,
            content_type='multipart/form-data',
            follow_redirects=False,
        )
        self.assertEqual(respuesta.status_code, 302)
        contenido = self.col_eva.find_one({'codigo_evento': codigo})
        self.assertTrue(contenido['material_pdf'].endswith('.pdf'))
        self.assertEqual(contenido['material_pdf_nombre'], 'Clase 1.pdf')
        self.assertTrue(os.path.exists(
            os.path.join(self.upload_dir, contenido['material_pdf'])
        ))

    def test_editar_video_sube_pdf(self):
        codigo = PREFIJO + 'EDITAR'
        self._evento(codigo)
        self._video(codigo)
        datos = self._datos_video(
            material_pdf=(io.BytesIO(PDF_BYTES), 'Clase 2.pdf')
        )
        respuesta = self.client.post(
            self._url_editar(codigo),
            data=datos,
            content_type='multipart/form-data',
            follow_redirects=False,
        )
        self.assertEqual(respuesta.status_code, 302)
        contenido = self.col_eva.find_one({'codigo_evento': codigo, 'orden': 1})
        self.assertTrue(contenido['material_pdf'].startswith(f'{codigo}/presentacion-{codigo}-'))
        self.assertTrue(contenido['material_pdf'].endswith('.pdf'))
        self.assertEqual(contenido['material_pdf_nombre'], 'Clase 2.pdf')
        self.assertTrue(os.path.exists(
            os.path.join(self.upload_dir, contenido['material_pdf'])
        ))

    def test_editar_video_conserva_material_si_no_se_toca(self):
        codigo = PREFIJO + 'CONSERVA'
        self._evento(codigo)
        ruta = f'{codigo}/presentacion-{codigo}-01.pdf'
        self._video(codigo, material_pdf=ruta, material_pdf_nombre='Clase 1.pdf')
        respuesta = self.client.post(
            self._url_editar(codigo),
            data=self._datos_video(),
            content_type='multipart/form-data',
            follow_redirects=False,
        )
        self.assertEqual(respuesta.status_code, 302)
        contenido = self.col_eva.find_one({'codigo_evento': codigo, 'orden': 1})
        self.assertEqual(contenido['material_pdf'], ruta)
        self.assertEqual(contenido['material_pdf_nombre'], 'Clase 1.pdf')

    def test_editar_video_rechaza_archivo_no_pdf(self):
        codigo = PREFIJO + 'NO_PDF'
        self._evento(codigo)
        self._video(codigo)
        datos = self._datos_video(
            material_pdf=(io.BytesIO(b'texto plano'), 'notas.txt')
        )
        respuesta = self.client.post(
            self._url_editar(codigo),
            data=datos,
            content_type='multipart/form-data',
            follow_redirects=False,
        )
        self.assertEqual(respuesta.status_code, 302)
        contenido = self.col_eva.find_one({'codigo_evento': codigo, 'orden': 1})
        self.assertNotIn('material_pdf', contenido)

    def test_copiar_lms_copia_presentacion(self):
        origen = PREFIJO + 'ORIGEN'
        destino = PREFIJO + 'DESTINO'
        self._evento(origen)
        self._evento(destino)
        self._video(
            origen,
            material_pdf=f'{origen}/presentacion-{origen}-01.pdf',
            material_pdf_nombre='Clase 1.pdf',
        )
        carpeta = os.path.join(self.upload_dir, origen)
        os.makedirs(carpeta, exist_ok=True)
        with open(
            os.path.join(carpeta, f'presentacion-{origen}-01.pdf'), 'wb'
        ) as archivo:
            archivo.write(PDF_BYTES)

        respuesta = self.client.post(
            f'/tablero/eventos/{origen}/lms/copiar',
            data={'codigo_destino': destino},
            follow_redirects=False,
        )
        self.assertEqual(respuesta.status_code, 302)
        copiado = self.col_eva.find_one(
            {'codigo_evento': destino, 'orden': 1}
        )
        self.assertTrue(
            copiado['material_pdf'].startswith(
                f'{destino}/presentacion-{destino}-'
            )
        )
        self.assertTrue(copiado['material_pdf'].endswith('.pdf'))
        self.assertEqual(copiado['material_pdf_nombre'], 'Clase 1.pdf')
        self.assertTrue(os.path.exists(
            os.path.join(self.upload_dir, copiado['material_pdf'])
        ))

    def test_editar_video_elimina_material(self):
        codigo = PREFIJO + 'ELIMINA'
        self._evento(codigo)
        self._video(
            codigo,
            material_pdf=f'{codigo}/presentacion-{codigo}-01.pdf',
            material_pdf_nombre='Clase 1.pdf',
        )
        datos = self._datos_video(eliminar_material_pdf='1')
        respuesta = self.client.post(
            self._url_editar(codigo),
            data=datos,
            content_type='multipart/form-data',
            follow_redirects=False,
        )
        self.assertEqual(respuesta.status_code, 302)
        contenido = self.col_eva.find_one({'codigo_evento': codigo, 'orden': 1})
        self.assertEqual(contenido.get('material_pdf'), '')


if __name__ == '__main__':
    unittest.main(verbosity=2)
