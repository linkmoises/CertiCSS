"""
Regla: con `lms_secuencial` activo en un evento, un participante solo puede
abrir el primer contenido navegable no completado (o cualquiera ya completado).
El bloqueo se aplica en el servidor, no solo en el HTML.

Reglas de completado:
- video: 50% del tiempo reproducido, acumulado entre reportes.
- texto/documento/caso_chatgpt: al abrir.
- examen: al enviar un intento (sin qbank_config, al abrir).
- tarea: al enviar la entrega (sin requiere_entrega, al abrir).
Exentos: administrador, denadoi, autor y coorganizador.

Requiere MongoDB corriendo (mongodb://localhost:27017).
Ejecutar:  ./venv/bin/python tests/test_lms_secuencial.py
"""

import importlib.util
import os
import re
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from bson.objectid import ObjectId

_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'app.py'))
_spec = importlib.util.spec_from_file_location("main_app", _SRC)
main_app = importlib.util.module_from_spec(_spec)
sys.modules["main_app"] = main_app
_spec.loader.exec_module(main_app)

from app.auth import generate_token  # noqa: E402

PREFIJO = 'TEST_SEC_'
CEDULA = '8-888-8888'
OTRA_CEDULA = '8-777-7777'
VIDEO_URL = 'https://www.youtube.com/embed/abcdefghijk'


class TestLMSSecuencial(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = main_app.app
        cls.app.config['TESTING'] = True
        cls.client = cls.app.test_client()
        cls.col_eventos = main_app.collection_eventos
        cls.col_eva = main_app.collection_eva
        cls.col_progreso = main_app.collection_progreso
        cls.col_participantes = main_app.collection_participantes
        cls.col_usuarios = main_app.collection_usuarios
        cls.col_tokens = main_app.collection_tokens
        cls.col_examenes = main_app.collection_exam_results
        cls.col_tareas = main_app.collection_tarea_entregas

    def setUp(self):
        for coleccion in (self.col_eventos, self.col_eva, self.col_progreso,
                          self.col_participantes, self.col_usuarios,
                          self.col_examenes, self.col_tareas):
            coleccion.delete_many({'$or': [
                {'codigo': {'$regex': '^' + PREFIJO}},
                {'codigo_evento': {'$regex': '^' + PREFIJO}},
            ]})
        self.col_tokens.delete_many({'cedula': {'$in': [CEDULA, OTRA_CEDULA]}})
        with self.client.session_transaction() as sess:
            sess.clear()
        self.token = generate_token(CEDULA)

    def _evento(self, codigo, secuencial=True, **extra):
        evento = {
            'codigo': codigo,
            'nombre': f'Evento {codigo}',
            'descripcion': 'Evento de prueba',
            'region': 'panama',
            'modalidad': 'Virtual asincrónica',
            'lms_activo': True,
            'lms_secuencial': secuencial,
            'registro_abierto': False,
            'fecha_inicio': datetime.now() - timedelta(days=2),
            'fecha_fin': datetime.now() + timedelta(days=30),
        }
        evento.update(extra)
        self.col_eventos.insert_one(evento)
        return evento

    def _contenido(self, codigo, orden, tipo, **extra):
        contenido = {
            'codigo_evento': codigo,
            'orden': orden,
            'titulo': f'{tipo} {orden}',
            'tipo': tipo,
        }
        if tipo == 'video':
            contenido['url_video'] = VIDEO_URL
        elif tipo == 'texto':
            contenido['contenido_texto'] = 'Texto de prueba'
        elif tipo == 'documento':
            contenido['documento'] = f'{codigo}/doc.pdf'
        elif tipo == 'examen':
            contenido['qbank_config'] = '[TESTQB preguntas=1 aleatorio=no formativo=no persistencia=no evaluable=si]'
        elif tipo == 'tarea':
            contenido['requiere_entrega'] = True
            contenido['permite_archivo'] = False
            contenido['instrucciones'] = 'Entrega de prueba'
        contenido.update(extra)
        self.col_eva.insert_one(contenido)
        return contenido

    def _url(self, codigo, orden, cedula=CEDULA):
        return f'/plataforma/{codigo}/{orden}?cedula={cedula}&token={self.token}'

    def _url_progreso(self, codigo, orden, cedula=CEDULA):
        return f'/plataforma/{codigo}/{orden}/progreso?cedula={cedula}&token={self.token}'

    def _progreso(self, codigo, cedula=CEDULA):
        return self.col_progreso.find_one({
            'codigo_evento': codigo, 'cedula_participante': str(cedula)
        })

    def _login(self, user_id):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user_id)
            sess['_fresh'] = True

    def _usuario(self, rol, cedula, **extra):
        user_id = ObjectId()
        self.col_usuarios.insert_one({
            '_id': user_id, 'email': f'{user_id}@test.local', 'password': 'x',
            'rol': rol, 'nombres': 'Staff', 'apellidos': 'Prueba',
            'cedula': cedula, **extra,
        })
        return user_id

    # ------------------------------------------------------------------
    # S2: bloqueo del siguiente contenido
    # ------------------------------------------------------------------
    def test_flag_apagado_permite_avanzar_sin_registrar_progreso(self):
        codigo = PREFIJO + 'APAGADO'
        self._evento(codigo, secuencial=False)
        self._contenido(codigo, 1, 'video')
        self._contenido(codigo, 2, 'texto')
        respuesta = self.client.get(self._url(codigo, 2), follow_redirects=False)
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(self.col_progreso.count_documents({'codigo_evento': codigo}), 0)

    def test_video_incompleto_bloquea_el_siguiente(self):
        codigo = PREFIJO + 'BLOQUEO'
        self._evento(codigo)
        self._contenido(codigo, 1, 'video')
        self._contenido(codigo, 2, 'texto')
        respuesta = self.client.get(self._url(codigo, 2), follow_redirects=False)
        self.assertEqual(respuesta.status_code, 302)
        self.assertIn(f'/plataforma/{codigo}/1', respuesta.location)

    def test_modulos_no_cuentan_como_pendientes(self):
        codigo = PREFIJO + 'MODULOS'
        self._evento(codigo)
        self._contenido(codigo, 1, 'modulo')
        self._contenido(codigo, 2, 'video')
        self._contenido(codigo, 3, 'texto')
        respuesta = self.client.get(self._url(codigo, 3), follow_redirects=False)
        self.assertEqual(respuesta.status_code, 302)
        self.assertIn(f'/plataforma/{codigo}/2', respuesta.location)

    # ------------------------------------------------------------------
    # S3: reglas de completado
    # ------------------------------------------------------------------
    def test_texto_y_documento_se_completan_al_abrir(self):
        codigo = PREFIJO + 'TEXTO'
        self._evento(codigo)
        self._contenido(codigo, 1, 'texto')
        self._contenido(codigo, 2, 'documento')
        self._contenido(codigo, 3, 'texto')

        self.assertEqual(self.client.get(self._url(codigo, 1)).status_code, 200)
        self.assertTrue(self._progreso(codigo).get('completado'))
        self.assertEqual(self.client.get(self._url(codigo, 2)).status_code, 200)
        self.assertEqual(self.client.get(self._url(codigo, 3)).status_code, 200)

    def test_video_abierto_no_se_completa(self):
        codigo = PREFIJO + 'VIDEO_ABRIR'
        self._evento(codigo)
        self._contenido(codigo, 1, 'video')
        self._contenido(codigo, 2, 'texto')
        self.assertEqual(self.client.get(self._url(codigo, 1)).status_code, 200)
        self.assertIsNone(self._progreso(codigo))
        respuesta = self.client.get(self._url(codigo, 2), follow_redirects=False)
        self.assertEqual(respuesta.status_code, 302)
        self.assertIn(f'/plataforma/{codigo}/1', respuesta.location)

    def test_video_40_por_ciento_no_desbloquea(self):
        codigo = PREFIJO + 'VIDEO_40'
        self._evento(codigo)
        self._contenido(codigo, 1, 'video')
        self._contenido(codigo, 2, 'texto')
        respuesta = self.client.post(
            self._url_progreso(codigo, 1), json={'delta': 12, 'duracion': 30}
        )
        self.assertEqual(respuesta.status_code, 200)
        self.assertFalse(respuesta.get_json()['completado'])
        self.assertEqual(
            self.client.get(self._url(codigo, 2), follow_redirects=False).status_code,
            302,
        )

    def test_video_50_por_ciento_desbloquea(self):
        codigo = PREFIJO + 'VIDEO_50'
        self._evento(codigo)
        self._contenido(codigo, 1, 'video')
        self._contenido(codigo, 2, 'texto')
        respuesta = self.client.post(
            self._url_progreso(codigo, 1), json={'delta': 15, 'duracion': 30}
        )
        self.assertEqual(respuesta.status_code, 200)
        self.assertTrue(respuesta.get_json()['completado'])
        self.assertEqual(self.client.get(self._url(codigo, 2)).status_code, 200)

    def test_video_acumula_entre_reportes(self):
        codigo = PREFIJO + 'VIDEO_ACUMULA'
        self._evento(codigo)
        self._contenido(codigo, 1, 'video')
        self._contenido(codigo, 2, 'texto')
        for _ in range(2):
            respuesta = self.client.post(
                self._url_progreso(codigo, 1),
                json={'delta': 6, 'duracion': 30},
            )
            self.assertFalse(respuesta.get_json()['completado'])
        respuesta = self.client.post(
            self._url_progreso(codigo, 1), json={'delta': 3, 'duracion': 30}
        )
        self.assertTrue(respuesta.get_json()['completado'])

    def test_examen_se_completa_con_intento_enviado(self):
        codigo = PREFIJO + 'EXAMEN'
        self._evento(codigo)
        examen = self._contenido(codigo, 1, 'examen')
        self._contenido(codigo, 2, 'texto')

        self.assertEqual(self.client.get(self._url(codigo, 1)).status_code, 200)
        respuesta = self.client.get(self._url(codigo, 2), follow_redirects=False)
        self.assertEqual(respuesta.status_code, 302)

        self.col_examenes.insert_one({
            'codigo_evento': codigo,
            'examen_id': str(examen['_id']),
            'orden_examen': 1,
            'cedula_participante': CEDULA,
            'calificacion': 50,
            'fecha_envio': datetime.now(),
        })
        self.assertEqual(self.client.get(self._url(codigo, 2)).status_code, 200)

    def test_tarea_se_completa_con_entrega_enviada(self):
        codigo = PREFIJO + 'TAREA'
        self._evento(codigo)
        tarea = self._contenido(codigo, 1, 'tarea')
        self._contenido(codigo, 2, 'texto')

        self.assertEqual(self.client.get(self._url(codigo, 1)).status_code, 200)
        respuesta = self.client.get(self._url(codigo, 2), follow_redirects=False)
        self.assertEqual(respuesta.status_code, 302)

        self.col_tareas.insert_one({
            'codigo_evento': codigo,
            'tarea_id': str(tarea['_id']),
            'orden_tarea': 1,
            'cedula_participante': CEDULA,
            'texto_entrega': 'Entrega',
            'calificacion': None,
            'fecha_entrega': datetime.now(),
        })
        self.assertEqual(self.client.get(self._url(codigo, 2)).status_code, 200)

    def test_tarea_sin_entrega_se_completa_al_abrir(self):
        codigo = PREFIJO + 'TAREA_SIN'
        self._evento(codigo)
        self._contenido(codigo, 1, 'tarea', requiere_entrega=False)
        self._contenido(codigo, 2, 'texto')
        self.assertEqual(self.client.get(self._url(codigo, 1)).status_code, 200)
        self.assertEqual(self.client.get(self._url(codigo, 2)).status_code, 200)

    # ------------------------------------------------------------------
    # S4: exentos
    # ------------------------------------------------------------------
    def test_administrador_no_esta_bloqueado(self):
        codigo = PREFIJO + 'ADMIN'
        self._evento(codigo)
        self._contenido(codigo, 1, 'video')
        self._contenido(codigo, 2, 'texto')
        admin_id = self._usuario('administrador', '1-111-1111')
        self._login(admin_id)
        self.assertEqual(self.client.get(f'/plataforma/{codigo}/2').status_code, 200)

    def test_autor_no_esta_bloqueado(self):
        codigo = PREFIJO + 'AUTOR'
        autor_id = self._usuario('coordinador-local', '2-222-2222')
        self._evento(codigo, autor=str(autor_id))
        self._contenido(codigo, 1, 'video')
        self._contenido(codigo, 2, 'texto')
        self._login(autor_id)
        self.assertEqual(self.client.get(self._url(codigo, 2)).status_code, 200)

    def test_coorganizador_no_esta_bloqueado(self):
        codigo = PREFIJO + 'COORG'
        self._evento(codigo)
        self._contenido(codigo, 1, 'video')
        self._contenido(codigo, 2, 'texto')
        coorg_id = self._usuario('coordinador-local', OTRA_CEDULA)
        self.col_participantes.insert_one({
            'codigo_evento': codigo, 'cedula': OTRA_CEDULA,
            'rol': 'coorganizador', 'nombres': 'Co', 'apellidos': 'Org',
            'nanoid': PREFIJO + 'coorg',
        })
        self._login(coorg_id)
        self.assertEqual(
            self.client.get(self._url(codigo, 2, cedula=CEDULA)).status_code, 200
        )

    # ------------------------------------------------------------------
    # S2/S5: entrada y aislamiento
    # ------------------------------------------------------------------
    def test_ver_plataforma_redirige_al_primer_pendiente(self):
        codigo = PREFIJO + 'ENTRADA'
        self._evento(codigo)
        self._contenido(codigo, 1, 'texto')
        self._contenido(codigo, 2, 'texto')
        self.assertEqual(self.client.get(self._url(codigo, 1)).status_code, 200)
        respuesta = self.client.get(
            f'/plataforma/{codigo}?cedula={CEDULA}&token={self.token}',
            follow_redirects=False,
        )
        self.assertEqual(respuesta.status_code, 302)
        self.assertIn(f'/plataforma/{codigo}/2', respuesta.location)

    def test_progreso_no_se_mezcla_entre_eventos(self):
        codigo_a = PREFIJO + 'AISLA_A'
        codigo_b = PREFIJO + 'AISLA_B'
        self._evento(codigo_a)
        self._evento(codigo_b)
        self._contenido(codigo_a, 1, 'texto')
        self._contenido(codigo_b, 1, 'video')
        self._contenido(codigo_b, 2, 'texto')
        self.assertEqual(self.client.get(self._url(codigo_a, 1)).status_code, 200)
        respuesta = self.client.get(self._url(codigo_b, 2), follow_redirects=False)
        self.assertEqual(respuesta.status_code, 302)

    def test_endpoint_progreso_rechaza_datos_invalidos(self):
        codigo = PREFIJO + 'INVALIDO'
        self._evento(codigo)
        self._contenido(codigo, 1, 'video')
        self._contenido(codigo, 2, 'texto')
        cero = self.client.post(
            self._url_progreso(codigo, 1), json={'delta': 0, 'duracion': 30}
        )
        self.assertEqual(cero.status_code, 400)
        no_video = self.client.post(
            self._url_progreso(codigo, 2), json={'delta': 5, 'duracion': 30}
        )
        self.assertEqual(no_video.status_code, 400)

    def test_token_invalido_sigue_bloqueado(self):
        codigo = PREFIJO + 'TOKEN'
        self._evento(codigo)
        self._contenido(codigo, 1, 'texto')
        respuesta = self.client.get(
            f'/plataforma/{codigo}/1?cedula={CEDULA}&token=invalido'
        )
        self.assertEqual(respuesta.status_code, 401)

    # ------------------------------------------------------------------
    # S1/S6: UI del tablero y árbol
    # ------------------------------------------------------------------
    def test_toggle_secuencial_desde_el_tablero(self):
        codigo = PREFIJO + 'TOGGLE'
        self._evento(codigo, secuencial=False)
        self._contenido(codigo, 1, 'texto')
        self._usuario('administrador', '3-333-3333')
        self._login(self.col_usuarios.find_one({'cedula': '3-333-3333'})['_id'])

        respuesta = self.client.post(
            f'/tablero/eventos/{codigo}/lms/secuencial',
            data={'lms_secuencial': '1'},
            follow_redirects=False,
        )
        self.assertEqual(respuesta.status_code, 302)
        self.assertTrue(self.col_eventos.find_one({'codigo': codigo})['lms_secuencial'])

        self.client.post(
            f'/tablero/eventos/{codigo}/lms/secuencial',
            data={},
            follow_redirects=False,
        )
        self.assertFalse(self.col_eventos.find_one({'codigo': codigo})['lms_secuencial'])

    def test_arbol_colapsa_modulos_salvo_el_actual(self):
        codigo = PREFIJO + 'COLAPSA'
        self._evento(codigo, secuencial=False)
        modulo_actual = self._contenido(codigo, 1, 'modulo')
        self._contenido(
            codigo, 2, 'texto', modulo_id=str(modulo_actual['_id'])
        )
        modulo_otro = self._contenido(codigo, 3, 'modulo')
        self._contenido(
            codigo, 4, 'texto', modulo_id=str(modulo_otro['_id'])
        )

        html = self.client.get(self._url(codigo, 2)).get_data(as_text=True)
        etiquetas = re.findall(r'<details[^>]*data-lms-nodo="[^"]+"[^>]*>', html)

        def etiqueta(nodo_id):
            return next(
                (e for e in etiquetas if f'data-lms-nodo="{nodo_id}"' in e), ''
            )

        self.assertIn(' open', etiqueta(str(modulo_actual['_id'])))
        self.assertNotIn(' open', etiqueta(str(modulo_otro['_id'])))
        self.assertIn('lms-arbol:', html)

    def test_arbol_sin_numeracion_y_resalta_examen(self):
        codigo = PREFIJO + 'ARBOL_EXAMEN'
        self._evento(codigo, secuencial=False)
        self._contenido(codigo, 1, 'texto')
        self._contenido(codigo, 2, 'examen')
        html = self.client.get(self._url(codigo, 1)).get_data(as_text=True)
        self.assertNotIn('01 - ', html)
        self.assertNotIn('02 - ', html)
        self.assertIn('Examen</span>', html)

    def test_arbol_muestra_bloqueo_y_completado(self):
        codigo = PREFIJO + 'ARBOL'
        self._evento(codigo)
        self._contenido(codigo, 1, 'video')
        self._contenido(codigo, 2, 'texto')

        html = self.client.get(self._url(codigo, 1)).get_data(as_text=True)
        self.assertIn('🔒', html)
        self.assertIn('lms-siguiente-bloqueado', html)
        self.assertIn('id="lms-video-player"', html)
        self.assertIn('enablejsapi=1', html)
        self.assertIn('lms-video-progreso', html)

        self.client.post(
            self._url_progreso(codigo, 1), json={'delta': 15, 'duracion': 30}
        )
        html = self.client.get(self._url(codigo, 1)).get_data(as_text=True)
        self.assertIn('✔', html)
        self.assertNotIn('🔒', html)


if __name__ == '__main__':
    unittest.main(verbosity=2)
