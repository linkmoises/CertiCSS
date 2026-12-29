"""
Registro sin OTP (`sin_otp`) para eventos presenciales y virtual sincrónico.

Cubre:
- Permiso `evento_sin_otp` en el catálogo de roles/permisos (desactivado por defecto).
- Checkbox `sin_otp` en crear/editar evento solo efectivo con el permiso, y solo
  para modalidad Presencial / Virtual sincrónica sin LMS.
- Registro de participantes sin OTP cuando el evento tiene `sin_otp` activo y
  no tiene LMS. Con LMS, sin el flag o en modalidades con preregistro se mantiene
  la validación previa.
- Los participantes registrados por esta vía siguen obligados a completar la
  encuesta de cierre para descargar el certificado, excepto Sesión Docente.
"""

import os
import sys
import importlib.util
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

from bson.objectid import ObjectId
from pymongo.mongo_client import MongoClient as _RealMongoClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import config  # noqa: E402

_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app.py"))
_spec = importlib.util.spec_from_file_location("main_app", _SRC)
main_app = importlib.util.module_from_spec(_spec)
sys.modules["main_app"] = main_app
_spec.loader.exec_module(main_app)

flask_app = main_app.app

PREFIJO = "TEST_SINOTP_"
CEDULA_PARTICIPANTE = "TEST-900-1111"


def _fake_send_file(pdf_file, **kwargs):
    return "FAKE_PDF_RESPONSE"


class TestEventoSinOtp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = flask_app
        cls.app.config["TESTING"] = True
        cls.mongo = _RealMongoClient(config.MONGO_URI)
        cls.db = cls.mongo["certi_css"]
        cls.usuarios = cls.db["usuarios"]
        cls.eventos = cls.db["eventos"]
        cls.participantes = cls.db["participantes"]
        cls.otps = cls.db["otps"]
        cls.encuestas = cls.db["encuestas_v2"]
        cls.preregistro = cls.db["preregistro"]
        cls.eva = cls.db["eva"]
        cls._rebind_globals()

    @classmethod
    def _rebind_globals(cls):
        """Asegura que la app y sus módulos compartidos usen las colecciones
        reales de este test, sin depender de otros tests que re-ejecutan app.py
        o parchean pymongo.MongoClient."""
        import app as app_pkg
        import app.auth.services as auth_services
        import app.events.services as events_services
        import app.verifica_encuesta as verifica

        cls._orig = {
            "app_pkg_usuarios": getattr(app_pkg, "collection_usuarios", None),
            "auth_usuarios": getattr(auth_services, "collection_usuarios", None),
            "ev_eventos": getattr(events_services, "_collection_eventos", None),
            "ev_participantes": getattr(events_services, "_collection_participantes", None),
            "ev_usuarios": getattr(events_services, "_collection_usuarios", None),
            "ev_preregistro": getattr(events_services, "_collection_preregistro", None),
            "ev_eva": getattr(events_services, "_collection_eva", None),
            "main_eventos": getattr(main_app, "collection_eventos", None),
            "main_participantes": getattr(main_app, "collection_participantes", None),
            "main_usuarios": getattr(main_app, "collection_usuarios", None),
            "main_otps": getattr(main_app, "collection_otps", None),
            "main_preregistro": getattr(main_app, "collection_preregistro", None),
            "main_encuestas_v2": getattr(main_app, "collection_encuestas_v2", None),
            "main_eva": getattr(main_app, "collection_eva", None),
            "ver_encuestas_v2": getattr(verifica, "collection_encuestas_v2", None),
            "ver_participantes": getattr(verifica, "collection_participantes", None),
            "ver_eventos": getattr(verifica, "collection_eventos", None),
        }
        app_pkg.collection_usuarios = cls.usuarios
        auth_services.collection_usuarios = cls.usuarios
        events_services._collection_eventos = cls.eventos
        events_services._collection_participantes = cls.participantes
        events_services._collection_usuarios = cls.usuarios
        events_services._collection_preregistro = cls.preregistro
        events_services._collection_eva = cls.eva
        main_app.collection_eventos = cls.eventos
        main_app.collection_participantes = cls.participantes
        main_app.collection_usuarios = cls.usuarios
        main_app.collection_otps = cls.otps
        main_app.collection_preregistro = cls.preregistro
        main_app.collection_encuestas_v2 = cls.encuestas
        main_app.collection_eva = cls.eva
        verifica.collection_encuestas_v2 = cls.encuestas
        verifica.collection_participantes = cls.participantes
        verifica.collection_eventos = cls.eventos

    @classmethod
    def tearDownClass(cls):
        import app as app_pkg
        import app.auth.services as auth_services
        import app.events.services as events_services
        import app.verifica_encuesta as verifica

        o = cls._orig
        app_pkg.collection_usuarios = o["app_pkg_usuarios"]
        auth_services.collection_usuarios = o["auth_usuarios"]
        events_services._collection_eventos = o["ev_eventos"]
        events_services._collection_participantes = o["ev_participantes"]
        events_services._collection_usuarios = o["ev_usuarios"]
        events_services._collection_preregistro = o["ev_preregistro"]
        events_services._collection_eva = o["ev_eva"]
        main_app.collection_eventos = o["main_eventos"]
        main_app.collection_participantes = o["main_participantes"]
        main_app.collection_usuarios = o["main_usuarios"]
        main_app.collection_otps = o["main_otps"]
        main_app.collection_preregistro = o["main_preregistro"]
        main_app.collection_encuestas_v2 = o["main_encuestas_v2"]
        main_app.collection_eva = o["main_eva"]
        verifica.collection_encuestas_v2 = o["ver_encuestas_v2"]
        verifica.collection_participantes = o["ver_participantes"]
        verifica.collection_eventos = o["ver_eventos"]

    def setUp(self):
        self.client = self.app.test_client()
        self._limpiar()

    def tearDown(self):
        self._limpiar()

    # ------------------------------------------------------------------ helpers
    def _limpiar(self):
        rx = {"$regex": f"^{PREFIJO}"}
        self.eventos.delete_many({"$or": [{"codigo": rx}, {"nombre": rx}]})
        self.participantes.delete_many({
            "$or": [
                {"codigo_evento": rx},
                {"cedula": {"$regex": "^TEST-"}},
            ]
        })
        self.encuestas.delete_many({"codigo_evento": rx})
        self.otps.delete_many({"_id": rx})
        self.usuarios.delete_many({"email": {"$regex": "^test_sinotp_"}})

    def _insert_user(self, email, rol="coordinador-local",
                     cedula="8-100-100", permisos=None):
        uid = ObjectId()
        self.usuarios.insert_one({
            "_id": uid,
            "email": email,
            "password": "x",
            "rol": rol,
            "nombres": "Test",
            "apellidos": "SinOtp",
            "cedula": cedula,
            "permisos": list(permisos) if permisos else [],
        })
        return uid

    def _login(self, uid):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(uid)
            sess["_fresh"] = True

    def _evento(self, codigo=f"{PREFIJO}EV1", **overrides):
        doc = {
            "codigo": codigo,
            "nombre": f"{PREFIJO}Evento",
            "modalidad": "Presencial",
            "estado_evento": "publicado",
            "tipo": "Curso",
            "lugar": "Aula",
            "region": "panama",
            "unidad_ejecutora": "Hospital A",
            "fecha_inicio": "2026-01-10 09:00:00",
            "fecha_fin": "2026-01-10 11:00:00",
        }
        doc.update(overrides)
        return doc

    def _form_crear(self, **overrides):
        data = {
            "nombre": f"{PREFIJO}Curso",
            "region": "panama",
            "unidad_ejecutora": "Hospital A",
            "lugar": "Aula",
            "tipo": "Curso",
            "cupos": "20",
            "carga_horaria": "2",
            "modalidad": "Presencial",
            "descripcion": "Descripción",
            "fecha_inicio": "2026-01-10T09:00",
            "fecha_fin": "2026-01-10T11:00",
            "estado_evento": "publicado",
            "timestamp": "2026-01-01 10:00:00",
        }
        data.update(overrides)
        return data

    def _form_editar(self, evento, **overrides):
        data = {
            "nombre": evento.get("nombre", f"{PREFIJO}Evento"),
            "region": evento.get("region", "panama"),
            "unidad_ejecutora": evento.get("unidad_ejecutora", "Hospital A"),
            "lugar": evento.get("lugar", "Aula"),
            "tipo": evento.get("tipo", "Curso"),
            "cupos": "20",
            "carga_horaria": "2",
            "modalidad": evento.get("modalidad", "Presencial"),
            "descripcion": "Descripción",
            "fecha_inicio": "2026-01-10T09:00",
            "fecha_fin": "2026-01-10T11:00",
            "estado_evento": "publicado",
            "timestamp": "2026-01-01 10:00:00",
        }
        data.update(overrides)
        return data

    def _post_registro(self, codigo, **extra):
        data = {
            "nombres": "Part",
            "apellidos": "SinOtp",
            "cedula": CEDULA_PARTICIPANTE,
            "rol": "participante",
            "perfil_profesional": "Médico",
            "region": "Panamá",
            "unidad": "Test",
            "codigo_evento": codigo,
        }
        data.update(extra)
        return self.client.post("/registrar", data=data, follow_redirects=False)

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return sess.get("_flashes", [])

    # ------------------------------------------------------------ permiso
    def test_permiso_evento_sin_otp_en_catalogo_y_se_persiste(self):
        admin = self._insert_user(
            "test_sinotp_admin@x.com", rol="administrador", cedula="1-1-1")
        objetivo = self._insert_user(
            "test_sinotp_objetivo@x.com", rol="coordinador-local", cedula="2-2-2")
        self._login(admin)

        resp = self.client.get("/tablero/roles-permisos")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("evento_sin_otp", resp.get_data(as_text=True))

        resp = self.client.post(
            f"/tablero/roles-permisos/actualizar/{objetivo}",
            data={"evento_sin_otp": "on"},
            follow_redirects=False,
        )
        self.assertIn(resp.status_code, (302, 303))
        doc = self.usuarios.find_one({"_id": objetivo})
        self.assertIn("evento_sin_otp", doc.get("permisos", []))

        self.client.post(
            f"/tablero/roles-permisos/actualizar/{objetivo}",
            data={},
            follow_redirects=False,
        )
        doc = self.usuarios.find_one({"_id": objetivo})
        self.assertNotIn("evento_sin_otp", doc.get("permisos", []))

    def test_permiso_no_se_asigna_por_defecto(self):
        uid = self._insert_user("test_sinotp_default@x.com", cedula="2-2-3")
        doc = self.usuarios.find_one({"_id": uid})
        self.assertEqual(doc.get("permisos"), [])

    # --------------------------------------------------------- crear evento
    def test_crear_evento_con_permiso_presencial_sin_lms_guarda_sin_otp(self):
        uid = self._insert_user(
            "test_sinotp_autor@x.com", permisos=["evento_sin_otp"])
        self._login(uid)

        resp = self.client.post(
            "/tablero/eventos/nuevo",
            data=self._form_crear(sin_otp="on"),
            follow_redirects=False,
        )
        self.assertIn(resp.status_code, (302, 303))
        ev = self.eventos.find_one(
            {"nombre": f"{PREFIJO}Curso", "creado_por": str(uid)})
        self.assertIsNotNone(ev)
        self.assertTrue(ev.get("sin_otp"))

    def test_crear_evento_virtual_sincronica_con_permiso_guarda_sin_otp(self):
        uid = self._insert_user(
            "test_sinotp_vsinc@x.com", permisos=["evento_sin_otp"])
        self._login(uid)

        self.client.post(
            "/tablero/eventos/nuevo",
            data=self._form_crear(
                nombre=f"{PREFIJO}VirtualSinc",
                modalidad="Virtual sincrónica",
                sin_otp="on",
            ),
            follow_redirects=False,
        )
        ev = self.eventos.find_one(
            {"nombre": f"{PREFIJO}VirtualSinc", "creado_por": str(uid)})
        self.assertIsNotNone(ev)
        self.assertTrue(ev.get("sin_otp"))

    def test_crear_evento_sin_permiso_ignora_checkbox(self):
        uid = self._insert_user("test_sinotp_sinperm@x.com")
        self._login(uid)

        self.client.post(
            "/tablero/eventos/nuevo",
            data=self._form_crear(nombre=f"{PREFIJO}SinPermiso", sin_otp="on"),
            follow_redirects=False,
        )
        ev = self.eventos.find_one(
            {"nombre": f"{PREFIJO}SinPermiso", "creado_por": str(uid)})
        self.assertIsNotNone(ev)
        self.assertFalse(ev.get("sin_otp"))

    def test_crear_evento_con_lms_ignora_sin_otp(self):
        uid = self._insert_user(
            "test_sinotp_lms@x.com", permisos=["evento_sin_otp"])
        self._login(uid)

        self.client.post(
            "/tablero/eventos/nuevo",
            data=self._form_crear(
                nombre=f"{PREFIJO}ConLms", lms_activo="on", sin_otp="on"),
            follow_redirects=False,
        )
        ev = self.eventos.find_one(
            {"nombre": f"{PREFIJO}ConLms", "creado_por": str(uid)})
        self.assertIsNotNone(ev)
        self.assertFalse(ev.get("sin_otp"))

    def test_crear_evento_modalidad_hibrida_ignora_sin_otp(self):
        uid = self._insert_user(
            "test_sinotp_hibrida@x.com", permisos=["evento_sin_otp"])
        self._login(uid)

        self.client.post(
            "/tablero/eventos/nuevo",
            data=self._form_crear(
                nombre=f"{PREFIJO}Hibrida",
                modalidad="Híbrida",
                sin_otp="on",
            ),
            follow_redirects=False,
        )
        ev = self.eventos.find_one(
            {"nombre": f"{PREFIJO}Hibrida", "creado_por": str(uid)})
        self.assertIsNotNone(ev)
        self.assertFalse(ev.get("sin_otp"))

    # --------------------------------------------------------- editar evento
    def test_editar_evento_sin_permiso_preserva_sin_otp(self):
        uid = self._insert_user("test_sinotp_editor_sin@x.com")
        codigo = f"{PREFIJO}EDIT1"
        evento = self._evento(
            codigo=codigo, sin_otp=True, autor=str(uid), creado_por=str(uid))
        self.eventos.insert_one(evento)
        self._login(uid)

        self.client.post(
            f"/tablero/eventos/{codigo}/editar",
            data=self._form_editar(evento),
            follow_redirects=False,
        )
        ev = self.eventos.find_one({"codigo": codigo})
        self.assertTrue(ev.get("sin_otp"))

    def test_editar_evento_con_permiso_activa_sin_otp(self):
        uid = self._insert_user(
            "test_sinotp_editor_con@x.com", permisos=["evento_sin_otp"])
        codigo = f"{PREFIJO}EDIT2"
        evento = self._evento(
            codigo=codigo, sin_otp=False, autor=str(uid), creado_por=str(uid))
        self.eventos.insert_one(evento)
        self._login(uid)

        self.client.post(
            f"/tablero/eventos/{codigo}/editar",
            data=self._form_editar(evento, sin_otp="on"),
            follow_redirects=False,
        )
        ev = self.eventos.find_one({"codigo": codigo})
        self.assertTrue(ev.get("sin_otp"))

    def test_editar_evento_al_activar_lms_limpia_sin_otp(self):
        uid = self._insert_user(
            "test_sinotp_editor_lms@x.com", permisos=["evento_sin_otp"])
        codigo = f"{PREFIJO}EDIT3"
        evento = self._evento(
            codigo=codigo, sin_otp=True, autor=str(uid), creado_por=str(uid))
        self.eventos.insert_one(evento)
        self._login(uid)

        self.client.post(
            f"/tablero/eventos/{codigo}/editar",
            data=self._form_editar(evento, sin_otp="on", lms_activo="on"),
            follow_redirects=False,
        )
        ev = self.eventos.find_one({"codigo": codigo})
        self.assertFalse(ev.get("sin_otp"))

    # ------------------------------------------------------------ formularios
    def test_checkbox_visible_solo_con_permiso(self):
        con_permiso = self._insert_user(
            "test_sinotp_visible_con@x.com", permisos=["evento_sin_otp"])
        sin_permiso = self._insert_user("test_sinotp_visible_sin@x.com")

        self._login(con_permiso)
        html = self.client.get("/tablero/eventos/nuevo").get_data(as_text=True)
        self.assertIn('name="sin_otp"', html)

        self._login(sin_permiso)
        html = self.client.get("/tablero/eventos/nuevo").get_data(as_text=True)
        self.assertNotIn('name="sin_otp"', html)

    # ------------------------------------------------------------ registro
    def test_registro_presencial_sin_otp_no_pide_otp(self):
        codigo = f"{PREFIJO}REG1"
        self.eventos.insert_one(self._evento(codigo=codigo, sin_otp=True))

        html = self.client.get(
            f"/registrar_participante/{codigo}").get_data(as_text=True)
        self.assertNotIn('name="otp"', html)

        resp = self._post_registro(codigo)
        self.assertIn(resp.status_code, (302, 303))
        self.assertFalse(
            any("OTP" in (msg or "") for _, msg in self._flashes()),
            f"Se rechazó por OTP: {self._flashes()}",
        )
        self.assertIsNotNone(self.participantes.find_one({
            "codigo_evento": codigo,
            "cedula": CEDULA_PARTICIPANTE,
        }))

    def test_registro_virtual_sincronica_sin_otp_no_pide_otp(self):
        codigo = f"{PREFIJO}REG2"
        self.eventos.insert_one(self._evento(
            codigo=codigo, modalidad="Virtual sincrónica", sin_otp=True))

        html = self.client.get(
            f"/registrar_participante/{codigo}").get_data(as_text=True)
        self.assertNotIn('name="otp"', html)

        self._post_registro(codigo)
        self.assertIsNotNone(self.participantes.find_one({
            "codigo_evento": codigo,
            "cedula": CEDULA_PARTICIPANTE,
        }))

    def test_registro_con_lms_sigue_pidiendo_otp(self):
        codigo = f"{PREFIJO}REG3"
        self.eventos.insert_one(self._evento(
            codigo=codigo, sin_otp=True, lms_activo=True))

        html = self.client.get(
            f"/registrar_participante/{codigo}").get_data(as_text=True)
        self.assertIn('name="otp"', html)

        self._post_registro(codigo)
        self.assertTrue(
            any("OTP" in (msg or "") for _, msg in self._flashes()),
            "Un evento con LMS debe seguir exigiendo OTP",
        )
        self.assertIsNone(self.participantes.find_one({
            "codigo_evento": codigo,
            "cedula": CEDULA_PARTICIPANTE,
        }))

    def test_registro_sin_flag_sigue_pidiendo_otp(self):
        codigo = f"{PREFIJO}REG4"
        self.eventos.insert_one(self._evento(codigo=codigo))

        html = self.client.get(
            f"/registrar_participante/{codigo}").get_data(as_text=True)
        self.assertIn('name="otp"', html)

        self._post_registro(codigo)
        self.assertIsNone(self.participantes.find_one({
            "codigo_evento": codigo,
            "cedula": CEDULA_PARTICIPANTE,
        }))

    def test_registro_hibrida_con_sin_otp_no_omite_preregistro(self):
        codigo = f"{PREFIJO}REG5"
        self.eventos.insert_one(self._evento(
            codigo=codigo, modalidad="Híbrida", sin_otp=True))

        self._post_registro(codigo)
        self.assertIsNone(self.participantes.find_one({
            "codigo_evento": codigo,
            "cedula": CEDULA_PARTICIPANTE,
        }))

    def test_pagina_evento_oculta_otp_si_sin_otp(self):
        codigo = f"{PREFIJO}PAGE1"
        self.eventos.insert_one(self._evento(codigo=codigo, sin_otp=True))

        with patch.object(main_app, "generate_qr_code",
                          return_value="static/uploads/x-qr.png"):
            html = self.client.get(f"/evento/{codigo}").get_data(as_text=True)

        self.assertNotIn("Código OTP", html)
        self.assertNotIn("/get-otp/", html)

    # ------------------------------------------------ encuesta de cierre
    def test_participante_sin_otp_puede_acceder_a_encuesta_de_cierre(self):
        codigo = f"{PREFIJO}ENC1"
        self.eventos.insert_one(self._evento(
            codigo=codigo, sin_otp=True, instrumento="encuesta_v2"))
        self.participantes.insert_one({
            "nanoid": f"{PREFIJO}NANOENC1",
            "cedula": CEDULA_PARTICIPANTE,
            "nombres": "Part",
            "apellidos": "SinOtp",
            "codigo_evento": codigo,
            "rol": "participante",
        })

        resp = self.client.get(
            f"/encuesta/{codigo}?cedula={CEDULA_PARTICIPANTE}")
        html = resp.get_data(as_text=True)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("no está registrada", html)
        self.assertIn('name="D1"', html)

    def test_participante_sin_otp_debe_llenar_encuesta_para_certificado(self):
        codigo = f"{PREFIJO}CERT1"
        pasado = (datetime.now() - timedelta(days=5)).strftime(
            "%Y-%m-%d %H:%M:%S")
        self.eventos.insert_one(self._evento(
            codigo=codigo,
            sin_otp=True,
            instrumento="encuesta_v2",
            certificado="fake.pdf",
            lms_activo=False,
            fecha_inicio=pasado,
            fecha_fin=pasado,
        ))
        nanoid = f"{PREFIJO}NANOCERT1"
        self.participantes.insert_one({
            "nanoid": nanoid,
            "cedula": CEDULA_PARTICIPANTE,
            "nombres": "Part",
            "apellidos": "SinOtp",
            "codigo_evento": codigo,
            "rol": "participante",
        })

        with patch.object(main_app, "generar_pdf_participante",
                          return_value="/tmp/x.pdf"), \
                patch.object(main_app, "send_file",
                             side_effect=_fake_send_file):
            resp = self.client.get(
                f"/certificado/{nanoid}", follow_redirects=False)
            self.assertEqual(resp.status_code, 302)
            self.assertIn("/buscar_certificados", resp.location)

            self.encuestas.insert_one({
                "cedula": CEDULA_PARTICIPANTE,
                "codigo_evento": codigo,
                "respuestas": {},
                "fecha": datetime.now(),
            })
            resp = self.client.get(
                f"/certificado/{nanoid}", follow_redirects=False)
            self.assertEqual(resp.status_code, 200)

    def test_sesion_docente_sin_otp_no_exige_encuesta(self):
        codigo = f"{PREFIJO}CERT2"
        pasado = (datetime.now() - timedelta(days=5)).strftime(
            "%Y-%m-%d %H:%M:%S")
        self.eventos.insert_one(self._evento(
            codigo=codigo,
            tipo="Sesión Docente",
            sin_otp=True,
            instrumento="encuesta_v2",
            certificado="fake.pdf",
            lms_activo=False,
            fecha_inicio=pasado,
            fecha_fin=pasado,
        ))
        nanoid = f"{PREFIJO}NANOCERT2"
        self.participantes.insert_one({
            "nanoid": nanoid,
            "cedula": CEDULA_PARTICIPANTE,
            "nombres": "Part",
            "apellidos": "SinOtp",
            "codigo_evento": codigo,
            "rol": "participante",
        })

        with patch.object(main_app, "generar_pdf_participante",
                          return_value="/tmp/x.pdf"), \
                patch.object(main_app, "send_file",
                             side_effect=_fake_send_file):
            resp = self.client.get(
                f"/certificado/{nanoid}", follow_redirects=False)
        self.assertEqual(resp.status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
