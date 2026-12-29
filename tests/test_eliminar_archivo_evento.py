"""
Regresión: eliminar adjuntos del evento no debe dar 500.

Causa original: url_for('editar_evento') obsoleto tras mover la ruta al
blueprint events (endpoint real: events.editar_evento). El archivo se
borraba y la BD se actualizaba, pero el redirect explotaba con BuildError.

Además: solo quien puede editar el evento puede borrar sus adjuntos.
"""

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import unittest
import importlib.util
from bson import ObjectId

from pymongo import MongoClient
from config import config

_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app.py"))
_spec = importlib.util.spec_from_file_location("main_app", _SRC)
main_app = importlib.util.module_from_spec(_spec)
sys.modules["main_app"] = main_app
_spec.loader.exec_module(main_app)

flask_app = main_app.app

COD = "TEST_DEL_EV"
AUTOR_OID = ObjectId()
AJENO_OID = ObjectId()
UPLOADS = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "static", "uploads")
)


class TestEliminarArchivoEvento(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = flask_app
        cls.app.config["TESTING"] = True
        cls.mongo_client = MongoClient(config.MONGO_URI)
        cls.db = cls.mongo_client["certi_css"]
        cls.eventos = cls.db["eventos"]
        cls.usuarios = cls.db["usuarios"]

    def setUp(self):
        self._limpiar()
        self.client = self.app.test_client()
        self.usuarios.insert_many(
            [
                {
                    "_id": AUTOR_OID,
                    "email": "autor_del@test.com",
                    "password": "x",
                    "rol": "usuario",
                    "cedula": "8-111-0001",
                    "nombres": "Autor",
                    "apellidos": "Test",
                },
                {
                    "_id": AJENO_OID,
                    "email": "ajeno_del@test.com",
                    "password": "x",
                    "rol": "usuario",
                    "cedula": "8-111-0002",
                    "nombres": "Ajeno",
                    "apellidos": "Test",
                },
            ]
        )
        self.eventos.insert_one(
            {
                "codigo": COD,
                "nombre": "Evento adjunto test",
                "autor": str(AUTOR_OID),
                "estado_evento": "publicado",
            }
        )

    def tearDown(self):
        self._limpiar()

    def _limpiar(self):
        self.eventos.delete_many({"codigo": COD})
        self.usuarios.delete_many(
            {"email": {"$in": ["autor_del@test.com", "ajeno_del@test.com"]}}
        )
        for name in (f"{COD}-afiche.jpg", f"{COD}-afiche-750.jpg"):
            try:
                os.remove(os.path.join(UPLOADS, name))
            except OSError:
                pass

    def _login_como(self, oid):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(oid)
            sess["_flashes"] = []

    def _crear_afiche(self):
        rel = os.path.join("static", "uploads", f"{COD}-afiche.jpg")
        rel750 = os.path.join("static", "uploads", f"{COD}-afiche-750.jpg")
        for rel_path in (rel, rel750):
            with open(os.path.join(UPLOADS, os.path.basename(rel_path)), "wb") as f:
                f.write(b"fake-jpg")
        self.eventos.update_one(
            {"codigo": COD},
            {"$set": {"afiche": rel, "afiche_750": rel750}},
        )
        return rel, rel750

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return list(sess.get("_flashes", []))

    # --- Tests ---

    def test_autor_elimina_sin_500(self):
        rel, rel750 = self._crear_afiche()
        self._login_como(AUTOR_OID)
        resp = self.client.post(
            f"/eliminar_archivo_evento/{COD}/afiche", follow_redirects=False
        )
        self.assertNotEqual(resp.status_code, 500, "El redirect explotó (BuildError)")
        self.assertEqual(resp.status_code, 302)
        self.assertIn(f"/eventos/{COD}/editar", resp.location)
        self.assertFalse(os.path.exists(os.path.join(UPLOADS, os.path.basename(rel))))
        self.assertFalse(os.path.exists(os.path.join(UPLOADS, os.path.basename(rel750))))
        ev = self.eventos.find_one({"codigo": COD})
        self.assertIsNone(ev.get("afiche"))
        self.assertIsNone(ev.get("afiche_750"))
        self.assertTrue(any("eliminado exitosamente" in (m or "") for _, m in self._flashes()))

    def test_usuario_ajeno_no_puede_borrar(self):
        rel, _ = self._crear_afiche()
        self._login_como(AJENO_OID)
        resp = self.client.post(
            f"/eliminar_archivo_evento/{COD}/afiche", follow_redirects=False
        )
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(os.path.exists(os.path.join(UPLOADS, os.path.basename(rel))))
        ev = self.eventos.find_one({"codigo": COD})
        self.assertEqual(ev.get("afiche"), rel)
        self.assertTrue(any("permisos" in (m or "") for _, m in self._flashes()))

    def test_anonimo_es_rechazado(self):
        resp = self.client.post(
            f"/eliminar_archivo_evento/{COD}/afiche", follow_redirects=False
        )
        self.assertIn(resp.status_code, (302, 401))
        self.assertNotEqual(resp.status_code, 500)

    def test_endpoints_de_redirect_existen(self):
        with self.app.test_request_context():
            from flask import url_for

            self.assertIn(
                f"/eventos/{COD}/editar",
                url_for("events.editar_evento", codigo_evento=COD),
            )
            url_for("events.listar_eventos")
            url_for("events.ver_evento", codigo_evento=COD)


if __name__ == "__main__":
    print("Running eliminar_archivo_evento tests...\n")
    unittest.main(verbosity=2)
