"""
OTP en minúsculas debe aceptarse igual que en mayúsculas.

El código mostrado es A-Z/0-9; el error más frecuente es que el
participante lo escriba en minúsculas. El backend normaliza con
.strip().upper() y el input fuerza mayúsculas en el navegador.
"""

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import unittest
import importlib.util
from datetime import datetime, timedelta

from pymongo import MongoClient
from config import config

_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app.py"))
_spec = importlib.util.spec_from_file_location("main_app", _SRC)
main_app = importlib.util.module_from_spec(_spec)
sys.modules["main_app"] = main_app
_spec.loader.exec_module(main_app)

flask_app = main_app.app

COD = "TEST_OTP_EV"
CED = "8-777-1234"


class TestOtpUppercase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = flask_app
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()
        cls.mongo_client = MongoClient(config.MONGO_URI)
        cls.db = cls.mongo_client["certi_css"]
        cls.eventos = cls.db["eventos"]
        cls.participantes = cls.db["participantes"]
        cls.otps = cls.db["otps"]

    def setUp(self):
        self._limpiar()
        # Aislar flashes de sesión entre tests (el cliente se comparte)
        with self.client.session_transaction() as sess:
            sess["_flashes"] = []
        self.eventos.insert_one(
            {
                "codigo": COD,
                "nombre": "Evento OTP test",
                "modalidad": "Presencial",
                "estado_evento": "publicado",
            }
        )
        self.otps.insert_one(
            {
                "_id": COD,
                "code": "AB12",
                "valid_until": datetime.now() + timedelta(minutes=5),
            }
        )

    def tearDown(self):
        self._limpiar()

    def _limpiar(self):
        self.eventos.delete_many({"codigo": COD})
        self.participantes.delete_many({"codigo_evento": COD})
        self.otps.delete_many({"_id": COD})

    def _post_registro(self, otp):
        return self.client.post(
            "/registrar",
            data={
                "nombres": "Test",
                "apellidos": "Otp",
                "cedula": CED,
                "rol": "participante",
                "perfil_profesional": "Médico",
                "region": "Panamá",
                "unidad": "Test",
                "codigo_evento": COD,
                "otp": otp,
            },
            follow_redirects=False,
        )

    def test_otp_minusculas_es_aceptado(self):
        resp = self._post_registro("ab12")
        with self.client.session_transaction() as sess:
            flashes = sess.get("_flashes", [])
        self.assertFalse(
            any("OTP" in (msg or "") for _, msg in flashes),
            f"OTP en minúsculas fue rechazado: {flashes}",
        )
        self.assertIsNotNone(
            self.participantes.find_one(
                {"codigo_evento": COD, "cedula": CED}
            ),
            "El participante no quedó registrado",
        )

    def test_otp_mayusculas_sigue_funcionando(self):
        self._post_registro("AB12")
        self.assertIsNotNone(
            self.participantes.find_one(
                {"codigo_evento": COD, "cedula": CED}
            )
        )

    def test_otp_incorrecto_sigue_rechazado(self):
        self._post_registro("ZZ99")
        with self.client.session_transaction() as sess:
            flashes = sess.get("_flashes", [])
        self.assertTrue(
            any("OTP" in (msg or "") for _, msg in flashes),
            "Un OTP incorrecto debería rechazarse",
        )
        self.assertIsNone(
            self.participantes.find_one(
                {"codigo_evento": COD, "cedula": CED}
            )
        )


if __name__ == "__main__":
    print("Running OTP uppercase tests...\n")
    unittest.main(verbosity=2)
