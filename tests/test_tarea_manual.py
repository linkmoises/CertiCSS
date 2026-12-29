"""
Tests para la actividad de calificación manual (tipo=tarea) del LMS.

- Permisos: autor, coorganizador con cuenta, admin/denadoi pueden calificar;
  participantes y anónimos no.
- La tarea cuenta como sumativa: aprueba con >=80 y bloquea el certificado.
- Match de entregas por tarea_id estable con fallback a orden_tarea.
"""

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from pymongo import MongoClient
from config import config

from app.plataforma import (
    UMBRAL_APROBACION,
    estado_tareas_evento,
    progreso_lms,
    puede_calificar_evento,
)

COD = "TEST_TAREA_X1"
CED_COORG = "8-111-1111"
CED_PART = "8-222-2222"
AUTOR_ID = "autor-test-1"


def fake_user(rol="participante", uid="x", cedula=None, auth=True):
    return SimpleNamespace(
        is_authenticated=auth, rol=rol, id=uid, cedula=cedula, permisos=[]
    )


class TestTareaManual(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mongo_client = MongoClient(config.MONGO_URI)
        cls.db = cls.mongo_client["certi_css"]
        cls.eventos = cls.db["eventos"]
        cls.eva = cls.db["eva"]
        cls.participantes = cls.db["participantes"]
        cls.entregas = cls.db["tarea_entregas"]

    def setUp(self):
        self._limpiar()
        self.eventos.insert_one(
            {
                "codigo": COD,
                "nombre": "Evento tarea test",
                "autor": AUTOR_ID,
                "lms_activo": True,
                "modalidad": "Virtual asincrónica",
            }
        )
        res = self.eva.insert_one(
            {
                "codigo_evento": COD,
                "orden": 1,
                "titulo": "Tarea test",
                "descripcion": "d",
                "tipo": "tarea",
                "requiere_entrega": False,
                "permite_archivo": False,
                "instrucciones": "Haz algo",
                "modulo_id": None,
                "submodulo_id": None,
            }
        )
        self.tarea_id = str(res.inserted_id)
        self.participantes.insert_many(
            [
                {
                    "codigo_evento": COD,
                    "cedula": CED_COORG,
                    "rol": "coorganizador",
                    "nombres": "Co",
                    "apellidos": "Org",
                },
                {
                    "codigo_evento": COD,
                    "cedula": CED_PART,
                    "rol": "participante",
                    "nombres": "Part",
                    "apellidos": "Ipante",
                    "nanoid": "test_tarea_nanoid",
                },
            ]
        )

    def tearDown(self):
        self._limpiar()

    def _limpiar(self):
        self.eventos.delete_many({"codigo": COD})
        self.eva.delete_many({"codigo_evento": COD})
        self.participantes.delete_many({"codigo_evento": COD})
        self.entregas.delete_many({"codigo_evento": COD})

    def _evento(self):
        return self.eventos.find_one({"codigo": COD})

    # --- Permisos ---

    def test_umbral_80(self):
        self.assertEqual(UMBRAL_APROBACION, 80)

    def test_autor_puede_calificar(self):
        with patch(
            "app.plataforma.current_user",
            fake_user(rol="usuario", uid=AUTOR_ID, cedula="8-999-9999"),
        ):
            self.assertTrue(puede_calificar_evento(self._evento()))

    def test_coorganizador_con_cuenta_puede_calificar(self):
        with patch(
            "app.plataforma.current_user",
            fake_user(rol="usuario", uid="otro-id", cedula=CED_COORG),
        ):
            self.assertTrue(puede_calificar_evento(self._evento()))

    def test_participante_no_puede_calificar(self):
        with patch(
            "app.plataforma.current_user",
            fake_user(rol="usuario", uid="otro-id", cedula=CED_PART),
        ):
            self.assertFalse(puede_calificar_evento(self._evento()))

    def test_anonimo_no_puede_calificar(self):
        with patch(
            "app.plataforma.current_user", fake_user(auth=False)
        ):
            self.assertFalse(puede_calificar_evento(self._evento()))

    def test_admin_y_denadoi_pueden_calificar(self):
        for rol in ("administrador", "denadoi"):
            with patch(
                "app.plataforma.current_user",
                fake_user(rol=rol, uid="z", cedula="8-000-0000"),
            ):
                self.assertTrue(
                    puede_calificar_evento(self._evento()), f"rol {rol}"
                )

    # --- Estado y progreso ---

    def test_sin_entrega_no_hay_calificacion(self):
        tareas, por = estado_tareas_evento(COD, CED_PART)
        self.assertEqual(len(tareas), 1)
        self.assertIsNone(por[self.tarea_id])

    def test_nota_79_no_aprueba_ni_libera_certificado(self):
        self.entregas.insert_one(
            {
                "codigo_evento": COD,
                "tarea_id": self.tarea_id,
                "orden_tarea": 1,
                "cedula_participante": CED_PART,
                "calificacion": 79,
                "feedback": "Casi",
                "estado": "calificado",
            }
        )
        prog = progreso_lms(COD, CED_PART, self._evento())
        self.assertEqual(prog["total_tareas"], 1)
        self.assertEqual(prog["aprobadas_tareas"], 0)
        self.assertFalse(prog["todos_aprobados"])
        self.assertFalse(prog["certificado_disponible"])

    def test_nota_80_aprueba_y_libera_certificado(self):
        self.entregas.insert_one(
            {
                "codigo_evento": COD,
                "tarea_id": self.tarea_id,
                "orden_tarea": 1,
                "cedula_participante": CED_PART,
                "calificacion": 80,
                "feedback": "Bien",
                "estado": "calificado",
            }
        )
        prog = progreso_lms(COD, CED_PART, self._evento())
        self.assertEqual(prog["aprobadas_tareas"], 1)
        self.assertTrue(prog["todos_aprobados"])
        self.assertTrue(prog["certificado_disponible"])

    def test_fallback_por_orden_para_historicos(self):
        self.entregas.insert_one(
            {
                "codigo_evento": COD,
                "tarea_id": None,
                "orden_tarea": 1,
                "cedula_participante": CED_PART,
                "calificacion": 90,
                "feedback": "",
                "estado": "calificado",
            }
        )
        _, por = estado_tareas_evento(COD, CED_PART)
        self.assertIsNotNone(por[self.tarea_id])
        self.assertEqual(por[self.tarea_id]["calificacion"], 90)

    def test_entrega_de_otro_participante_no_se_filtra(self):
        self.entregas.insert_one(
            {
                "codigo_evento": COD,
                "tarea_id": self.tarea_id,
                "orden_tarea": 1,
                "cedula_participante": CED_COORG,
                "calificacion": 100,
                "feedback": "",
                "estado": "calificado",
            }
        )
        _, por = estado_tareas_evento(COD, CED_PART)
        self.assertIsNone(por[self.tarea_id])


if __name__ == "__main__":
    print("Running tarea manual tests...\n")
    unittest.main(verbosity=2)
