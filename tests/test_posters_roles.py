"""
Tests de exclusividad de rol y confirmación de contraseña en el concurso de pósters.

Cubre:
- Un participante no puede registrarse como jurado en el mismo evento.
- Un jurado no puede registrarse como participante en el mismo evento.
- El mismo rol, otra cédula u otro evento no generan conflicto.
- La confirmación de contraseña debe coincidir.

Usa una colección falsa en memoria: no toca MongoDB.
"""

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.posters import (
    buscar_conflicto_rol,
    validar_confirmacion_contrasena,
)


class FakeCollection:
    """Colección mínima con find_one por igualdad de campos."""

    def __init__(self, documentos=None):
        self.documentos = list(documentos or [])

    def find_one(self, filtro):
        for doc in self.documentos:
            if all(doc.get(k) == v for k, v in filtro.items()):
                return doc
        return None


CODIGO_EVENTO = 'TEST_CONCURSO_2026'


def test_jurado_no_puede_registrarse_como_participante():
    jurados = FakeCollection([
        {'cedula': '8-888-8888', 'codigo_evento': CODIGO_EVENTO, 'rol': 'jurado_poster'},
    ])

    conflicto = buscar_conflicto_rol(jurados, CODIGO_EVENTO, '8-888-8888', 'presentador_poster')

    assert conflicto == 'jurado_poster'


def test_participante_no_puede_registrarse_como_jurado():
    participantes = FakeCollection([
        {'cedula': '8-999-9999', 'codigo_evento': CODIGO_EVENTO, 'rol': 'presentador_poster'},
    ])

    conflicto = buscar_conflicto_rol(participantes, CODIGO_EVENTO, '8-999-9999', 'jurado_poster')

    assert conflicto == 'presentador_poster'


def test_misma_cedula_en_otro_evento_no_es_conflicto():
    jurados = FakeCollection([
        {'cedula': '8-888-8888', 'codigo_evento': 'OTRO_EVENTO', 'rol': 'jurado_poster'},
    ])

    conflicto = buscar_conflicto_rol(jurados, CODIGO_EVENTO, '8-888-8888', 'presentador_poster')

    assert conflicto is None


def test_mismo_rol_no_es_conflicto():
    participantes = FakeCollection([
        {'cedula': '8-999-9999', 'codigo_evento': CODIGO_EVENTO, 'rol': 'presentador_poster'},
    ])

    conflicto = buscar_conflicto_rol(participantes, CODIGO_EVENTO, '8-999-9999', 'presentador_poster')

    assert conflicto is None


def test_otra_cedula_no_es_conflicto():
    jurados = FakeCollection([
        {'cedula': '8-888-8888', 'codigo_evento': CODIGO_EVENTO, 'rol': 'jurado_poster'},
    ])

    conflicto = buscar_conflicto_rol(jurados, CODIGO_EVENTO, '1-111-1111', 'presentador_poster')

    assert conflicto is None


def test_confirmacion_distinta_devuelve_error():
    error = validar_confirmacion_contrasena('Clave1234', 'Clave12345')

    assert error is not None
    assert 'no coinciden' in error


def test_confirmacion_igual_es_valida():
    assert validar_confirmacion_contrasena('Clave1234', 'Clave1234') is None


def test_confirmacion_vacia_devuelve_error():
    error = validar_confirmacion_contrasena('Clave1234', '')

    assert error is not None
    assert 'no coinciden' in error
