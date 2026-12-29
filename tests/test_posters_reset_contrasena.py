"""
Tests de permisos y validación para el restablecimiento de contraseñas del concurso.

Cubre:
- Quién puede gestionar el concurso: administrador, DENADOI, creador,
  organizador y coorganizador.
- Un usuario ajeno no puede.
- La nueva contraseña exige coincidencia y longitud mínima.

Usa colecciones y usuarios falsos: no toca MongoDB.
"""

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.posters import (
    puede_gestionar_concurso,
    validar_nueva_contrasena,
    LONGITUD_MINIMA_CONTRASENA,
)


class FakeCollection:
    """Colección mínima con find_one que soporta {'$in': [...]}."""

    def __init__(self, documentos=None):
        self.documentos = list(documentos or [])

    def find_one(self, filtro):
        for doc in self.documentos:
            if _coincide(doc, filtro):
                return doc
        return None


def _coincide(doc, filtro):
    for clave, esperado in filtro.items():
        valor = doc.get(clave)
        if isinstance(esperado, dict) and '$in' in esperado:
            if valor not in esperado['$in']:
                return False
        elif valor != esperado:
            return False
    return True


class FakeUsuario:
    def __init__(self, rol, id='u1', cedula=''):
        self.rol = rol
        self.id = id
        self.cedula = cedula
        self.is_authenticated = True


EVENTO = {'codigo': 'EV1', 'autor': 'creador-id'}


def test_administrador_puede_gestionar():
    assert puede_gestionar_concurso(EVENTO, 'EV1', FakeUsuario('administrador'), FakeCollection())


def test_denadoi_puede_gestionar():
    assert puede_gestionar_concurso(EVENTO, 'EV1', FakeUsuario('denadoi'), FakeCollection())


def test_creador_puede_gestionar():
    assert puede_gestionar_concurso(EVENTO, 'EV1', FakeUsuario('participante', id='creador-id'), FakeCollection())


def test_organizador_puede_gestionar():
    participantes = FakeCollection([
        {'codigo_evento': 'EV1', 'cedula': '8-111-1111', 'rol': 'organizador'},
    ])
    usuario = FakeUsuario('participante', id='otro', cedula='8-111-1111')

    assert puede_gestionar_concurso(EVENTO, 'EV1', usuario, participantes)


def test_coorganizador_puede_gestionar():
    participantes = FakeCollection([
        {'codigo_evento': 'EV1', 'cedula': '8-222-2222', 'rol': 'coorganizador'},
    ])
    usuario = FakeUsuario('participante', id='otro', cedula='8-222-2222')

    assert puede_gestionar_concurso(EVENTO, 'EV1', usuario, participantes)


def test_usuario_ajeno_no_puede_gestionar():
    participantes = FakeCollection([
        {'codigo_evento': 'EV1', 'cedula': '8-333-3333', 'rol': 'participante'},
    ])
    usuario = FakeUsuario('participante', id='otro', cedula='8-333-3333')

    assert not puede_gestionar_concurso(EVENTO, 'EV1', usuario, participantes)


def test_organizador_de_otro_evento_no_puede_gestionar():
    participantes = FakeCollection([
        {'codigo_evento': 'EV_OTRO', 'cedula': '8-444-4444', 'rol': 'organizador'},
    ])
    usuario = FakeUsuario('participante', id='otro', cedula='8-444-4444')

    assert not puede_gestionar_concurso(EVENTO, 'EV1', usuario, participantes)


def test_contrasena_corta_es_rechazada():
    corta = 'a' * (LONGITUD_MINIMA_CONTRASENA - 1)

    error = validar_nueva_contrasena(corta, corta)

    assert error is not None
    assert 'caracteres' in error


def test_contrasena_larga_valida_pasa():
    valida = 'a' * LONGITUD_MINIMA_CONTRASENA

    assert validar_nueva_contrasena(valida, valida) is None


def test_contrasenas_distintas_son_rechazadas():
    valida = 'Clave1234'

    error = validar_nueva_contrasena(valida, 'Clave9999')

    assert error is not None
    assert 'no coinciden' in error
