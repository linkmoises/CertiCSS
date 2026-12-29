"""
Test de la búsqueda server-side en /tablero/usuarios.

Verifica que _normalizar y _filtrar_usuarios:
- Coincidan ignorando acentos y mayúsculas ("jose" encuentra "José")
- Busquen contra nombres, apellidos, email, cédula y unidad ejecutora
- Sean tolerantes a campos None o ausentes
- No alteren la lista cuando q está vacía
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.usuarios import _normalizar, _filtrar_usuarios


USUARIOS = [
    {'nombres': 'José', 'apellidos': 'González', 'email': 'jgonzalez@css.gob.pa',
     'cedula': '4-202-442', 'unidad_ejecutora': 'Hospital Regional de Coclé'},
    {'nombres': 'María', 'apellidos': 'Pérez', 'email': 'mperez@css.gob.pa',
     'cedula': '8-999-1', 'unidad_ejecutora': 'Policlínica Divino Niño'},
    {'nombres': None, 'apellidos': None, 'email': 'sin.datos@css.gob.pa',
     'cedula': None, 'unidad_ejecutora': None},
]


def test_normalizar_quita_acentos_y_minusculas():
    assert _normalizar('José González') == 'jose gonzalez'
    assert _normalizar('ÑOÑO') == 'nono'
    assert _normalizar(None) == ''
    assert _normalizar(123) == ''


def test_filtrar_por_nombre_sin_acentos():
    resultado = _filtrar_usuarios(USUARIOS, 'jose')
    assert len(resultado) == 1
    assert resultado[0]['nombres'] == 'José'


def test_filtrar_por_apellido_con_acentos():
    resultado = _filtrar_usuarios(USUARIOS, 'González')
    assert len(resultado) == 1
    assert resultado[0]['apellidos'] == 'González'


def test_filtrar_por_email():
    resultado = _filtrar_usuarios(USUARIOS, 'mperez')
    assert len(resultado) == 1
    assert resultado[0]['nombres'] == 'María'


def test_filtrar_por_cedula_y_unidad():
    assert len(_filtrar_usuarios(USUARIOS, '4-202-442')) == 1
    assert len(_filtrar_usuarios(USUARIOS, 'divino niño')) == 1


def test_filtrar_campos_none_no_rompen():
    # El usuario sin datos se encuentra por su email; no lanza TypeError
    resultado = _filtrar_usuarios(USUARIOS, 'sin.datos')
    assert len(resultado) == 1

    # Buscar algo inexistente con documentos corruptos en la lista
    assert _filtrar_usuarios(USUARIOS, 'zzz-inexistente') == []


def test_q_vacia_devuelve_todos():
    assert len(_filtrar_usuarios(USUARIOS, '')) == 3
    assert len(_filtrar_usuarios(USUARIOS, '   ')) == 3
