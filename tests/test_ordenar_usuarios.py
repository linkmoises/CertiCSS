"""
Test de regresión para el ordenamiento de usuarios en /tablero/usuarios.

Verifica que _ordenar_usuarios no lanza TypeError cuando existen documentos
con campos nombres/apellidos/unidad_ejecutora en None o ausentes
(caso real de producción del 2026-08-25).
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.usuarios import _ordenar_usuarios


def test_ordenar_con_valores_none():
    """Un documento con None en apellidos/nombres no debe romper el ordenamiento."""
    usuarios = [
        {'rol': 'coordinador-administrativo', 'apellidos': 'Pérez', 'nombres': 'Ana'},
        {'rol': 'simulacion', 'apellidos': None, 'nombres': None},
        {'rol': 'coordinador-local', 'region': 'css01', 'apellidos': 'Gómez', 'nombres': 'Luis'},
        {'rol': 'denadoi', 'jefe': True, 'apellidos': None, 'nombres': 'Jefe'},
    ]

    resultado = _ordenar_usuarios(usuarios)

    assert len(resultado) == 4
    # DENADOI jefe primero; en administrativos, None ordena como '' (antes de 'Pérez')
    assert resultado[0]['nombres'] == 'Jefe'
    assert resultado[-2]['apellidos'] is None
    assert resultado[-1]['apellidos'] == 'Pérez'


def test_ordenar_con_claves_ausentes():
    """Documentos sin las claves de ordenamiento tampoco deben romper nada."""
    usuarios = [
        {'rol': 'simulacion'},
        {'rol': 'coordinador-administrativo'},
        {'rol': 'subdirector-docencia', 'region': 'css01'},
        {'rol': 'denadoi'},
    ]

    resultado = _ordenar_usuarios(usuarios)

    assert len(resultado) == 4
    roles = [u['rol'] for u in resultado]
    assert roles == ['denadoi', 'subdirector-docencia', 'simulacion', 'coordinador-administrativo']


def test_orden_por_apellidos_dentro_de_grupo():
    """Dentro de un grupo, se ordena por apellidos; los None van primero."""
    usuarios = [
        {'rol': 'coordinador-administrativo', 'apellidos': 'Zúñiga', 'nombres': 'B'},
        {'rol': 'coordinador-administrativo', 'apellidos': None, 'nombres': 'A'},
        {'rol': 'coordinador-administrativo', 'apellidos': 'Alba', 'nombres': 'C'},
    ]

    resultado = _ordenar_usuarios(usuarios)
    apellidos = [u.get('apellidos') for u in resultado]

    assert apellidos[0] is None
    assert apellidos[1] == 'Alba'
    assert apellidos[2] == 'Zúñiga'


def test_region_con_unidad_ejecutora_none():
    """unidad_ejecutora None en usuarios regionales no debe romper el sort."""
    usuarios = [
        {'rol': 'coordinador-local', 'region': 'css01', 'unidad_ejecutora': None, 'apellidos': 'B', 'nombres': ''},
        {'rol': 'coordinador-regional', 'region': 'css01', 'apellidos': None, 'nombres': None},
        {'rol': 'coordinador-departamental', 'region': 'css01', 'apellidos': 'A', 'nombres': ''},
    ]

    resultado = _ordenar_usuarios(usuarios)

    assert len(resultado) == 3
    # El coordinador regional va primero dentro de su región
    assert resultado[0]['rol'] == 'coordinador-regional'
