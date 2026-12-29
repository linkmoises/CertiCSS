"""
Tests de la ubicación normalizada en el registro del concurso de pósters.

Concursantes y jurados deben elegir región, unidad ejecutora y perfil
profesional de los catálogos, igual que un participante normal, para que las
estadísticas no reciban nombres de hospital escritos a mano.
"""

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.posters import validar_ubicacion


def test_ubicacion_completa_es_valida():
    assert validar_ubicacion('panama', 'Hospital Complex', 'medico_general') is None


def test_region_ausente_se_rechaza():
    error = validar_ubicacion('', 'Hospital Complex', 'medico_general')

    assert error is not None
    assert 'región' in error.lower()


def test_unidad_ausente_se_rechaza():
    error = validar_ubicacion('panama', '', 'medico_general')

    assert error is not None
    assert 'unidad' in error.lower()


def test_perfil_ausente_se_rechaza():
    error = validar_ubicacion('panama', 'Hospital Complex', '')

    assert error is not None
    assert 'perfil' in error.lower()


def test_espacios_en_blanco_no_cuentan_como_valor():
    error = validar_ubicacion('   ', 'Hospital Complex', 'medico_general')

    assert error is not None
