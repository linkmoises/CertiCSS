"""
Tests de las etiquetas de rol legibles para el usuario.

Los roles internos de los concursos de póster (presentador_poster,
jurado_poster) no deben mostrarse crudos en pantalla ni en certificados.
"""

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.helpers import etiqueta_rol


def test_presentador_poster_se_muestra_como_concursante():
    assert etiqueta_rol('presentador_poster') == 'Concursante'


def test_jurado_poster_se_muestra_como_jurado():
    assert etiqueta_rol('jurado_poster') == 'Jurado'


def test_los_demas_roles_no_cambian():
    for rol in ('participante', 'ponente', 'tallerista', 'instructor',
                'organizador', 'coorganizador', 'apoyo operativo'):
        assert etiqueta_rol(rol) == rol


def test_rol_desconocido_se_devuelve_tal_cual():
    assert etiqueta_rol('rol_nuevo') == 'rol_nuevo'


def test_rol_vacio_no_rompe():
    assert etiqueta_rol(None) == ''
    assert etiqueta_rol('') == ''
