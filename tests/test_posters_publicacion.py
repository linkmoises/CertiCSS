"""
Tests de la publicación de resultados del concurso de pósters.

Cubre:
- La evaluación se considera completa solo con la matriz completa
  (todos los jurados evaluaron todos los pósters).
- Sin jurados o sin pósters no hay anuncio posible.
- Evaluaciones de jurados ajenos o de pósters fuera del concurso no cuentan.
- La publicación forzada por los responsables habilita la vista.
"""

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.posters import estado_evaluacion, resultados_visibles


P = lambda nanoid: {'nanoid': nanoid}
J = lambda cedula: {'cedula': cedula}
E = lambda nanoid, cedula: {'nanoid_poster': nanoid, 'cedula_jurado': cedula}


def test_matriz_completa_se_reconoce():
    posters = [P('n1'), P('n2')]
    jurados = [J('j1'), J('j2')]
    evaluaciones = [E('n1', 'j1'), E('n1', 'j2'), E('n2', 'j1'), E('n2', 'j2')]

    estado = estado_evaluacion(posters, jurados, evaluaciones)

    assert estado['completa'] is True
    assert estado['esperadas'] == 4
    assert estado['realizadas'] == 4
    assert estado['faltantes'] == 0


def test_una_evaluacion_faltante_bloquea_la_completitud():
    posters = [P('n1'), P('n2')]
    jurados = [J('j1'), J('j2')]
    evaluaciones = [E('n1', 'j1'), E('n1', 'j2'), E('n2', 'j1')]

    estado = estado_evaluacion(posters, jurados, evaluaciones)

    assert estado['completa'] is False
    assert estado['faltantes'] == 1


def test_una_evaluacion_por_poster_no_basta():
    """El criterio laxo dejaría publicar con un solo jurado."""
    posters = [P('n1'), P('n2')]
    jurados = [J('j1'), J('j2')]
    evaluaciones = [E('n1', 'j1'), E('n2', 'j1')]

    estado = estado_evaluacion(posters, jurados, evaluaciones)

    assert estado['completa'] is False
    assert estado['realizadas'] == 2
    assert estado['faltantes'] == 2


def test_sin_jurados_no_hay_completitud():
    estado = estado_evaluacion([P('n1')], [], [])

    assert estado['completa'] is False
    assert estado['total_jurados'] == 0


def test_sin_posters_no_hay_completitud():
    estado = estado_evaluacion([], [J('j1')], [])

    assert estado['completa'] is False
    assert estado['total_posters'] == 0


def test_evaluacion_de_jurado_ajeno_no_cuenta():
    posters = [P('n1')]
    jurados = [J('j1')]
    evaluaciones = [E('n1', 'j1'), E('n1', 'intruso')]

    estado = estado_evaluacion(posters, jurados, evaluaciones)

    assert estado['completa'] is True
    assert estado['realizadas'] == 1


def test_evaluacion_de_poster_fuera_del_concurso_no_cuenta():
    posters = [P('n1')]
    jurados = [J('j1')]
    evaluaciones = [E('n1', 'j1'), E('otro', 'j1')]

    estado = estado_evaluacion(posters, jurados, evaluaciones)

    assert estado['completa'] is True
    assert estado['realizadas'] == 1


def test_resultados_ocultos_si_no_hay_anuncio():
    estado = {'completa': False}

    assert resultados_visibles({}, estado) is False


def test_resultados_visibles_con_matriz_completa():
    estado = {'completa': True}

    assert resultados_visibles({}, estado) is True


def test_publicacion_forzada_habilita_la_vista():
    estado = {'completa': False}

    assert resultados_visibles({'resultados_publicados': True}, estado) is True


def test_publicacion_forzada_en_falso_no_habilita():
    estado = {'completa': False}

    assert resultados_visibles({'resultados_publicados': False}, estado) is False
