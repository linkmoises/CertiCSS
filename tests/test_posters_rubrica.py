"""
Tests de la rúbrica del concurso de pósters.

Cubre:
- Ponderación publicada: Contenido 60%, Presentación visual 20%, Oral 20%.
- Validación de puntuaciones: cada criterio obligatorio, entero y entre 1 y 10.
- Recalculo de evaluaciones antiguas guardadas con la fórmula anterior.

Sin MongoDB: helpers puros.
"""

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.posters import (
    CRITERIOS_PUNTUACION,
    PUNTUACION_MINIMA,
    PUNTUACION_MAXIMA,
    validar_puntuaciones,
    calcular_puntuacion_final,
    componentes_ponderados,
    puntuacion_de_evaluacion,
    recalcular_puntuaciones,
)


def notas(**cambios):
    base = {criterio: 10 for criterio in CRITERIOS_PUNTUACION}
    base.update(cambios)
    return base


# --- Ponderación 60 / 20 / 20 ---

def test_todo_perfecto_da_diez():
    assert calcular_puntuacion_final(notas()) == 10


def test_todo_minimo_da_uno():
    assert calcular_puntuacion_final(notas(**{c: 1 for c in CRITERIOS_PUNTUACION})) == 1


def test_contenido_perfecto_y_resto_minimo_da_6_4():
    """60% de 10 + 20% de 1 + 20% de 1 = 6.0 + 0.2 + 0.2."""
    valores = notas(**{
        'diseno_organizacion': 1, 'imagenes_graficos': 1,
        'claridad_comunicacion': 1, 'dominio_tema': 1,
    })

    assert round(calcular_puntuacion_final(valores), 4) == 6.4


def test_visual_perfecto_y_resto_minimo_da_2_8():
    """60% de 1 + 20% de 10 + 20% de 1 = 0.6 + 2.0 + 0.2."""
    valores = notas(**{
        'introduccion_objetivos': 1, 'metodologia': 1,
        'resultados': 1, 'conclusiones': 1,
        'claridad_comunicacion': 1, 'dominio_tema': 1,
    })

    assert round(calcular_puntuacion_final(valores), 4) == 2.8


def test_la_formula_anterior_no_se_usa():
    """Un reparto en tercios daría 4.0 en el caso de contenido perfecto."""
    valores = notas(**{
        'diseno_organizacion': 1, 'imagenes_graficos': 1,
        'claridad_comunicacion': 1, 'dominio_tema': 1,
    })

    assert calcular_puntuacion_final(valores) != 4.0


def test_aportes_por_bloque_sobre_6_2_2():
    """Los bloques se guardan ponderados: 6.0, 2.0 y 2.0 como muestra el panel."""
    contenido, visual, oral = componentes_ponderados(notas())

    assert (contenido, visual, oral) == (6.0, 2.0, 2.0)


def test_los_aportes_suman_la_puntuacion_final():
    for caso in (notas(), notas(resultados=4, dominio_tema=7), notas(**{c: 3 for c in CRITERIOS_PUNTUACION})):
        assert round(sum(componentes_ponderados(caso)), 10) == round(calcular_puntuacion_final(caso), 10)


def test_recalcular_corrige_aportes_y_final_de_un_documento_antiguo():
    """Documento guardado con la fórmula vieja: promedios 10/1/1 y final 4.0."""
    evaluacion = notas(**{
        'diseno_organizacion': 1, 'imagenes_graficos': 1,
        'claridad_comunicacion': 1, 'dominio_tema': 1,
        'contenido_score': 10.0, 'presentacion_visual_score': 1.0,
        'presentacion_oral_score': 1.0, 'puntuacion_final': 4.0,
    })

    recalcular_puntuaciones([evaluacion])

    assert evaluacion['contenido_score'] == 6.0
    assert evaluacion['presentacion_visual_score'] == 0.2
    assert evaluacion['presentacion_oral_score'] == 0.2
    assert round(evaluacion['puntuacion_final'], 4) == 6.4


# --- Validación de rango y obligatoriedad ---

def test_puntuaciones_validas_se_aceptan():
    valores, error = validar_puntuaciones({c: 7 for c in CRITERIOS_PUNTUACION})

    assert error is None
    assert valores == {c: 7 for c in CRITERIOS_PUNTUACION}


def test_puntuacion_por_encima_de_la_escala_se_rechaza():
    datos = {c: 5 for c in CRITERIOS_PUNTUACION}
    datos['introduccion_objetivos'] = PUNTUACION_MAXIMA + 1

    valores, error = validar_puntuaciones(datos)

    assert valores is None
    assert error is not None


def test_puntuacion_fuera_de_escala_extrema_se_rechaza():
    datos = {c: 5 for c in CRITERIOS_PUNTUACION}
    datos['resultados'] = 999

    _, error = validar_puntuaciones(datos)

    assert error is not None


def test_puntuacion_cero_se_rechaza():
    datos = {c: 5 for c in CRITERIOS_PUNTUACION}
    datos['metodologia'] = 0

    _, error = validar_puntuaciones(datos)

    assert error is not None


def test_criterio_ausente_se_rechaza():
    datos = {c: 5 for c in CRITERIOS_PUNTUACION}
    del datos['dominio_tema']

    _, error = validar_puntuaciones(datos)

    assert error is not None


def test_valor_no_numerico_se_rechaza_sin_excepcion():
    datos = {c: 5 for c in CRITERIOS_PUNTUACION}
    datos['conclusiones'] = 'diez'

    valores, error = validar_puntuaciones(datos)

    assert valores is None
    assert error is not None


def test_limites_de_la_escala_se_aceptan():
    datos = {c: PUNTUACION_MINIMA for c in CRITERIOS_PUNTUACION}
    _, error = validar_puntuaciones(datos)
    assert error is None

    datos = {c: PUNTUACION_MAXIMA for c in CRITERIOS_PUNTUACION}
    _, error = validar_puntuaciones(datos)
    assert error is None


# --- Recalculo de evaluaciones guardadas ---

def test_evaluacion_antigua_se_recalcula_con_la_rubrica_correcta():
    """Documento con puntuacion_final vieja (4.0) y criterios crudos correctos."""
    evaluacion = notas(**{
        'diseno_organizacion': 1, 'imagenes_graficos': 1,
        'claridad_comunicacion': 1, 'dominio_tema': 1,
        'puntuacion_final': 4.0,
    })

    assert round(puntuacion_de_evaluacion(evaluacion), 4) == 6.4


def test_evaluacion_sin_criterios_crudos_usa_el_valor_guardado():
    """Documentos muy antiguos sin los ocho criterios no rompen el cálculo."""
    evaluacion = {'puntuacion_final': 7.5}

    assert puntuacion_de_evaluacion(evaluacion) == 7.5


def test_evaluacion_sin_datos_devuelve_cero():
    assert puntuacion_de_evaluacion({}) == 0
