"""Tests de la lógica pura de Métricas Dinámicas (/tablero/metricas/metrica-dinamica).

Sin Mongo ni app Flask: normalización de filtros, pipelines de agregación,
procesamiento de series, gráfico matplotlib y CSV.
"""

import csv
import io
from datetime import datetime

import pytest

from app.metricas_dinamicas import (
    INDICES_EVENTOS,
    construir_csv,
    construir_match_eventos,
    construir_pipeline_grupos,
    construir_pipeline_kpis_eventos,
    construir_pipeline_kpis_participantes,
    generar_grafica_dinamica,
    normalizar_filtros,
    procesar_series,
    rango_fechas,
    totalizar_kpis_eventos,
    totalizar_kpis_participantes,
)

HOY = datetime(2026, 12, 29)


def _filtros(**params):
    return normalizar_filtros(params, hoy=HOY)


# --- Normalización de filtros ---

def test_defaults_usan_anio_actual_y_mes_inscripciones_barras():
    filtros = _filtros()
    assert filtros['anio_desde'] == 2026
    assert filtros['anio_hasta'] == 2026
    assert filtros['metrica'] == 'inscripciones'
    assert filtros['agrupacion'] == 'mes'
    assert filtros['representacion'] == 'barras'
    assert filtros['region'] == ''
    assert filtros['tipo'] == ''


def test_rango_de_anios_invalido_se_intercambia_y_fuera_de_rango_cae_a_hoy():
    filtros = _filtros(anio_desde='2025', anio_hasta='2024')
    assert (filtros['anio_desde'], filtros['anio_hasta']) == (2024, 2025)

    filtros = _filtros(anio_desde='basura', anio_hasta='2999')
    assert (filtros['anio_desde'], filtros['anio_hasta']) == (2026, 2026)


def test_rango_fechas_cubre_anios_inclusive():
    desde, hasta = rango_fechas(_filtros(anio_desde='2024', anio_hasta='2025'))
    assert desde == datetime(2024, 1, 1)
    assert hasta == datetime(2025, 12, 31, 23, 59, 59)


def test_catalogos_invalidos_se_descartan_y_validos_se_conservan():
    filtros = _filtros(tipo='Curso', modalidad='Presencial', region='cocle',
                       perfil='enfermero', rol='participante')
    assert filtros['tipo'] == 'Curso'
    assert filtros['modalidad'] == 'Presencial'
    assert filtros['region'] == 'cocle'
    assert filtros['perfil'] == 'enfermero'
    assert filtros['rol'] == 'participante'

    filtros = _filtros(tipo='Inexistente', modalidad='Rara', region='narnia',
                       perfil='con espacios', rol='root',
                       metrica='ganancias', agrupacion='color',
                       representacion='holograma')
    assert filtros['tipo'] == ''
    assert filtros['modalidad'] == ''
    assert filtros['region'] == ''
    assert filtros['perfil'] == ''
    assert filtros['rol'] == ''
    assert filtros['metrica'] == 'inscripciones'
    assert filtros['agrupacion'] == 'mes'
    assert filtros['representacion'] == 'barras'


# --- Match de eventos (mismo criterio que Nacional) ---

def test_match_eventos_excluye_borrador_y_sesion_docente_por_defecto():
    match = construir_match_eventos(_filtros())
    assert match['estado_evento'] == {'$ne': 'borrador'}
    assert match['tipo'] == {'$ne': 'Sesión Docente'}
    assert match['fecha_inicio']['$gte'] == datetime(2026, 1, 1)


def test_match_eventos_tipo_explicito_sesion_docente_se_respeta():
    match = construir_match_eventos(_filtros(tipo='Sesión Docente'))
    assert match['tipo'] == 'Sesión Docente'


def test_match_eventos_aplica_region_modalidad_y_alias_de_unidad():
    filtros = _filtros(region='colon', modalidad='Virtual sincrónica',
                       unidad_ejecutora='Hospital X')
    match = construir_match_eventos(filtros, unidad_aliases=['Hospital X', 'Hospital Viejo'])
    assert match['region'] == 'colon'
    assert match['modalidad'] == 'Virtual sincrónica'
    assert match['unidad_ejecutora'] == {'$in': ['Hospital X', 'Hospital Viejo']}


def test_match_eventos_unidad_sin_alias_va_escalar():
    match = construir_match_eventos(_filtros(unidad_ejecutora='Hospital X'))
    assert match['unidad_ejecutora'] == 'Hospital X'


# --- Pipeline de grupos (participantes con lookup a eventos) ---

def test_pipeline_grupos_une_eventos_y_filtra_por_perfil_y_rol():
    pipeline = construir_pipeline_grupos(_filtros(perfil='enfermero', rol='participante'))
    assert pipeline[0]['$lookup']['from'] == 'eventos'
    assert pipeline[1] == {'$unwind': '$evento'}
    match = pipeline[2]['$match']
    assert match['perfil'] == 'enfermero'
    assert match['rol'] == 'participante'
    assert match['evento.estado_evento'] == {'$ne': 'borrador'}
    assert match['evento.tipo'] == {'$ne': 'Sesión Docente'}


def test_pipeline_grupos_por_mes_usa_date_to_string_sobre_fecha_inicio():
    pipeline = construir_pipeline_grupos(_filtros(agrupacion='mes'))
    grupo = next(etapa['$group'] for etapa in pipeline if '$group' in etapa)
    expresion = grupo['_id']
    assert expresion == {'$dateToString': {'format': '%Y-%m', 'date': '$evento.fecha_inicio'}}


def test_pipeline_personas_unicas_deduplica_por_cedula_en_servidor():
    pipeline = construir_pipeline_grupos(_filtros(metrica='personas_unicas', agrupacion='perfil'))
    grupos = [etapa['$group'] for etapa in pipeline if '$group' in etapa]
    assert len(grupos) == 2
    assert grupos[0]['_id']['cedula'] == '$cedula'
    assert grupos[1]['valor'] == {'$sum': 1}


def test_pipeline_eventos_cuenta_codigos_distintos():
    pipeline = construir_pipeline_grupos(_filtros(metrica='eventos', agrupacion='region'))
    grupo = next(etapa['$group'] for etapa in pipeline if '$group' in etapa)
    assert grupo['_id'] == '$evento.region'
    assert grupo['codigos'] == {'$addToSet': '$codigo_evento'}


def test_pipeline_grupos_con_codigos_prefiltra_participantes_antes_del_lookup():
    pipeline = construir_pipeline_grupos(
        _filtros(), codigos_eventos=['EV1', 'EV2'])
    assert pipeline[0] == {'$match': {'codigo_evento': {'$in': ['EV1', 'EV2']}}}
    assert '$lookup' in pipeline[1]


def test_kpis_participantes_con_codigos_tambien_prefiltra():
    pipeline = construir_pipeline_kpis_participantes(
        _filtros(), codigos_eventos=[])
    assert pipeline[0] == {'$match': {'codigo_evento': {'$in': []}}}


def test_indices_eventos_incluyen_codigo_para_el_lookup():
    assert ('codigo', 'metricas_dinamicas_codigo_idx') in INDICES_EVENTOS


# --- KPIs ---

def test_kpis_eventos_suman_cupos_con_conversion_segura():
    pipeline = construir_pipeline_kpis_eventos(_filtros(anio_desde='2025', anio_hasta='2026'))
    grupo = pipeline[-1]['$group']
    assert grupo['total_eventos'] == {'$sum': 1}
    conversion = grupo['total_cupos']['$sum']['$convert']
    assert conversion['input'] == '$cupos'
    assert conversion['onError'] == 0


def test_kpis_participantes_usa_facet_para_inscripciones_y_personas():
    pipeline = construir_pipeline_kpis_participantes(_filtros(perfil='medico_general'))
    facet = pipeline[-1]['$facet']
    assert 'inscripciones' in facet
    assert 'personas' in facet


def test_totalizar_kpis_parsea_facet_y_tolera_vacios():
    assert totalizar_kpis_eventos([{'total_eventos': 3, 'total_cupos': 120}]) == {
        'total_eventos': 3, 'total_cupos': 120}
    assert totalizar_kpis_eventos([]) == {'total_eventos': 0, 'total_cupos': 0}
    assert totalizar_kpis_participantes(
        [{'inscripciones': [{'total': 50}], 'personas': [{'total': 45}]}]) == {
        'total_inscripciones': 50, 'total_personas_unicas': 45}
    assert totalizar_kpis_participantes([]) == {
        'total_inscripciones': 0, 'total_personas_unicas': 0}


# --- Series y etiquetas ---

def test_procesar_series_mes_ordena_cronologico_y_formatea_etiqueta():
    documentos = [
        {'grupo': '2026-03', 'valor': 5},
        {'grupo': '2026-01', 'valor': 9},
        {'grupo': None, 'valor': 2},
    ]
    serie = procesar_series(documentos, agrupacion='mes')
    assert [punto['etiqueta'] for punto in serie] == ['Ene 2026', 'Mar 2026', 'Sin especificar']
    assert [punto['valor'] for punto in serie] == [9, 5, 2]


def test_procesar_series_region_y_perfil_usan_etiquetas_legibles():
    documentos = [
        {'grupo': 'cocle', 'valor': 4},
        {'grupo': 'panama', 'valor': 10},
        {'grupo': '', 'valor': 1},
    ]
    serie = procesar_series(documentos, agrupacion='region')
    assert [punto['etiqueta'] for punto in serie] == [
        'Panamá Metro', 'Coclé', 'Sin especificar']

    perfiles = {'enfermero': 'Enfermera(o)'}
    serie = procesar_series(
        [{'grupo': 'enfermero', 'valor': 7}, {'grupo': 'perfil_raro', 'valor': 3}],
        agrupacion='perfil', etiquetas=perfiles)
    assert serie[0]['etiqueta'] == 'Enfermera(o)'
    assert serie[1]['etiqueta'] == 'Perfil Raro'


def test_procesar_series_ordenan_por_valor_desc_fuera_de_mes():
    documentos = [{'grupo': 'Curso', 'valor': 1}, {'grupo': 'Taller', 'valor': 8}]
    serie = procesar_series(documentos, agrupacion='tipo')
    assert [punto['etiqueta'] for punto in serie] == ['Taller', 'Curso']


# --- Gráfico y CSV ---

@pytest.mark.parametrize('representacion', ['barras', 'horizontal', 'dona', 'linea'])
def test_grafica_genera_png_data_uri(representacion):
    serie = [
        {'etiqueta': 'Ene 2026', 'valor': 9},
        {'etiqueta': 'Mar 2026', 'valor': 5},
    ]
    resultado = generar_grafica_dinamica(
        serie, 'Dinámica 2026', 'Inscripciones', representacion)
    assert resultado.startswith('data:image/png;base64,')


def test_grafica_sin_datos_retorna_none():
    assert generar_grafica_dinamica([], 'Vacío', 'Inscripciones', 'barras') is None


def test_csv_exporta_grupo_y_valor():
    serie = [
        {'etiqueta': 'Panamá Metro', 'valor': 10},
        {'etiqueta': 'Coclé', 'valor': 4},
    ]
    salida = construir_csv(serie)
    filas = list(csv.reader(io.StringIO(salida)))
    assert filas[0] == ['grupo', 'valor']
    assert filas[1] == ['Panamá Metro', '10']
    assert filas[2] == ['Coclé', '4']
