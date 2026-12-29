###
### Métricas dinámicas: filtros, agregaciones Mongo y gráfico del tablero
### en /tablero/metricas/metrica-dinamica. Sin estado ni acceso a Flask:
### la ruta en app.py resuelve la unidad (alias) y pasa las etiquetas.
###

import base64
import csv
import io
import re
from datetime import datetime

import matplotlib

matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402

from app.unidades_data import REGION_LABEL  # noqa: E402

ANIO_MINIMO = 2000
SIN_ESPECIFICAR = 'Sin especificar'

METRICAS = {
    'inscripciones': 'Inscripciones',
    'personas_unicas': 'Personas únicas',
    'eventos': 'Eventos',
}

AGRUPACIONES = {
    'mes': 'Tiempo (mes)',
    'region': 'Provincia / Región',
    'unidad_ejecutora': 'Unidad ejecutora',
    'perfil': 'Perfil profesional',
    'tipo': 'Tipo de evento',
    'modalidad': 'Modalidad',
    'rol': 'Rol',
}

REPRESENTACIONES = {
    'barras': 'Barras',
    'horizontal': 'Ranking horizontal',
    'dona': 'Dona',
    'linea': 'Línea de tiempo',
}

# Mismos catálogos controlados de los formularios de evento/registro.
TIPOS_EVENTO = [
    'Congreso', 'Curso', 'Diplomado', 'Jornada', 'Inducción', 'Mesa Redonda',
    'Reunión', 'Seminario', 'Seminario-Taller', 'Sesión Docente', 'Simposio',
    'Taller', 'Graduación',
]

MODALIDADES = [
    'Presencial', 'Híbrida', 'Virtual asincrónica', 'Virtual sincrónica',
]

ROLES = {
    'participante': 'Participante',
    'ponente': 'Ponente',
    'tallerista': 'Tallerista',
    'instructor': 'Instructor',
    'coorganizador': 'Coorganizador',
}


def filas_distribucion_roles(conteos):
    """Filas {rol, etiqueta, total, porcentaje} para un cuadro por rol.

    `conteos` mapea el rol del participante en el evento a su cantidad.
    Ordena por total descendente y etiqueta ascendente ante empates;
    el rol ausente cuenta como «Sin especificar». Puro, sin Mongo.
    """
    if not conteos:
        return []
    normalizados = {}
    for rol, total in conteos.items():
        clave = (rol or '').strip() or None
        normalizados[clave] = normalizados.get(clave, 0) + (total or 0)
    gran_total = sum(normalizados.values())
    if gran_total <= 0:
        return []
    filas = []
    for rol, total in normalizados.items():
        if rol is None:
            etiqueta = SIN_ESPECIFICAR
        elif rol in ROLES:
            etiqueta = ROLES[rol]
        else:
            etiqueta = rol.replace('_', ' ').capitalize()
        filas.append({
            'rol': rol,
            'etiqueta': etiqueta,
            'total': total,
            'porcentaje': round(total * 100 / gran_total, 1),
        })
    filas.sort(key=lambda f: (-f['total'], f['etiqueta']))
    return filas

MESES = ['Ene', 'Feb', 'Mar', 'Abr', 'May', 'Jun',
         'Jul', 'Ago', 'Sep', 'Oct', 'Nov', 'Dic']

COLOR_BARRAS = '#0058A6'
_PERFIL_RE = re.compile(r'^[a-z0-9_]+$')


def _anio(valor, defecto):
    try:
        anio = int(valor)
    except (TypeError, ValueError):
        return defecto
    return anio


def normalizar_filtros(params, hoy=None):
    """Valida los parámetros GET y devuelve el diccionario de filtros."""
    params = params or {}
    hoy = hoy or datetime.now()
    anio_actual = hoy.year

    anio_desde = _anio(params.get('anio_desde'), anio_actual)
    anio_hasta = _anio(params.get('anio_hasta'), anio_actual)
    if not (ANIO_MINIMO <= anio_desde <= anio_actual):
        anio_desde = anio_actual
    if not (ANIO_MINIMO <= anio_hasta <= anio_actual):
        anio_hasta = anio_actual
    if anio_desde > anio_hasta:
        anio_desde, anio_hasta = anio_hasta, anio_desde

    tipo = (params.get('tipo') or '').strip()
    modalidad = (params.get('modalidad') or '').strip()
    region = (params.get('region') or '').strip()
    perfil = (params.get('perfil') or '').strip()
    rol = (params.get('rol') or '').strip()

    metrica = params.get('metrica') or 'inscripciones'
    agrupacion = params.get('agrupacion') or 'mes'
    representacion = params.get('representacion') or 'barras'

    return {
        'anio_desde': anio_desde,
        'anio_hasta': anio_hasta,
        'region': region if region in REGION_LABEL else '',
        'unidad_ejecutora': (params.get('unidad_ejecutora') or '').strip()[:200],
        'tipo': tipo if tipo in TIPOS_EVENTO else '',
        'modalidad': modalidad if modalidad in MODALIDADES else '',
        'perfil': perfil if perfil and _PERFIL_RE.match(perfil) else '',
        'rol': rol if rol in ROLES else '',
        'metrica': metrica if metrica in METRICAS else 'inscripciones',
        'agrupacion': agrupacion if agrupacion in AGRUPACIONES else 'mes',
        'representacion': (
            representacion if representacion in REPRESENTACIONES else 'barras'
        ),
    }


def rango_fechas(filtros):
    return (
        datetime(filtros['anio_desde'], 1, 1),
        datetime(filtros['anio_hasta'], 12, 31, 23, 59, 59),
    )


def construir_match_eventos(filtros, unidad_aliases=None):
    """Mismo criterio que Nacional: sin borradores ni Sesión Docente,
    salvo que el tipo elegido sea explícitamente Sesión Docente."""
    desde, hasta = rango_fechas(filtros)
    match = {
        'fecha_inicio': {'$gte': desde, '$lte': hasta},
        'estado_evento': {'$ne': 'borrador'},
    }
    if filtros.get('tipo'):
        match['tipo'] = filtros['tipo']
    else:
        match['tipo'] = {'$ne': 'Sesión Docente'}
    if filtros.get('region'):
        match['region'] = filtros['region']
    if filtros.get('modalidad'):
        match['modalidad'] = filtros['modalidad']
    if filtros.get('unidad_ejecutora'):
        if unidad_aliases:
            match['unidad_ejecutora'] = {'$in': list(unidad_aliases)}
        else:
            match['unidad_ejecutora'] = filtros['unidad_ejecutora']
    return match


def _match_participantes(filtros):
    match = {}
    if filtros.get('perfil'):
        match['perfil'] = filtros['perfil']
    if filtros.get('rol'):
        match['rol'] = filtros['rol']
    return match


def _match_con_evento(filtros, unidad_aliases=None):
    match_evento = {
        f'evento.{campo}': valor
        for campo, valor in construir_match_eventos(filtros, unidad_aliases).items()
    }
    return {**match_evento, **_match_participantes(filtros)}


def _pipeline_base(filtros, unidad_aliases=None, codigos_eventos=None):
    pipeline = []
    if codigos_eventos is not None:
        # Prefiltro por los eventos que ya cumplieron el match: evita que el
        # $lookup recorra todos los participantes históricos.
        pipeline.append(
            {'$match': {'codigo_evento': {'$in': list(codigos_eventos)}}})
    pipeline += [
        {'$lookup': {
            'from': 'eventos',
            'localField': 'codigo_evento',
            'foreignField': 'codigo',
            'as': 'evento',
        }},
        {'$unwind': '$evento'},
        {'$match': _match_con_evento(filtros, unidad_aliases)},
    ]
    return pipeline


def expresion_agrupacion(agrupacion):
    if agrupacion == 'mes':
        return {'$dateToString': {'format': '%Y-%m', 'date': '$evento.fecha_inicio'}}
    if agrupacion == 'region':
        return '$evento.region'
    if agrupacion == 'unidad_ejecutora':
        return '$evento.unidad_ejecutora'
    if agrupacion == 'tipo':
        return '$evento.tipo'
    if agrupacion == 'modalidad':
        return '$evento.modalidad'
    if agrupacion == 'perfil':
        return '$perfil'
    if agrupacion == 'rol':
        return '$rol'
    return '$perfil'


def construir_pipeline_grupos(filtros, unidad_aliases=None, codigos_eventos=None):
    """Agregación server-side de la serie principal según la métrica elegida."""
    pipeline = _pipeline_base(filtros, unidad_aliases, codigos_eventos)
    expresion = expresion_agrupacion(filtros['agrupacion'])
    metrica = filtros['metrica']

    if metrica == 'personas_unicas':
        pipeline += [
            {'$match': {'$expr': {'$and': [
                {'$ne': ['$cedula', None]},
                {'$ne': ['$cedula', '']},
            ]}}},
            {'$group': {'_id': {'grupo': expresion, 'cedula': '$cedula'}}},
            {'$group': {'_id': '$_id.grupo', 'valor': {'$sum': 1}}},
            {'$project': {'_id': 0, 'grupo': '$_id', 'valor': '$valor'}},
        ]
    elif metrica == 'eventos':
        pipeline += [
            {'$group': {'_id': expresion, 'codigos': {'$addToSet': '$codigo_evento'}}},
            {'$project': {'_id': 0, 'grupo': '$_id', 'valor': {'$size': '$codigos'}}},
        ]
    else:
        pipeline += [
            {'$group': {'_id': expresion, 'valor': {'$sum': 1}}},
            {'$project': {'_id': 0, 'grupo': '$_id', 'valor': '$valor'}},
        ]
    pipeline.append({'$sort': {'valor': -1}})
    return pipeline


def construir_pipeline_kpis_eventos(filtros, unidad_aliases=None):
    return [
        {'$match': construir_match_eventos(filtros, unidad_aliases)},
        {'$group': {
            '_id': None,
            'total_eventos': {'$sum': 1},
            'total_cupos': {'$sum': {'$convert': {
                'input': '$cupos', 'to': 'int', 'onError': 0, 'onNull': 0,
            }}},
        }},
    ]


def construir_pipeline_kpis_participantes(filtros, unidad_aliases=None, codigos_eventos=None):
    pipeline = _pipeline_base(filtros, unidad_aliases, codigos_eventos)
    pipeline.append({'$facet': {
        'inscripciones': [{'$count': 'total'}],
        'personas': [
            {'$match': {'$expr': {'$and': [
                {'$ne': ['$cedula', None]},
                {'$ne': ['$cedula', '']},
            ]}}},
            {'$group': {'_id': '$cedula'}},
            {'$count': 'total'},
        ],
    }})
    return pipeline


def totalizar_kpis_eventos(documentos):
    if not documentos:
        return {'total_eventos': 0, 'total_cupos': 0}
    primero = documentos[0] or {}
    return {
        'total_eventos': int(primero.get('total_eventos') or 0),
        'total_cupos': int(primero.get('total_cupos') or 0),
    }


def totalizar_kpis_participantes(documentos):
    if not documentos:
        return {'total_inscripciones': 0, 'total_personas_unicas': 0}
    resultado = documentos[0] or {}

    def _total(clave):
        valores = resultado.get(clave) or []
        return int(valores[0].get('total') or 0) if valores else 0

    return {
        'total_inscripciones': _total('inscripciones'),
        'total_personas_unicas': _total('personas'),
    }


def _etiqueta_grupo(grupo, agrupacion, etiquetas=None):
    if grupo is None or grupo == '':
        return SIN_ESPECIFICAR
    if agrupacion == 'mes':
        try:
            fecha = datetime.strptime(str(grupo), '%Y-%m')
        except ValueError:
            return str(grupo)
        return f'{MESES[fecha.month - 1]} {fecha.year}'
    if agrupacion == 'region':
        return REGION_LABEL.get(str(grupo), str(grupo))
    if agrupacion == 'perfil':
        if etiquetas and grupo in etiquetas:
            return etiquetas[grupo]
        return str(grupo).replace('_', ' ').title()
    return str(grupo)


def procesar_series(documentos, agrupacion, metrica='inscripciones', etiquetas=None):
    serie = []
    for documento in documentos or []:
        clave = documento.get('grupo')
        try:
            valor = int(documento.get('valor') or 0)
        except (TypeError, ValueError):
            valor = 0
        serie.append({
            'clave': clave,
            'etiqueta': _etiqueta_grupo(clave, agrupacion, etiquetas),
            'valor': valor,
        })
    if agrupacion == 'mes':
        serie.sort(key=lambda punto: (
            punto['clave'] is None or punto['clave'] == '',
            str(punto['clave'] or ''),
        ))
    else:
        serie.sort(key=lambda punto: (-punto['valor'], punto['etiqueta']))
    return serie


def _limitar_para_dona(serie, maximo=8):
    if len(serie) <= maximo:
        return serie, [punto['valor'] for punto in serie]
    corte = maximo - 1
    resumen = [{'etiqueta': 'Otros',
                'valor': sum(punto['valor'] for punto in serie[corte:])}]
    elegidos = serie[:corte] + resumen
    return elegidos, [punto['valor'] for punto in elegidos]


def generar_grafica_dinamica(serie, titulo, etiqueta_metrica, representacion):
    """PNG base64 con el mismo estilo de los generar_grafica_* de app.py."""
    if not serie:
        return None

    etiquetas = [punto['etiqueta'] for punto in serie]
    valores = [punto['valor'] for punto in serie]

    if representacion == 'horizontal':
        plt.figure(figsize=(12, max(4, len(serie) * 0.45)))
        barras = plt.barh(etiquetas[::-1], valores[::-1], color=COLOR_BARRAS, alpha=0.8)
        for barra, valor in zip(barras, valores[::-1]):
            plt.text(barra.get_width() + max(valores) * 0.01, barra.get_y() + barra.get_height() / 2,
                     f'{valor}', va='center', fontweight='bold')
        plt.xlim(0, max(valores) * 1.12 or 1)
    elif representacion == 'dona':
        elegidos, valores_dona = _limitar_para_dona(serie)
        plt.figure(figsize=(12, 6))
        plt.pie(
            valores_dona,
            labels=[punto['etiqueta'] for punto in elegidos],
            autopct='%1.1f%%',
            startangle=90,
            wedgeprops={'width': 0.45, 'edgecolor': 'white'},
        )
    elif representacion == 'linea':
        plt.figure(figsize=(12, 6))
        plt.plot(etiquetas, valores, marker='o', color=COLOR_BARRAS, linewidth=2)
        plt.fill_between(etiquetas, valores, color=COLOR_BARRAS, alpha=0.15)
        for etiqueta, valor in zip(etiquetas, valores):
            plt.text(etiqueta, valor, f' {valor}', ha='left', va='bottom', fontweight='bold')
        plt.xticks(rotation=20, ha='right')
    else:
        plt.figure(figsize=(12, 6))
        barras = plt.bar(etiquetas, valores, color=COLOR_BARRAS, alpha=0.8)
        for barra, valor in zip(barras, valores):
            plt.text(barra.get_x() + barra.get_width() / 2., barra.get_height(),
                     f'{valor}', ha='center', va='bottom', fontweight='bold')
        plt.xticks(rotation=20, ha='right')

    plt.title(titulo, fontsize=10, fontweight='bold', pad=20)
    plt.ylabel(etiqueta_metrica, fontsize=10, fontweight='bold')
    plt.tight_layout()

    img_buffer = io.BytesIO()
    plt.savefig(img_buffer, format='png', dpi=300, bbox_inches='tight')
    img_buffer.seek(0)
    img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
    plt.close()
    return f'data:image/png;base64,{img_base64}'


def construir_csv(serie):
    salida = io.StringIO(newline='')
    escritor = csv.writer(salida)
    escritor.writerow(['grupo', 'valor'])
    for punto in serie or []:
        escritor.writerow([punto['etiqueta'], punto['valor']])
    return salida.getvalue()


INDICES_EVENTOS = [
    ('codigo', 'metricas_dinamicas_codigo_idx'),
    ('fecha_inicio', 'metricas_dinamicas_fecha_idx'),
    ('region', 'metricas_dinamicas_region_idx'),
    ('unidad_ejecutora', 'metricas_dinamicas_unidad_idx'),
    ('tipo', 'metricas_dinamicas_tipo_idx'),
    ('modalidad', 'metricas_dinamicas_modalidad_idx'),
]

INDICES_PARTICIPANTES = [
    ('codigo_evento', 'metricas_dinamicas_codigo_evento_idx'),
    ('perfil', 'metricas_dinamicas_perfil_idx'),
    ('region', 'metricas_dinamicas_region_idx'),
    ('unidad', 'metricas_dinamicas_unidad_idx'),
    ('rol', 'metricas_dinamicas_rol_idx'),
]


def asegurar_indices(collection_eventos, collection_participantes):
    """Garantiza los índices de las agregaciones, como el arranque actual."""
    asegurados = []
    for coleccion, specs in (
        (collection_eventos, INDICES_EVENTOS),
        (collection_participantes, INDICES_PARTICIPANTES),
    ):
        existentes = coleccion.index_information()
        for campo, nombre in specs:
            if nombre not in existentes:
                coleccion.create_index(campo, name=nombre)
            asegurados.append(nombre)
    return asegurados
