"""Rutas publicas del sistema de publicacion (S3, S5, S8, S9, S12-S14).

Sin autenticacion: solo se muestra contenido publicado (paginas publicadas,
posts publicados o con fecha programada vencida, convocatorias publicadas).
El contenido enriquecido se renderiza con el filtro `rich_text` (ya saneado
al guardar; el filtro vuelve a sanear al mostrar).

Precedencia de rutas (Werkzeug ordena por complejidad, no por registro):
- Las rutas estaticas existentes de app.py (/docencia, /investigacion,
  /nosotros, etc.) ganan sobre los conversores <path:...> de este blueprint
  para sus prefijos exactos; en particular /docencia/convocatorias (estatica)
  gana sobre /docencia/<path:ruta>.
- El segmento unico en raiz compite con /<codigo_evento> de app.py:
  la ruta estatica/de un segmento de app.py se resuelve primero y su
  fallback a render_pagina_publica([codigo_evento]) sirve las paginas raiz;
  este <path:ruta_pagina> cubre principalmente las paginas anidadas en raiz
  (multi-segmento), para las que no hay ruta competidora.
"""

import re as _re
from datetime import date, datetime

from flask import Response, abort, render_template, url_for

from app.publicaciones import publicaciones_bp
from app.publicaciones import services

MESES_ES = [
    'Enero', 'Febrero', 'Marzo', 'Abril', 'Mayo', 'Junio',
    'Julio', 'Agosto', 'Septiembre', 'Octubre', 'Noviembre', 'Diciembre',
]


def _fecha_date(valor):
    """Normaliza date/datetime/str ISO a date (o None si no se puede)."""
    if valor is None:
        return None
    if isinstance(valor, datetime):
        return valor.date()
    if isinstance(valor, date):
        return valor
    if isinstance(valor, str):
        texto = valor.strip()
        if not texto:
            return None
        try:
            return datetime.fromisoformat(texto.replace('Z', '+00:00')).date()
        except ValueError:
            try:
                return date.fromisoformat(texto[:10])
            except ValueError:
                return None
    return None


_RE_ENCABEZADO = _re.compile(r'<(h[23])(\s[^>]*)?>(.*?)</\1>', _re.S | _re.I)


def _indice_contenido(html_texto):
    """Añade anclas a h2/h3 del contenido y devuelve (html, índice).

    El índice es [{'id', 'titulo', 'nivel'}] en orden de aparición; si un
    encabezado ya trae id, se respeta.
    """
    indice = []

    def _anclar(match):
        tag, atributos, interno = match.group(1), match.group(2) or '', match.group(3)
        existente = _re.search(r'id="([^"]+)"', atributos)
        if existente:
            ancla = existente.group(1)
        else:
            ancla = f'seccion-{len(indice) + 1}'
            atributos = f' id="{ancla}"' + atributos
        titulo = _re.sub(r'<[^>]+>', '', interno).strip()
        if titulo:
            indice.append({'id': ancla, 'titulo': titulo, 'nivel': int(tag[1])})
        return f'<{tag}{atributos}>{interno}</{tag}>'

    return _RE_ENCABEZADO.sub(_anclar, html_texto or ''), indice


def _paginas_relacionadas(pagina):
    """Hermanas (mismo padre) e hijas publicadas de la página, ordenadas."""
    def _clave(p):
        try:
            orden = int(p.get('orden') or 0)
        except (TypeError, ValueError):
            orden = 0
        return (orden, (p.get('titulo') or '').lower())

    propio_id = str(pagina.get('_id'))
    clave = pagina.get('padre_clave') or ''
    hermanas, hijas = [], []
    if services.paginas is not None:
        for doc in services.paginas.find({'estado': 'publicada'}):
            doc_id = str(doc.get('_id'))
            if doc_id == propio_id:
                continue
            if (doc.get('padre_clave') or '') == clave:
                hermanas.append(doc)
            elif doc.get('padre_tipo') == 'pagina' and str(doc.get('padre_id')) == propio_id:
                hijas.append(doc)
    for grupo in (hermanas, hijas):
        grupo.sort(key=_clave)
        for doc in grupo:
            doc['url_publica'] = services.construir_url_pagina(doc)
    return hermanas, hijas


def render_pagina_publica(segmentos):
    """Resuelve y renderiza una pagina publica; 404 si no existe publicada."""
    pagina = services.resolver_pagina_publica(segmentos)
    if pagina is None:
        abort(404)
    contenido, indice = _indice_contenido(pagina.get('contenido') or '')
    hermanas, hijas = _paginas_relacionadas(pagina)
    return render_template(
        'publico_pagina.html',
        pagina=pagina,
        contenido_con_indice=contenido,
        indice=indice,
        hermanas=hermanas,
        hijas=hijas,
        ancestros=services.cadena_ancestros(pagina),
        url_publica=services.construir_url_pagina(pagina),
    )


# --- Paginas ---

@publicaciones_bp.route('/<path:ruta_pagina>', endpoint='ver_pagina', methods=['GET'])
def ver_pagina(ruta_pagina):
    segmentos = [s for s in ruta_pagina.split('/') if s]
    return render_pagina_publica(segmentos)


@publicaciones_bp.route('/docencia/<path:ruta>', endpoint='ver_pagina_docencia', methods=['GET'])
def ver_pagina_docencia(ruta):
    segmentos = [s for s in ruta.split('/') if s]
    return render_pagina_publica(['docencia'] + segmentos)


@publicaciones_bp.route('/investigacion/<path:ruta>', endpoint='ver_pagina_investigacion', methods=['GET'])
def ver_pagina_investigacion(ruta):
    segmentos = [s for s in ruta.split('/') if s]
    return render_pagina_publica(['investigacion'] + segmentos)


# --- Posts y categorias ---

@publicaciones_bp.route('/p/<slug>', endpoint='ver_post', methods=['GET'])
def ver_post(slug):
    post = services.posts.find_one({'slug': slug})
    if not post or not services.es_post_publico(post):
        abort(404)
    ids_categorias = {str(x) for x in post.get('categoria_ids', [])}
    categorias = [
        c for c in services.categorias.find({})
        if str(c.get('_id')) in ids_categorias
    ]
    fecha_post = post.get('fecha_programada') or post.get('creado_en')
    fecha_post_texto = ''
    if isinstance(fecha_post, datetime):
        fecha_post_texto = (
            f'{fecha_post.day} de {MESES_ES[fecha_post.month - 1].lower()} '
            f'de {fecha_post.year}'
        )
    return render_template('publico_post.html', post=post, categorias=categorias,
                           fecha_post_texto=fecha_post_texto)


@publicaciones_bp.route('/p/categoria/<slug>', endpoint='ver_post_categoria', methods=['GET'])
def ver_post_categoria(slug):
    categoria = services.categorias.find_one({'slug': slug})
    if not categoria:
        abort(404)
    id_categoria = str(categoria.get('_id'))
    posts = [
        p for p in services.posts.find({})
        if id_categoria in {str(x) for x in p.get('categoria_ids', [])}
        and services.es_post_publico(p)
    ]
    posts.sort(key=lambda p: (p.get('titulo') or '').lower())
    return render_template('publico_post_categoria.html', categoria=categoria, posts=posts)


# --- Convocatorias ---

@publicaciones_bp.route('/docencia/convocatorias', endpoint='listar_convocatorias_publico', methods=['GET'])
def listar_convocatorias_publico():
    pubs = [c for c in services.convocatorias.find({}) if c.get('estado') == 'publicada']
    for conv in pubs:
        conv['estado_derivado'] = services.estado_convocatoria(conv)
        fecha_examen = _fecha_date(conv.get('fecha_examen'))
        if fecha_examen:
            conv['examen_dia'] = str(fecha_examen.day)
            conv['examen_mes'] = MESES_ES[fecha_examen.month - 1][:3].lower()
            conv['examen_anio'] = str(fecha_examen.year)

    def clave_cierre(conv):
        # Orden y agrupación por cierre; en modo solo examen, por la
        # fecha de examen (no hay cierre).
        return _fecha_date(conv.get('fecha_cierre')) or _fecha_date(conv.get('fecha_examen'))

    abiertas = [c for c in pubs if c['estado_derivado'] != 'Cerrada']
    cerradas = [c for c in pubs if c['estado_derivado'] == 'Cerrada']

    abiertas.sort(key=lambda c: (clave_cierre(c) is None, clave_cierre(c) or date.min))
    con_fecha = [c for c in cerradas if clave_cierre(c) is not None]
    sin_fecha = [c for c in cerradas if clave_cierre(c) is None]
    con_fecha.sort(key=clave_cierre, reverse=True)
    cerradas = con_fecha + sin_fecha

    por_mes = {}
    sin_fecha_abiertas = []
    for conv in abiertas:
        clave = clave_cierre(conv)
        if clave is None:
            sin_fecha_abiertas.append(conv)
            continue
        por_mes.setdefault((clave.year, clave.month), []).append(conv)
    grupos = [
        {
            'clave': f'{anio:04d}-{mes:02d}',
            'mes': f'{MESES_ES[mes - 1]} {anio}',
            'convocatorias': por_mes[(anio, mes)],
        }
        for (anio, mes) in sorted(por_mes)
    ]
    if sin_fecha_abiertas:
        grupos.append({
            'clave': '',
            'mes': 'Sin fecha',
            'convocatorias': sin_fecha_abiertas,
        })

    return render_template('publico_convocatorias.html', grupos=grupos, cerradas=cerradas)


@publicaciones_bp.route('/docencia/convocatorias/<slug>', endpoint='ver_convocatoria', methods=['GET'])
def ver_convocatoria(slug):
    convocatoria = services.convocatorias.find_one({'slug': slug})
    if not convocatoria or convocatoria.get('estado') != 'publicada':
        abort(404)
    estado_derivado = services.estado_convocatoria(convocatoria)
    # Mismo bloque de calendario de pared que las tarjetas del listado
    fecha_examen = _fecha_date(convocatoria.get('fecha_examen'))
    if fecha_examen:
        convocatoria['examen_dia'] = str(fecha_examen.day)
        convocatoria['examen_mes'] = MESES_ES[fecha_examen.month - 1][:3].lower()
        convocatoria['examen_anio'] = str(fecha_examen.year)
    documentos = convocatoria.get('documentos') or []
    return render_template(
        'publico_convocatoria.html',
        convocatoria=convocatoria,
        estado_derivado=estado_derivado,
        documentos=documentos,
    )


@publicaciones_bp.route('/docencia/convocatorias/<slug>/calendario.ics',
                         endpoint='descargar_convocatoria_ics', methods=['GET'])
def descargar_convocatoria_ics(slug):
    convocatoria = services.convocatorias.find_one({'slug': slug})
    if not convocatoria or convocatoria.get('estado') != 'publicada':
        abort(404)
    try:
        url_detalle = url_for('publicaciones.ver_convocatoria', slug=slug, _external=True)
    except RuntimeError:
        url_detalle = f'/docencia/convocatorias/{slug}'
    cuerpo = services.generar_ics(convocatoria, url_detalle)
    respuesta = Response(cuerpo, mimetype='text/calendar; charset=utf-8')
    respuesta.headers['Content-Disposition'] = f'attachment; filename="{slug}.ics"'
    return respuesta
