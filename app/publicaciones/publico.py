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

import calendar as _calendario_fb
import re as _re
from datetime import date, datetime, timedelta

from flask import Response, abort, current_app, redirect, render_template, request, url_for

from app.publicaciones import publicaciones_bp
from app.publicaciones import services
from app.rich_text import sanitizar_html
from app.seo import construir_sitemap_xml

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


def _iso_panama(valor):
    """ISO para JSON-LD de una fecha/hora en hora de Panamá (naive = -05:00)."""
    fecha = services._a_datetime_naivo(valor)
    if fecha is None:
        solo_fecha = _fecha_date(valor)
        return solo_fecha.isoformat() if solo_fecha else ''
    return fecha.isoformat() + '-05:00'


def _iso_utc(valor):
    """ISO para JSON-LD de un timestamp naíf guardado en UTC (actualizado_en)."""
    if valor is None:
        return ''
    if isinstance(valor, datetime):
        if valor.tzinfo is not None:
            return valor.isoformat()
        return valor.isoformat() + '+00:00'
    fecha = _fecha_date(valor)
    return fecha.isoformat() if fecha else ''


def _sanitizar_publico(html_texto):
    """Saneado de render: el contenido de publicaciones admite solo h2/h3.

    En guardia (al publicar) ya se aplica el mismo rango; esto degrada
    también el contenido legado con <h1>/<h4> sin tocar mensajería.
    """
    return sanitizar_html(
        html_texto, nivel_minimo_encabezado=2, nivel_maximo_encabezado=3)


def _redirigir_si_registrada(origen):
    """301 a la URL nueva si el slug/ruta anterior quedó registrado (S7)."""
    destino = services.destino_redireccion(origen)
    if destino:
        return redirect(destino, code=301)
    return None


def _url_absoluta(ruta):
    base = (current_app.config.get('BASE_URL') or '').rstrip('/') if current_app else ''
    if not base:
        base = request.host_url.rstrip('/')
    return base + (ruta if ruta.startswith('/') else '/' + ruta)


def _og_imagen_absoluta(imagen_destacada):
    if imagen_destacada:
        return _url_absoluta(imagen_destacada)
    return _url_absoluta(url_for('static', filename='assets/og-certicss.jpg'))


def _lista_breadcrumb(elementos):
    """elementos: [(nombre, ruta_absoluta)]. Devuelve el dict BreadcrumbList."""
    return {
        '@type': 'BreadcrumbList',
        'itemListElement': [
            {'@type': 'ListItem', 'position': i + 1, 'name': nombre, 'item': url}
            for i, (nombre, url) in enumerate(elementos)
        ],
    }


def _jsonld_pagina(pagina, ancestros, url_publica, descripcion, modificado_iso):
    ruta = ''
    elementos = [('Inicio', _url_absoluta('/'))]
    for ancestro in ancestros:
        ruta += '/' + (ancestro.get('slug') or '')
        elementos.append((ancestro.get('titulo') or '', _url_absoluta(ruta)))
    elementos.append((pagina.get('titulo') or '', _url_absoluta(url_publica)))
    datos = {
        '@context': 'https://schema.org',
        '@type': 'WebPage',
        'name': pagina.get('titulo') or '',
        'description': descripcion,
        'url': _url_absoluta(url_publica),
        'breadcrumb': _lista_breadcrumb(elementos),
    }
    if modificado_iso:
        datos['dateModified'] = modificado_iso
    return datos


def _jsonld_post(post, categorias, descripcion, publicado_iso, modificado_iso):
    elementos = [('Inicio', _url_absoluta('/'))]
    for categoria in categorias:
        elementos.append((categoria.get('nombre') or '',
                          _url_absoluta(f"/prensa/{categoria.get('slug')}")))
    elementos.append((post.get('titulo') or '',
                      _url_absoluta(f"/prensa/{post.get('slug')}")))
    datos = {
        '@context': 'https://schema.org',
        '@type': 'Article',
        'headline': post.get('titulo') or '',
        'description': descripcion,
        'image': [_og_imagen_absoluta(post.get('imagen_destacada'))],
        'author': {'@type': 'Organization', 'name': 'DENADOI'},
        'publisher': {
            '@type': 'Organization',
            'name': 'DENADOI - CertiCSS',
            'logo': {'@type': 'ImageObject',
                     'url': _url_absoluta(url_for(
                         'static', filename='assets/css-logo.png'))},
        },
        'mainEntityOfPage': {'@type': 'WebPage',
                             'item': _url_absoluta(f"/prensa/{post.get('slug')}")},
        'breadcrumb': _lista_breadcrumb(elementos),
    }
    if publicado_iso:
        datos['datePublished'] = publicado_iso
    datos['dateModified'] = modificado_iso or publicado_iso
    secciones = [c.get('nombre') for c in categorias if c.get('nombre')]
    if secciones:
        datos['articleSection'] = secciones
    return datos


def _jsonld_convocatoria(convocatoria, descripcion):
    elementos = [
        ('Inicio', _url_absoluta('/')),
        ('Convocatorias', _url_absoluta('/docencia/convocatorias')),
        (convocatoria.get('titulo') or '',
         _url_absoluta(f"/docencia/convocatorias/{convocatoria.get('slug')}")),
    ]
    return {
        '@context': 'https://schema.org',
        '@type': 'WebPage',
        'name': convocatoria.get('titulo') or '',
        'description': descripcion,
        'url': _url_absoluta(f"/docencia/convocatorias/{convocatoria.get('slug')}"),
        'breadcrumb': _lista_breadcrumb(elementos),
    }


def _jsonld_coleccion(nombre, ruta, descripcion, items, breadcrumb):
    """CollectionPage con ItemList; items: [(nombre, ruta)] de la pagina actual."""
    return {
        '@context': 'https://schema.org',
        '@type': 'CollectionPage',
        'name': nombre,
        'description': descripcion,
        'url': _url_absoluta(ruta),
        'breadcrumb': _lista_breadcrumb(breadcrumb),
        'mainEntity': {
            '@type': 'ItemList',
            'itemListElement': [
                {'@type': 'ListItem', 'position': i + 1, 'name': n, 'url': _url_absoluta(u)}
                for i, (n, u) in enumerate(items)
            ],
        },
    }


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
        redireccion = _redirigir_si_registrada('/' + '/'.join(segmentos))
        if redireccion is not None:
            return redireccion
        abort(404)
    pagina = dict(pagina)
    pagina['contenido'] = services.normalizar_parrafos(pagina.get('contenido') or '')
    contenido, indice = _indice_contenido(pagina.get('contenido') or '')
    contenido = _sanitizar_publico(contenido)
    seo_descripcion = services.texto_para_descripcion('', contenido)
    hermanas, hijas = _paginas_relacionadas(pagina)
    fecha_mod = pagina.get('actualizado_en') or pagina.get('creado_en')
    fecha_mod_date = _fecha_date(fecha_mod)
    ancestros = services.cadena_ancestros(pagina)
    url_publica = services.construir_url_pagina(pagina)
    modificado_iso = _iso_utc(fecha_mod)
    return render_template(
        'publico_pagina.html',
        pagina=pagina,
        contenido_con_indice=contenido,
        indice=indice,
        hermanas=hermanas,
        hijas=hijas,
        ancestros=ancestros,
        url_publica=url_publica,
        seo_descripcion=seo_descripcion,
        seo_modificado_iso=modificado_iso,
        fecha_actualizacion_texto=_fecha_larga(fecha_mod),
        fecha_actualizacion_iso=fecha_mod_date.isoformat() if fecha_mod_date else '',
        seo_jsonld=_jsonld_pagina(
            pagina, ancestros, url_publica, seo_descripcion, modificado_iso),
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

def _renderizar_post_publico(post):
    post = dict(post)
    post['contenido'] = _sanitizar_publico(
        services.normalizar_parrafos(post.get('contenido') or ''))
    seo_descripcion = services.texto_para_descripcion(
        post.get('resumen') or '', post.get('contenido') or '')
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

    posts_publicos = []
    if services.posts is not None:
        posts_publicos = [p for p in services.posts.find({}) if services.es_post_publico(p)]
        posts_publicos.sort(key=_clave_fecha_post)
    id_actual = str(post.get('_id'))
    otros = [p for p in posts_publicos if str(p.get('_id')) != id_actual]

    def _comparte_categoria(p):
        return bool(ids_categorias & {str(x) for x in (p.get('categoria_ids') or [])})

    relacionados = [p for p in otros if _comparte_categoria(p)][:4]
    if len(relacionados) < 4:
        vistos = {id_actual} | {str(p.get('_id')) for p in relacionados}
        for p in otros:
            if len(relacionados) >= 4:
                break
            if str(p.get('_id')) not in vistos:
                relacionados.append(p)
                vistos.add(str(p.get('_id')))
    contenido_relacionado = []
    for p in relacionados:
        item = dict(p)
        item['fecha_publicacion_texto'] = _fecha_larga(
            services._a_datetime_naivo(p.get('fecha_programada'))
            or services._a_datetime_naivo(p.get('creado_en')))
        contenido_relacionado.append(item)

    categorias_explorar = []
    if services.categorias is not None:
        todas = sorted(
            services.categorias.find({}),
            key=lambda c: (c.get('nombre') or '').lower())
        for c in todas:
            item = dict(c)
            id_categoria = str(c.get('_id'))
            item['conteo_posts'] = sum(
                1 for p in posts_publicos
                if id_categoria in {str(x) for x in (p.get('categoria_ids') or [])})
            categorias_explorar.append(item)

    fecha_post_date = _fecha_date(fecha_post)
    publicado_iso = _iso_panama(fecha_post)
    modificado_iso = _iso_utc(post.get('actualizado_en'))
    return render_template('publico_post.html', post=post, categorias=categorias,
                           fecha_post_texto=fecha_post_texto,
                           contenido_relacionado=contenido_relacionado,
                           categorias_explorar=categorias_explorar,
                           categorias_actuales_ids=ids_categorias,
                           seo_descripcion=seo_descripcion,
                           seo_publicado_iso=publicado_iso,
                           seo_modificado_iso=modificado_iso,
                           fecha_post_iso=fecha_post_date.isoformat() if fecha_post_date else '',
                           seo_jsonld=_jsonld_post(
                               post, categorias, seo_descripcion,
                               publicado_iso, modificado_iso))


def _renderizar_categoria_publica(categoria):
    id_categoria = str(categoria.get('_id'))
    posts = [
        p for p in services.posts.find({})
        if id_categoria in {str(x) for x in p.get('categoria_ids', [])}
        and services.es_post_publico(p)
    ]
    posts.sort(key=lambda p: (p.get('titulo') or '').lower())
    pagina_items, total, total_paginas, pagina_actual = services.paginar_lista(
        posts, request.args.get('page', type=int) or 1)
    nombre_categoria = categoria.get('nombre') or ''
    return render_template(
        'publico_post_categoria.html',
        categoria=categoria,
        posts=pagina_items,
        pagina=pagina_actual,
        total_paginas=total_paginas,
        total_posts=total,
        seo_jsonld=_jsonld_coleccion(
            nombre_categoria,
            f"/prensa/{categoria.get('slug')}",
            f'Publicaciones de prensa de DENADOI en la categoría {nombre_categoria}.',
            [(p.get('titulo') or '', f"/prensa/{p.get('slug')}")
             for p in pagina_items],
            [('Inicio', _url_absoluta('/')),
             ('Prensa', _url_absoluta('/prensa')),
             (nombre_categoria,
              _url_absoluta(f"/prensa/{categoria.get('slug')}"))]),
    )


# Posts y categorías comparten el espacio /prensa/<slug>: los slugs son
# únicos entre ambas colecciones (validado al guardar) y esta ruta resuelve
# a cuál corresponde el slug pedido. Se registran los dos nombres de
# endpoint existentes (ver_post y ver_post_categoria) sobre la misma vista
# para que los enlaces actuales al detalle de post y de categoría sigan
# generando la URL canónica compartida. Ante una colisión legada (un slug
# anterior a la unicidad cruzada presente en ambas colecciones) gana la
# categoría, para no romper las URLs /prensa/<slug> ya publicadas.
@publicaciones_bp.route('/prensa/<slug>', endpoint='ver_post', methods=['GET'])
@publicaciones_bp.route('/prensa/<slug>', endpoint='ver_post_categoria', methods=['GET'])
def ver_prensa_slug(slug):
    categoria = services.categorias.find_one({'slug': slug}) if services.categorias is not None else None
    if categoria:
        return _renderizar_categoria_publica(categoria)
    post = services.posts.find_one({'slug': slug}) if services.posts is not None else None
    if post and services.es_post_publico(post):
        return _renderizar_post_publico(post)
    redireccion = _redirigir_si_registrada(f'/prensa/{slug}')
    if redireccion is not None:
        return redireccion
    abort(404)


@publicaciones_bp.route('/p/categoria/<slug>', endpoint='ver_post_categoria_antigua',
                         methods=['GET'])
def ver_post_categoria_antigua(slug):
    """URL anterior de las categorías: redirige a la canónica /prensa/<slug>."""
    destino = url_for('publicaciones.ver_post_categoria', slug=slug)
    consulta = request.query_string.decode('utf-8')
    if consulta:
        destino = f'{destino}?{consulta}'
    return redirect(destino, code=301)


# --- Prensa ---

PRENSA_POR_PAGINA = 9


def _fecha_larga(valor):
    fecha = _fecha_date(valor)
    if fecha is None:
        return ''
    return f'{fecha.day} de {MESES_ES[fecha.month - 1].lower()} de {fecha.year}'


def _clave_fecha_post(post):
    fecha = (services._a_datetime_naivo(post.get('fecha_programada'))
             or services._a_datetime_naivo(post.get('creado_en')))
    # Más recientes primero; sin fecha al final.
    return (fecha is None, -fecha.timestamp() if fecha is not None else 0)


@publicaciones_bp.route('/prensa', endpoint='prensa_publica', methods=['GET'])
def prensa_publica():
    categorias = list(services.categorias.find({})) if services.categorias is not None else []
    por_id = {str(c.get('_id')): c for c in categorias}
    posts = []
    for post in services.posts.find({}):
        if not services.es_post_publico(post):
            continue
        item = dict(post)
        fecha = (services._a_datetime_naivo(post.get('fecha_programada'))
                 or services._a_datetime_naivo(post.get('creado_en')))
        item['fecha_orden'] = fecha
        item['fecha_publicacion_texto'] = _fecha_larga(fecha)
        item['extracto'] = services.extracto_post(post)
        categorias_post = [
            por_id[str(cid)] for cid in (post.get('categoria_ids') or [])
            if str(cid) in por_id
        ]
        item['categoria_nombre'] = (categorias_post[0].get('nombre') or '') if categorias_post else ''
        item['categoria_slug'] = (categorias_post[0].get('slug') or '') if categorias_post else ''
        posts.append(item)

    posts.sort(key=_clave_fecha_post)
    pagina_items, total, total_paginas, pagina_actual = services.paginar_lista(
        posts, request.args.get('page', type=int) or 1, por_pagina=PRENSA_POR_PAGINA)
    return render_template(
        'publico_prensa.html',
        posts=pagina_items,
        pagina=pagina_actual,
        total_paginas=total_paginas,
        total_entidades=total,
        seo_jsonld=_jsonld_coleccion(
            'Prensa',
            '/prensa',
            'Notas y publicaciones del Departamento Nacional de Docencia e '
            'Investigación de la Caja de Seguro Social.',
            [(p.get('titulo') or '', f"/prensa/{p.get('slug')}")
             for p in pagina_items],
            [('Inicio', _url_absoluta('/')), ('Prensa', _url_absoluta('/prensa'))]),
    )


# --- Convocatorias ---

CALENDARIO_MESES_ATRAS = 3
CALENDARIO_MESES_ADELANTE = 6


def _desplazar_meses(base, desplazamiento):
    """Fecha `desplazamiento` meses después de `base` (día acotado al mes)."""
    total = base.year * 12 + (base.month - 1) + desplazamiento
    anio, mes = divmod(total, 12)
    dia = min(base.day, _calendario_fb.monthrange(anio, mes + 1)[1])
    return date(anio, mes + 1, dia)


def _calendario_examenes(slug_actual, hoy):
    """Datos del mini calendario de exámenes del aside de convocatoria.

    Ventana navegable: 3 meses atrás y 6 meses adelante desde el mes
    actual. Marcadores solo sobre la fecha de examen de convocatorias
    publicadas; apertura y cierre no se marcan.
    """
    primero_actual = date(hoy.year, hoy.month, 1)
    inicio = _desplazar_meses(primero_actual, -CALENDARIO_MESES_ATRAS)
    fin = _desplazar_meses(
        primero_actual, CALENDARIO_MESES_ADELANTE + 1) - timedelta(days=1)
    examenes = []
    if services.convocatorias is not None:
        for conv in services.convocatorias.find({}):
            if conv.get('estado') != 'publicada':
                continue
            fecha_examen = _fecha_date(conv.get('fecha_examen'))
            if not fecha_examen or fecha_examen < inicio or fecha_examen > fin:
                continue
            examenes.append({
                'titulo': conv.get('titulo') or '',
                'slug': conv.get('slug') or '',
                'fecha': fecha_examen.isoformat(),
                'estado_derivado': services.estado_convocatoria(conv, hoy),
                'actual': (conv.get('slug') or '') == slug_actual,
                'url': url_for('publicaciones.ver_convocatoria',
                               slug=conv.get('slug') or ''),
            })
    examenes.sort(key=lambda e: (e['fecha'], e['titulo'].lower()))
    return {
        'inicio': inicio.isoformat(),
        'fin': fin.isoformat(),
        'hoy': hoy.isoformat(),
        'examenes': examenes,
    }


def _enriquecer_convocatoria(conv):
    """Agrega estado derivado y los campos del calendario de examen."""
    conv['estado_derivado'] = services.estado_convocatoria(conv)
    fecha_examen = _fecha_date(conv.get('fecha_examen'))
    if fecha_examen:
        conv['examen_dia'] = str(fecha_examen.day)
        conv['examen_mes'] = MESES_ES[fecha_examen.month - 1][:3].lower()
        conv['examen_anio'] = str(fecha_examen.year)
    return conv


def _fecha_clave(conv):
    """Fecha que ordena y agrupa: examen, cierre o apertura."""
    return (_fecha_date(conv.get('fecha_examen'))
            or _fecha_date(conv.get('fecha_cierre'))
            or _fecha_date(conv.get('fecha_apertura')))


@publicaciones_bp.route('/docencia/convocatorias', endpoint='listar_convocatorias_publico', methods=['GET'])
def listar_convocatorias_publico():
    pubs = [_enriquecer_convocatoria(c)
            for c in services.convocatorias.find({})
            if c.get('estado') == 'publicada']

    activas = []
    archivadas = []
    for conv in pubs:
        if conv['estado_derivado'] in ('Archivado', 'Cerrada'):
            archivadas.append(conv)
        else:
            activas.append(conv)

    activas.sort(key=lambda c: (_fecha_clave(c) is None, _fecha_clave(c) or date.min))

    hoy = services.ahora_panama().date()
    este_mes = []
    proximamente = []
    for conv in activas:
        fecha = _fecha_clave(conv)
        if fecha and fecha.year == hoy.year and fecha.month == hoy.month:
            este_mes.append(conv)
        else:
            proximamente.append(conv)
    grupos = []
    if este_mes:
        grupos.append({'clave': 'este-mes', 'mes': 'Este mes', 'convocatorias': este_mes})
    if proximamente:
        grupos.append({'clave': 'proximamente', 'mes': 'Próximamente', 'convocatorias': proximamente})

    items = [(c.get('titulo') or '', f"/docencia/convocatorias/{c.get('slug')}")
             for grupo in grupos for c in grupo['convocatorias']]
    return render_template('publico_convocatorias.html', grupos=grupos,
                           total_archivadas=len(archivadas),
                           seo_jsonld=_jsonld_coleccion(
                               'Convocatorias',
                               '/docencia/convocatorias',
                               'Convocatorias vigentes y próximas del Departamento '
                               'Nacional de Docencia e Investigación de la Caja de '
                               'Seguro Social.',
                               items,
                               [('Inicio', _url_absoluta('/')),
                                ('Convocatorias',
                                 _url_absoluta('/docencia/convocatorias'))]))


@publicaciones_bp.route('/docencia/convocatorias/archivo',
                         endpoint='archivo_convocatorias_publico', methods=['GET'])
def archivo_convocatorias_publico():
    """Histórico paginado: convocatorias archivadas o cerradas."""
    archivadas = []
    for conv in services.convocatorias.find({}):
        if conv.get('estado') != 'publicada':
            continue
        _enriquecer_convocatoria(conv)
        if conv['estado_derivado'] in ('Archivado', 'Cerrada'):
            archivadas.append(conv)

    def clave_archivo(conv):
        fecha = _fecha_clave(conv)
        return (fecha is None, -fecha.toordinal() if fecha else 0)

    archivadas.sort(key=clave_archivo)
    pagina_items, total, total_paginas, pagina_actual = services.paginar_lista(
        archivadas, request.args.get('page', type=int) or 1)
    return render_template(
        'publico_convocatorias_archivo.html',
        convocatorias=pagina_items,
        pagina=pagina_actual,
        total_paginas=total_paginas,
        total_entidades=total,
        seo_jsonld=_jsonld_coleccion(
            'Archivo de convocatorias',
            '/docencia/convocatorias/archivo',
            'Histórico de convocatorias finalizadas del Departamento Nacional '
            'de Docencia e Investigación de la Caja de Seguro Social.',
            [(c.get('titulo') or '', f"/docencia/convocatorias/{c.get('slug')}")
             for c in pagina_items],
            [('Inicio', _url_absoluta('/')),
             ('Convocatorias', _url_absoluta('/docencia/convocatorias')),
             ('Archivo', _url_absoluta('/docencia/convocatorias/archivo'))]),
    )


@publicaciones_bp.route('/docencia/convocatorias/<slug>', endpoint='ver_convocatoria', methods=['GET'])
def ver_convocatoria(slug):
    convocatoria = services.convocatorias.find_one({'slug': slug})
    if not convocatoria or convocatoria.get('estado') != 'publicada':
        redireccion = _redirigir_si_registrada(f'/docencia/convocatorias/{slug}')
        if redireccion is not None:
            return redireccion
        abort(404)
    convocatoria = dict(convocatoria)
    convocatoria['contenido'] = _sanitizar_publico(services.normalizar_parrafos(
        convocatoria.get('contenido') or ''))
    seo_descripcion = services.texto_para_descripcion(
        convocatoria.get('resumen') or '', convocatoria.get('contenido') or '')
    estado_derivado = services.estado_convocatoria(convocatoria)
    # Mismo bloque de calendario de pared que las tarjetas del listado
    fecha_examen = _fecha_date(convocatoria.get('fecha_examen'))
    if fecha_examen:
        convocatoria['examen_dia'] = str(fecha_examen.day)
        convocatoria['examen_mes'] = MESES_ES[fecha_examen.month - 1][:3].lower()
        convocatoria['examen_anio'] = str(fecha_examen.year)
    documentos = convocatoria.get('documentos') or []
    calendario = _calendario_examenes(
        convocatoria.get('slug') or '', services.ahora_panama().date())
    return render_template(
        'publico_convocatoria.html',
        convocatoria=convocatoria,
        estado_derivado=estado_derivado,
        documentos=documentos,
        calendario=calendario,
        seo_descripcion=seo_descripcion,
        seo_jsonld=_jsonld_convocatoria(convocatoria, seo_descripcion),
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


# --- Sitemap (S1) ---

RUTAS_ESTATICAS_SEO = [
    '/',
    '/nosotros',
    '/docencia',
    '/investigacion',
    '/prensa',
    '/docencia/convocatorias',
    '/contacto',
    '/politica-privacidad',
    '/coordinadores-docentes',
    '/nosotros/imagen-del-medico',
    '/nosotros/vision-mision-odontologo',
    '/catalogo/1',
]


def _base_seo():
    base = (current_app.config.get('BASE_URL') or '') if current_app else ''
    return base.rstrip('/') or request.host_url.rstrip('/')


def _lastmod(*valores):
    for valor in valores:
        fecha = _fecha_date(valor)
        if fecha:
            return fecha.isoformat()
    return ''


@publicaciones_bp.route('/sitemap.xml', endpoint='sitemap_publico', methods=['GET'])
def sitemap_publico():
    """Sitemap dinámico: estáticas, páginas, posts, categorías y convocatorias."""
    base = _base_seo()
    entradas = []
    vistas = set()

    def agregar(ruta, lastmod=''):
        ruta = ruta if ruta.startswith('/') else '/' + ruta
        loc = base + ruta
        if loc in vistas:
            return
        vistas.add(loc)
        entrada = {'loc': loc}
        if lastmod:
            entrada['lastmod'] = lastmod
        entradas.append(entrada)

    for ruta in RUTAS_ESTATICAS_SEO:
        agregar(ruta)

    if services.paginas is not None:
        for pagina in services.paginas.find({'estado': 'publicada'}):
            agregar(services.construir_url_pagina(pagina),
                    _lastmod(pagina.get('actualizado_en'), pagina.get('creado_en')))

    ids_categorias_con_posts = set()
    if services.posts is not None:
        for post in services.posts.find({}):
            if not services.es_post_publico(post):
                continue
            ids_categorias_con_posts.update(
                str(cid) for cid in (post.get('categoria_ids') or []))
            agregar(f"/prensa/{post.get('slug')}",
                    _lastmod(post.get('actualizado_en'), post.get('fecha_programada'),
                             post.get('creado_en')))

    if services.categorias is not None:
        for categoria in services.categorias.find({}):
            if str(categoria.get('_id')) in ids_categorias_con_posts:
                agregar(f"/prensa/{categoria.get('slug')}")

    if services.convocatorias is not None:
        for convocatoria in services.convocatorias.find({'estado': 'publicada'}):
            agregar(f"/docencia/convocatorias/{convocatoria.get('slug')}",
                    _lastmod(convocatoria.get('actualizado_en'),
                             convocatoria.get('creado_en')))

    respuesta = Response(construir_sitemap_xml(entradas),
                         mimetype='application/xml; charset=utf-8')
    respuesta.headers['Cache-Control'] = 'public, max-age=3600'
    return respuesta
