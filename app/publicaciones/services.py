"""Servicios del sistema de publicación: páginas, posts, categorías y convocatorias.

Módulo de dominio compartido por la administración (tablero) y, en unidades
posteriores, por las rutas públicas. Las colecciones se inyectan al arrancar
con init_publicaciones_services(db), igual que en app/votacion/services.py.
"""

import html as _html
import re
import unicodedata
from datetime import date, datetime, timedelta, timezone

try:
    from zoneinfo import ZoneInfo
except Exception:  # pragma: no cover
    ZoneInfo = None

from pymongo import ASCENDING

from app.rich_text import html_a_texto


# Colecciones del sistema de publicación (se asignan en init_publicaciones_services).
paginas = None
posts = None
categorias = None
convocatorias = None
multimedia = None
redirecciones = None
unidades = None


_RE_CODIFICADO = re.compile(
    r'&(?:amp;)?lt;/?(?:p|br|img|a|strong|em|b|i|u|s|ul|ol|li|blockquote|iframe|div|span|figure|figcaption|h[1-4])\b',
    re.IGNORECASE)


def reparar_html_codificado(texto):
    """Repara contenido HTML que llegó recodificado como texto (`&lt;p&gt;`, `&amp;lt;br&amp;gt;`).

    Ocurre al pegar HTML como texto plano en el editor o al re-editar
    contenido que se cargó como texto. Solo decodifica si hay entidades
    que forman etiquetas conocidas; el resultado debe pasar luego por
    `sanitizar_html`. Máximo 3 decodificaciones (cubre doble codificación).
    """
    if not texto:
        return texto or ''
    actual = str(texto)
    for _ in range(3):
        if not _RE_CODIFICADO.search(actual):
            break
        decodificado = _html.unescape(actual)
        if decodificado == actual:
            break
        actual = decodificado
    return actual


_TAGS_BLOQUE_PARRAFO = {
    'p', 'div', 'ul', 'ol', 'blockquote', 'h1', 'h2', 'h3', 'h4',
    'pre', 'table', 'tr', 'td', 'th', 'hr', 'figure', 'figcaption',
}
_TAGS_AUTOCIERRE = {'br', 'img', 'hr'}
_RE_ETIQUETA_HTML = re.compile(
    r'<\s*(/?)\s*([a-zA-Z][a-zA-Z0-9-]*)([^>]*)>')
_RE_CLASE_BLOQUE = re.compile(
    r'\bclass\s*=\s*(["\'])\s*(?:galeria-imagenes|unidad-tarjeta|tarjeta-personalizada)\s*\1',
    re.IGNORECASE)


def _envolver_tramos_sueltos(fragmento):
    """Envuelve en <p> el texto o contenido inline suelto entre bloques y
    convierte <div> en <p>; los bloques existentes y los bloques
    preservados (`div.galeria-imagenes`, `div.unidad-tarjeta`) se conservan."""
    salida = []
    pendiente = []
    pila = []
    pos = 0

    def cerrar_pendiente():
        if not pendiente:
            return
        contenido = ''.join(pendiente).strip()
        pendiente.clear()
        if contenido:
            salida.append(f'<p>{contenido}</p>')

    def agregar_texto(texto, en_bloque):
        if not texto:
            return
        if en_bloque:
            salida.append(texto)
            return
        for trozo in re.split(r'(\x00PRE\d+\x00)', texto):
            if not trozo:
                continue
            if trozo.startswith('\x00PRE'):
                cerrar_pendiente()
                salida.append(trozo)
                continue
            if not trozo.strip():
                if pendiente and trozo:
                    pendiente.append(' ')
                continue
            pendiente.append(
                trozo.replace('\r\n', '\n').replace('\r', '\n').replace('\n', '<br>'))

    for coincidencia in _RE_ETIQUETA_HTML.finditer(fragmento):
        tag = coincidencia.group(2).lower()
        cierra = bool(coincidencia.group(1))
        atributos = coincidencia.group(3) or ''
        autocerrada = atributos.rstrip().endswith('/') or tag in _TAGS_AUTOCIERRE
        agregar_texto(fragmento[pos:coincidencia.start()], bool(pila))
        pos = coincidencia.end()
        token = coincidencia.group(0)
        es_bloque_preservado = tag == 'div' and (
            bool(_RE_CLASE_BLOQUE.search(atributos))
            or (cierra and 'div' in pila))
        tag_efectiva = 'p' if tag == 'div' and not es_bloque_preservado else tag
        if tag == 'div' and not es_bloque_preservado:
            token = '</p>' if cierra else '<p>'
        if pila:
            salida.append(token)
            if autocerrada:
                continue
            if cierra:
                if tag_efectiva in pila:
                    while pila:
                        if pila.pop() == tag_efectiva:
                            break
            else:
                pila.append(tag_efectiva)
            continue
        if tag_efectiva in _TAGS_BLOQUE_PARRAFO:
            if cierra:
                continue
            cerrar_pendiente()
            salida.append(token)
            if not autocerrada:
                pila.append(tag_efectiva)
            continue
        pendiente.append(token)

    agregar_texto(fragmento[pos:], bool(pila))
    if pila:
        for tag in reversed(pila):
            salida.append(f'</{tag}>')
    cerrar_pendiente()
    return ''.join(salida)


def normalizar_parrafos(texto):
    """Convierte los saltos de línea del editor en párrafos reales.

    Una línea en blanco (dos o más saltos seguidos, `<br>` repetidos o un
    bloque vacío `<p></p>`/`<div><br></div>`) separa párrafos; un solo
    salto queda como `<br>` dentro del párrafo. Convierte `<div>` en `<p>`
    y envuelve en `<p>` el texto o contenido inline suelto entre bloques;
    los bloques existentes (listas, citas, encabezados, `<pre>`) se
    conservan. Debe aplicarse antes de `sanitizar_html` en el guardado de
    publicaciones.
    """
    if not texto:
        return texto or ''
    guardados = []

    def _proteger(m):
        guardados.append(m.group(0))
        return f'\x00PRE{len(guardados) - 1}\x00'

    actual = re.sub(r'<pre\b.*?</pre>', _proteger, str(texto), flags=re.I | re.S)
    # La tarjeta de unidad es un bloque opaco: sus saltos de línea o <br>
    # dobles son parte del texto del autor y no separan párrafos.
    actual = re.sub(
        r'<div\b[^>]*\bclass\s*=\s*(["\'])\s*(?:unidad-tarjeta|tarjeta-personalizada)\s*\1[^>]*>.*?</div>',
        _proteger, actual, flags=re.I | re.S)
    actual = re.sub(r'<(?:p|div)>\s*(?:<br\s*/?>)?\s*</(?:p|div)>', '\n\n', actual, flags=re.I)
    actual = re.sub(r'(?:<br\s*/?>\s*){2,}', '\n\n', actual, flags=re.I)
    actual = re.sub(r'\n[ \t]*\n(?:[ \t]*\n)*', '\n\n', actual)
    salida = []
    for parte in actual.split('\n\n'):
        parte = parte.strip()
        if not parte:
            continue
        salida.append(_envolver_tramos_sueltos(parte))
    actual = ''.join(salida)
    return re.sub(r'\x00PRE(\d+)\x00', lambda m: guardados[int(m.group(1))], actual)


POR_PAGINA_LISTADOS = 20


def paginar_lista(items, pagina=1, por_pagina=POR_PAGINA_LISTADOS):
    """Pagina una lista ya ordenada/filtrada (20 por página, como eventos).

    Devuelve (items_de_la_pagina, total, total_paginas, pagina_actual) con
    la página siempre acotada entre 1 y total_paginas.
    """
    total = len(items)
    total_paginas = max(1, (total + por_pagina - 1) // por_pagina)
    try:
        pagina = int(pagina)
    except (TypeError, ValueError):
        pagina = 1
    pagina = min(max(1, pagina), total_paginas)
    inicio = (pagina - 1) * por_pagina
    return items[inicio:inicio + por_pagina], total, total_paginas, pagina


_RE_TARJETA_DOC = re.compile(r'<a class="doc-tarjeta" href="([^"]*)"[^>]*>(.*?)</a>', re.S)
_RE_TITULO_TARJETA = re.compile(r'<span class="doc-tarjeta-titulo">(.*?)</span>', re.S)


def procesar_metadatos_tarjetas(html_texto):
    """Refresca las tarjetas de documento con los metadatos actuales.

    La tarjeta guardada en el contenido es una foto del momento de la
    inserción; si el archivo tiene metadatos en la biblioteca (título y
    descripción guardados), se sustituyen título y descripción por los
    actuales — así un cambio en la biblioteca se refleja en todas las
    páginas/posts que usan el archivo. Sin metadatos, no se toca nada.
    """
    if not html_texto or 'doc-tarjeta' not in html_texto or multimedia is None:
        return html_texto
    urls = {_html.unescape(m.group(1)) for m in _RE_TARJETA_DOC.finditer(html_texto)}
    if not urls:
        return html_texto
    metas = {}
    for doc in multimedia.find({'url': {'$in': list(urls)}}):
        if doc.get('url'):
            metas[doc['url']] = doc
    if not metas:
        return html_texto

    def _reemplazar(m):
        meta = metas.get(_html.unescape(m.group(1)))
        if not meta:
            return m.group(0)
        titulo_match = _RE_TITULO_TARJETA.search(m.group(2))
        titulo_actual = titulo_match.group(1) if titulo_match else ''
        titulo_nuevo = (meta.get('nombre') or '').strip() or titulo_actual
        descripcion_nueva = (meta.get('descripcion') or '').strip()
        spans = f'<span class="doc-tarjeta-titulo">{_html.escape(titulo_nuevo)}</span>'
        if descripcion_nueva:
            spans += f'<span class="doc-tarjeta-desc">{_html.escape(descripcion_nueva)}</span>'
        return (f'<a class="doc-tarjeta" href="{m.group(1)}" target="_blank" '
                f'rel="noopener noreferrer">{spans}</a>')

    return _RE_TARJETA_DOC.sub(_reemplazar, html_texto)


# --- Tarjetas de unidad ejecutora (páginas, posts y convocatorias) ---

_RE_TARJETA_UNIDAD = re.compile(
    r'<div class="unidad-tarjeta"(?: data-unidad-slug="([^"]*)")?>(.*?)</div>',
    re.S)
_RE_TITULO_UNIDAD = re.compile(
    r'<span class="unidad-tarjeta-titulo">(.*?)</span>', re.S)
_RE_TEXTO_UNIDAD = re.compile(
    r'<span class="unidad-tarjeta-texto">(.*?)</span>', re.S)

FOTO_UNIDAD_DEFECTO = '/static/assets/unidades/default.jpg'


def foto_url_unidad(unidad):
    """URL de la foto/logo de la unidad, con fallback si no tiene."""
    foto = (unidad.get('foto') or '').strip()
    if foto:
        return f'/static/uploads/unidades/{foto}'
    return FOTO_UNIDAD_DEFECTO


def url_catalogo_unidad(unidad):
    """URL pública del catálogo docente de la unidad (física o administrativa)."""
    slug = (unidad.get('slug') or '').strip()
    if not slug:
        return ''
    if unidad.get('categoria') == 'administrativa':
        return f'/catalogo/unidades-administrativas/{slug}'
    return f'/catalogo/unidades/{slug}'


def etiqueta_tipo_unidad(unidad):
    """Texto breve del tipo y categoría de la unidad para la tarjeta."""
    tipo = (unidad.get('tipo') or '').strip()
    categoria = ('Administrativa'
                 if unidad.get('categoria') == 'administrativa' else 'Física')
    return f'{tipo} · {categoria}' if tipo else categoria


def render_tarjeta_unidad(unidad, titulo_html='', texto_html=''):
    """HTML canónico de una tarjeta de unidad ejecutora.

    La usan tanto el editor (previsualización al insertar) como el
    proveedor que refresca la tarjeta al guardar/mostrar. `titulo_html` y
    `texto_html` ya vienen saneados; el resto se escapa aquí.
    """
    slug = (unidad.get('slug') or '').strip()
    nombre_texto = (unidad.get('nombre') or '').strip()
    nombre = _html.escape(nombre_texto)
    url = url_catalogo_unidad(unidad)
    foto = foto_url_unidad(unidad)
    alt = _html.escape(f'Unidad ejecutora: {nombre_texto}', quote=True)
    imagen = (f'<img src="{_html.escape(foto, quote=True)}" '
              f'alt="{alt}" loading="lazy">')
    if url:
        href = _html.escape(url, quote=True)
        enlace_imagen = (
            f'<a class="unidad-tarjeta-imagen" href="{href}" '
            f'target="_blank" rel="noopener noreferrer">{imagen}</a>')
        enlace_nombre = (
            f'<a class="unidad-tarjeta-unidad" href="{href}" '
            f'target="_blank" rel="noopener noreferrer">{nombre}</a>')
    else:
        enlace_imagen = imagen
        enlace_nombre = f'<span class="unidad-tarjeta-unidad">{nombre}</span>'
    tipo = _html.escape(etiqueta_tipo_unidad(unidad))
    partes = [
        enlace_imagen,
        '<span class="unidad-tarjeta-contenido">',
        enlace_nombre,
        f'<span class="unidad-tarjeta-tipo">{tipo}</span>',
    ]
    if titulo_html:
        partes.append(
            f'<span class="unidad-tarjeta-titulo">{titulo_html}</span>')
    if texto_html:
        partes.append(
            f'<span class="unidad-tarjeta-texto">{texto_html}</span>')
    partes.append('</span>')
    return (f'<div class="unidad-tarjeta" '
            f'data-unidad-slug="{_html.escape(slug, quote=True)}">'
            f'{"".join(partes)}</div>')


def procesar_tarjetas_unidad(html_texto):
    """Refresca las tarjetas de unidad con imagen/nombre/tipo actuales.

    Igual que las tarjetas de documento, la tarjeta guardada es una foto
    del momento de la inserción: si la unidad sigue existiendo, se
    reconstruye con su foto actual (o el fallback) y su nombre/tipo
    vigentes, conservando el título y el texto que añadió el autor. Si la
    unidad ya no existe, la tarjeta queda tal cual se guardó.
    """
    if not html_texto or 'unidad-tarjeta' not in html_texto or unidades is None:
        return html_texto
    slugs = {
        _html.unescape(m.group(1))
        for m in _RE_TARJETA_UNIDAD.finditer(html_texto)
        if m.group(1)
    }
    if not slugs:
        return html_texto
    mapa = {}
    for doc in unidades.find({'slug': {'$in': list(slugs)}}):
        slug = (doc.get('slug') or '').strip()
        if slug:
            mapa[slug] = doc
    if not mapa:
        return html_texto

    def _reemplazar(m):
        slug = _html.unescape(m.group(1) or '').strip()
        unidad = mapa.get(slug)
        if not unidad:
            return m.group(0)
        interior = m.group(2)
        titulo = _RE_TITULO_UNIDAD.search(interior)
        texto = _RE_TEXTO_UNIDAD.search(interior)
        return render_tarjeta_unidad(
            unidad,
            titulo.group(1) if titulo else '',
            texto.group(1) if texto else '')

    return _RE_TARJETA_UNIDAD.sub(_reemplazar, html_texto)


def es_imagen_destacada_valida(url):
    """La imagen destacada solo puede ser una imagen propia ya subida a
    la biblioteca (/static/uploads/imagenes/<archivo>)."""
    if not url or '..' in url or url.count('/') != 4:
        return False
    return url.startswith('/static/uploads/imagenes/') and '.' in url.rsplit('/', 1)[-1]


def init_publicaciones_services(db):
    global paginas, posts, categorias, convocatorias, multimedia, redirecciones, unidades
    paginas = db['paginas']
    posts = db['posts']
    categorias = db['categorias']
    convocatorias = db['convocatorias']
    multimedia = db['multimedia']
    redirecciones = db['redirecciones']
    unidades = db['unidades']

    # Las tarjetas de unidad ya insertadas refrescan imagen/nombre/tipo
    # actuales al guardar y al mostrar el contenido.
    from app.rich_text import establecer_proveedor_unidad
    establecer_proveedor_unidad(procesar_tarjetas_unidad)

    # Índices: un fallo al crearlos no debe impedir el arranque (patrón votacion).
    indices = [
        (paginas, [('padre_clave', ASCENDING), ('slug', ASCENDING)], {'unique': True}),
        (posts, [('slug', ASCENDING)], {'unique': True}),
        (categorias, [('slug', ASCENDING)], {'unique': True}),
        (convocatorias, [('slug', ASCENDING)], {'unique': True}),
        (convocatorias, [('fecha_cierre', ASCENDING)], {}),
        (multimedia, [('url', ASCENDING)], {'unique': True}),
        (redirecciones, [('origen', ASCENDING)], {'unique': True}),
    ]
    for coleccion, claves, kwargs in indices:
        try:
            coleccion.create_index(claves, **kwargs)
        except Exception:
            pass


# Secciones públicas existentes que actúan como raíz virtual del árbol de páginas.
SECCIONES_VIRTUALES = ('docencia', 'investigacion')
TITULOS_SECCIONES_VIRTUALES = {
    'docencia': 'Docencia',
    'investigacion': 'Investigación',
}

# Primer segmento de URL ya ocupado por rutas existentes (app.py y blueprints):
# una página raíz no puede usar estos slugs porque colisionarían con ellas.
SLUGS_RESERVADOS_RAIZ = {
    'p', 'static', 'tablero', 'catalogo', 'nosotros', 'docencia',
    'investigacion', 'prensa', 'contacto', 'api', 'iniciar_sesion', 'salir', 'registrar',
    'inscripcion', 'votacion', 'nube', 'eventos', 'certificado',
    'constancia', 'repositorio', 'encuesta', 'buscar_certificados',
    'validar_certificado', 'descargar_archivo', 'get-otp', 'carrusel',
    'temporizador', 'randomizer', 'musica-ambiental', 'logs',
    'descargar_log', 'mockups', 'politica-privacidad',
    'coordinadores-docentes', 'reservas',
    # Resto de primeros segmentos existentes en app.py
    'actualizar_campo_evaluacion', 'actualizar_campo_evento',
    'actualizar_campo_participante', 'actualizar_campo_resultado_examen',
    'cierre', 'editar_coorganizador', 'editar_participante', 'editar_ponente',
    'eliminar_archivo', 'eliminar_archivo_evento', 'eliminar_encuesta_bd',
    'eliminar_participante', 'eliminar_participante_bd', 'evento',
    'preregistro', 'preview-certificado', 'preview-constancia',
    'registrar_extemporaneo', 'registrar_organizador',
    'registrar_participante', 'registrar_ponente', 'resumen',
    # Primeros segmentos de blueprints registrados
    'bases-de-datos', 'certificado-externo', 'concurso', 'concurso_login',
    'concurso_logout', 'concurso_poster', 'concurso_investigacion',
    'editar_poster', 'evaluar_poster', 'evaluar_posters', 'live',
    'registrar_jurado', 'registrar_poster', 'jurado_login',
    'ver_calificaciones', 'asistencia-controlada', 'eventos-padre',
}


def slugificar(texto):
    """Convierte un texto en slug: minúsculas, sin tildes, guiones simples."""
    if not texto:
        return ''
    descompuesto = unicodedata.normalize('NFKD', str(texto))
    ascii_texto = descompuesto.encode('ascii', 'ignore').decode('ascii').lower()
    con_guiones = re.sub(r'[\s_]+', '-', ascii_texto)
    sin_simbolos = re.sub(r'[^a-z0-9-]', '', con_guiones)
    colapsado = re.sub(r'-+', '-', sin_simbolos)
    return colapsado.strip('-')


def padre_clave(padre_tipo, padre_id='', padre_seccion=''):
    """Clave del padre usada para unicidad y resolución: pagina:<id>,
    seccion:<slug virtual> o '' para páginas raíz."""
    if padre_tipo == 'pagina':
        return f'pagina:{padre_id}'
    if padre_tipo == 'seccion':
        return f'seccion:{padre_seccion}'
    return ''


def validar_slug_pagina(slug, clave_padre):
    """Valida formato y reserva de raíz de un slug de página. Lanza ValueError."""
    if not slug or not re.fullmatch(r'[a-z0-9]+(-[a-z0-9]+)*', slug or ''):
        raise ValueError(
            'El slug debe tener solo minúsculas, números y guiones simples (ej: mi-pagina).'
        )
    if clave_padre == '' and slug in SLUGS_RESERVADOS_RAIZ:
        raise ValueError(
            f'El slug «{slug}» está reservado porque colisiona con una ruta existente del sitio.'
        )


def slug_ocupado_en_prensa(slug, excluir_post_id=None, excluir_categoria_id=None):
    """True si el slug ya lo usa un post o una categoría.

    Posts y categorías comparten el espacio público /prensa/<slug>, así
    que el slug debe ser único entre ambas colecciones. Al editar se
    pasa el id propio para no colisionar consigo mismo.
    """
    exclusion_post = str(excluir_post_id) if excluir_post_id is not None else None
    if posts is not None:
        post = posts.find_one({'slug': slug})
        if post and (exclusion_post is None or str(post.get('_id')) != exclusion_post):
            return True
    exclusion_categoria = (str(excluir_categoria_id)
                            if excluir_categoria_id is not None else None)
    if categorias is not None:
        categoria = categorias.find_one({'slug': slug})
        if categoria and (exclusion_categoria is None
                           or str(categoria.get('_id')) != exclusion_categoria):
            return True
    return False


def _buscar_pagina_por_id(padre_id):
    if paginas is None or not padre_id:
        return None
    try:
        from bson import ObjectId
        consulta = ObjectId(str(padre_id))
    except Exception:
        consulta = str(padre_id)
    try:
        return paginas.find_one({'_id': consulta})
    except Exception:
        return None


def cadena_ancestros(pagina):
    """Ancestros de una página, raíz primero. Si el padre raíz es una sección
    virtual, el primer elemento es un pseudo-documento de esa sección."""
    if not pagina:
        return []
    ancestros = []
    seccion_virtual = ''
    visitados = set()
    actual = pagina
    while actual:
        id_actual = str(actual.get('_id') or '')
        if id_actual:
            if id_actual in visitados:
                break
            visitados.add(id_actual)
        padre_tipo = actual.get('padre_tipo') or ''
        if padre_tipo == 'seccion':
            seccion_virtual = actual.get('padre_seccion') or ''
            break
        if padre_tipo == 'pagina' and actual.get('padre_id'):
            padre = _buscar_pagina_por_id(actual.get('padre_id'))
            if not padre:
                break
            ancestros.append(padre)
            actual = padre
            continue
        break
    ancestros.reverse()
    resultado = []
    if seccion_virtual:
        resultado.append({
            'titulo': TITULOS_SECCIONES_VIRTUALES.get(
                seccion_virtual, seccion_virtual.capitalize()),
            'es_seccion_virtual': True,
            'slug': seccion_virtual,
        })
    resultado.extend(ancestros)
    return resultado


def construir_url_pagina(pagina):
    """URL pública de una página a partir de la cadena de ancestros."""
    segmentos = []
    for ancestro in cadena_ancestros(pagina):
        slug = ancestro.get('slug') or ''
        if slug:
            segmentos.append(slug)
    slug_propio = (pagina or {}).get('slug') or ''
    if slug_propio:
        segmentos.append(slug_propio)
    return '/' + '/'.join(segmentos)


def resolver_pagina_publica(segmentos):
    """Resuelve segmentos de URL a una página publicada caminando el árbol.

    El primer segmento puede ser una sección virtual (docencia/investigacion),
    que actúa como raíz; en caso contrario se busca desde la raíz ('').
    Devuelve None si cualquier segmento falta o no está publicado."""
    if paginas is None or not segmentos:
        return None
    segmentos = [s for s in segmentos if s]
    if not segmentos:
        return None
    clave = ''
    restantes = segmentos
    if segmentos[0] in SECCIONES_VIRTUALES:
        clave = f'seccion:{segmentos[0]}'
        restantes = segmentos[1:]
        if not restantes:
            return None
    documento = None
    for segmento in restantes:
        documento = paginas.find_one({
            'padre_clave': clave,
            'slug': segmento,
            'estado': 'publicada',
        })
        if not documento:
            return None
        clave = f'pagina:{documento.get("_id")}'
    return documento


def tarjetas_docencia():
    """Enlaces de las tarjetas de la sección pública /docencia.

    Normativa: página publicada «normativa» bajo la sección virtual
    docencia (creada con el formulario de páginas). Convocatorias:
    listado público, solo si existe al menos una convocatoria publicada.
    Cada clave vale None cuando no hay contenido publicado que enlazar;
    la plantilla solo renderiza la tarjeta si su URL no es None.
    """
    normativa = resolver_pagina_publica(['docencia', 'normativa'])
    convocatorias_url = None
    if convocatorias is not None and convocatorias.find_one({'estado': 'publicada'}):
        convocatorias_url = '/docencia/convocatorias'
    return {
        'normativa_url': construir_url_pagina(normativa) if normativa else None,
        'convocatorias_url': convocatorias_url,
    }


def tarjetas_investigacion():
    """Enlaces de las tarjetas de la sección pública /investigacion.

    Normativa: página publicada «normativa» bajo la sección virtual
    investigacion (creada con el formulario de páginas). La clave vale
    None cuando no hay contenido publicado que enlazar.
    """
    normativa = resolver_pagina_publica(['investigacion', 'normativa'])
    return {
        'normativa_url': construir_url_pagina(normativa) if normativa else None,
    }


def extracto_post(post, limite=150):
    """Resumen del post o, si no lo tiene, su contenido en texto plano,
    truncado a `limite` caracteres (con elipsis si se corta)."""
    texto = (post.get('resumen') or '').strip()
    if not texto:
        texto = html_a_texto(post.get('contenido') or '')
    texto = ' '.join(texto.split())
    if len(texto) <= limite:
        return texto
    return texto[:limite - 1].rstrip() + '…'


def texto_para_descripcion(resumen, contenido, limite=155):
    """Texto para la meta descripción SEO de una publicación.

    Reutiliza el `resumen` cuando existe; si no, deriva el texto del
    contenido en plano y lo trunca en frontera de palabra (con elipsis),
    para que la descripción nunca corte una palabra a la mitad.
    """
    texto = (resumen or '').strip()
    if not texto:
        texto = html_a_texto(contenido or '')
    texto = ' '.join(texto.split())
    if len(texto) <= limite:
        return texto
    corte = texto[:limite].rsplit(' ', 1)[0].rstrip(' ,;:')
    return (corte or texto[:limite].rstrip()) + '…'


def registrar_redireccion(origen, destino):
    """Guarda (o actualiza) la redirección 301 origen -> destino.

    Se invoca al cambiar el slug o el padre de contenido ya publicado, para
    que la URL anterior no pase a responder 404. Sin colección inyectada
    (tests sin Mongo) es un no-op.
    """
    if redirecciones is None or not origen or not destino or origen == destino:
        return
    existente = redirecciones.find_one({'origen': origen})
    if existente:
        redirecciones.update_one(
            {'_id': existente.get('_id')}, {'$set': {'destino': destino}})
    else:
        redirecciones.insert_one({'origen': origen, 'destino': destino})


def destino_redireccion(origen):
    """Destino registrado para una URL pública anterior, o None."""
    if redirecciones is None or not origen:
        return None
    documento = redirecciones.find_one({'origen': origen})
    return documento.get('destino') if documento else None


def menu_publico():
    """Árbol de páginas publicadas visibles en el navbar y enlaces del pie.

    Respeta el árbol de páginas (raíz o sección virtual), el orden entre
    hermanos y las marcas `mostrar_menu` / `mostrar_pie` (ausentes =
    visibles). Una página oculta en una marca oculta también su subárbol
    en esa marca. Devuelve
    {'raiz': [...], 'secciones': {'docencia': [...], 'investigacion': [...]},
    'pie': [...]} con nodos {'titulo', 'url', 'hijos'} en raiz/secciones
    y enlaces planos {'titulo', 'url'} en pie.
    """
    vacio = {
        'raiz': [],
        'secciones': {seccion: [] for seccion in SECCIONES_VIRTUALES},
        'pie': [],
    }
    if paginas is None:
        return vacio

    def clave_orden(pagina):
        try:
            orden = int(pagina.get('orden') or 0)
        except (TypeError, ValueError):
            orden = 0
        return (orden, (pagina.get('titulo') or '').lower())

    publicadas = list(paginas.find({'estado': 'publicada'}))

    def armar(campo):
        visibles = [p for p in publicadas if p.get(campo, True) is not False]
        hijos_por_padre = {}
        for pagina in visibles:
            clave = pagina.get('padre_clave') or ''
            hijos_por_padre.setdefault(clave, []).append(pagina)

        def construir(pagina):
            hijos = hijos_por_padre.get(f"pagina:{pagina.get('_id')}", [])
            return {
                'titulo': pagina.get('titulo') or '',
                'url': construir_url_pagina(pagina),
                'hijos': [construir(h) for h in sorted(hijos, key=clave_orden)],
            }

        raiz = [
            construir(p) for p in sorted(hijos_por_padre.get('', []), key=clave_orden)
        ]
        secciones = {}
        for seccion in SECCIONES_VIRTUALES:
            hijos = hijos_por_padre.get(f'seccion:{seccion}', [])
            secciones[seccion] = [
                construir(p) for p in sorted(hijos, key=clave_orden)]
        return raiz, secciones

    raiz, secciones = armar('mostrar_menu')
    raiz_pie, secciones_pie = armar('mostrar_pie')

    def aplanar(nodos):
        enlaces = []
        for nodo in nodos:
            enlaces.append({'titulo': nodo['titulo'], 'url': nodo['url']})
            enlaces.extend(aplanar(nodo['hijos']))
        return enlaces

    pie = aplanar(raiz_pie)
    for seccion in SECCIONES_VIRTUALES:
        pie.extend(aplanar(secciones_pie[seccion]))
    return {'raiz': raiz, 'secciones': secciones, 'pie': pie}


def _zona_panama():
    if ZoneInfo is not None:
        try:
            return ZoneInfo('America/Panama')
        except Exception:
            pass
    return timezone(timedelta(hours=-5))


def ahora_panama():
    """Ahora en America/Panama, naive (sin tzinfo), como el resto del sistema."""
    return datetime.now(_zona_panama()).replace(tzinfo=None)


def _a_fecha(valor):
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


def _a_datetime_naivo(valor):
    """Normaliza un datetime/str a datetime naive en hora de Panamá."""
    if valor is None:
        return None
    if isinstance(valor, str):
        texto = valor.strip()
        if not texto:
            return None
        try:
            valor = datetime.fromisoformat(texto.replace('Z', '+00:00'))
        except ValueError:
            return None
    if isinstance(valor, datetime):
        if valor.tzinfo is not None:
            return valor.astimezone(_zona_panama()).replace(tzinfo=None)
        return valor
    return None


def es_post_publico(post, ahora=None):
    """Un post es público si está publicado o si su fecha programada venció."""
    if not post:
        return False
    estado = post.get('estado')
    if estado == 'publicado':
        return True
    if estado == 'programado':
        fecha = _a_datetime_naivo(post.get('fecha_programada'))
        if fecha is None:
            return False
        referencia = ahora if ahora is not None else ahora_panama()
        if isinstance(referencia, datetime) and referencia.tzinfo is not None:
            referencia = referencia.astimezone(_zona_panama()).replace(tzinfo=None)
        return fecha <= referencia
    return False


def estado_convocatoria(conv, hoy=None):
    """Estado público derivado de las fechas: Borrador / Por abrir / Vigente
    / Cerrada / Archivado, en zona America/Panama.

    Archivado cuando la fecha de examen ya pasó. Con fecha de examen futura
    la convocatoria sigue activa (Vigente) aunque el período de recepción
    haya cerrado; Cerrada queda para eventos sin examen cuyo cierre pasó.
    """
    if not conv or conv.get('estado') == 'borrador':
        return 'Borrador'
    if hoy is None:
        referencia = ahora_panama().date()
    elif isinstance(hoy, datetime):
        referencia = hoy.date()
    else:
        # Acepta date y str ISO (mismo criterio que los campos de la
        # convocatoria); si no se puede interpretar, se usa la fecha actual.
        referencia = _a_fecha(hoy) or ahora_panama().date()
    examen = _a_fecha(conv.get('fecha_examen'))
    if examen and referencia > examen:
        return 'Archivado'
    apertura = _a_fecha(conv.get('fecha_apertura'))
    cierre = _a_fecha(conv.get('fecha_cierre'))
    if apertura or cierre:
        if apertura and referencia < apertura:
            return 'Por abrir'
        if cierre and referencia > cierre and examen is None:
            return 'Cerrada'
        return 'Vigente'
    return 'Vigente'


def _escapar_ics(texto):
    """Escapa un valor de texto iCalendar: \\, ; , y saltos de línea."""
    if texto is None:
        return ''
    return (str(texto)
            .replace('\\', '\\\\')
            .replace(';', '\\;')
            .replace(',', '\\,')
            .replace('\r\n', '\\n')
            .replace('\n', '\\n')
            .replace('\r', '\\n'))


def _fecha_ics(fecha):
    d = _a_fecha(fecha)
    return d.strftime('%Y%m%d') if d else ''


def generar_ics(conv, url_publica):
    """Genera el .ics (un VEVENT de todo el día, alarma -1D). El evento es
    en fecha_cierre; sin cierre (modo solo examen), en fecha_examen."""
    conv = conv or {}
    slug = conv.get('slug') or 'convocatoria'
    titulo = conv.get('titulo') or conv.get('nombre') or ''
    resumen = conv.get('resumen') or ''
    cierre = _a_fecha(conv.get('fecha_cierre')) or _a_fecha(conv.get('fecha_examen'))
    if cierre is None:
        cierre = date.today()
    fin = cierre + timedelta(days=1)
    dtstamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')

    descripcion_partes = []
    if resumen:
        descripcion_partes.append(str(resumen))
    if conv.get('fecha_apertura'):
        f_apertura = _a_fecha(conv.get('fecha_apertura'))
        if f_apertura:
            descripcion_partes.append(f'Apertura: {f_apertura.isoformat()}')
    if conv.get('fecha_examen'):
        f_examen = _a_fecha(conv.get('fecha_examen'))
        if f_examen:
            descripcion_partes.append(f'Examen: {f_examen.isoformat()}')
    if url_publica:
        descripcion_partes.append(str(url_publica))
    descripcion = '\n'.join(descripcion_partes)

    lineas = [
        'BEGIN:VCALENDAR',
        'VERSION:2.0',
        'PRODID:-//CertiCSS//Convocatorias//ES',
        'BEGIN:VEVENT',
        f'UID:{slug}@certicss',
        f'DTSTAMP:{dtstamp}',
        f'DTSTART;VALUE=DATE:{cierre.strftime("%Y%m%d")}',
        f'DTEND;VALUE=DATE:{fin.strftime("%Y%m%d")}',
        f'SUMMARY:{_escapar_ics(titulo)}',
        f'DESCRIPTION:{_escapar_ics(descripcion)}',
        'BEGIN:VALARM',
        'TRIGGER:-P1D',
        'ACTION:DISPLAY',
        f'DESCRIPTION:{_escapar_ics(titulo)}',
        'END:VALARM',
        'END:VEVENT',
        'END:VCALENDAR',
    ]
    return '\r\n'.join(lineas) + '\r\n'
