"""Utilidades de texto enriquecido para la mensajería interna.

El editor del navegador produce HTML; aquí se normaliza a un subconjunto
seguro de etiquetas antes de guardarlo y mostrarlo. También se deriva una
versión en texto plano para las vistas previas de las bandejas.
"""

import re
from html import escape
from html.parser import HTMLParser
from urllib.parse import urlsplit


# Etiquetas que se conservan tal cual en el mensaje.
_TAGS_PERMITIDOS = {
    'p', 'br', 'strong', 'b', 'em', 'i', 'u', 's', 'del',
    'ul', 'ol', 'li', 'blockquote', 'a', 'code', 'pre', 'hr',
    'h1', 'h2', 'h3', 'h4', 'img', 'iframe', 'span',
    'figure', 'figcaption',
}

# Clases de la tarjeta de documento adjunto (editor de publicaciones):
# permitidas en <span> del contenido enriquecido.
_CLASES_TARJETA_DOC = {'doc-tarjeta-titulo', 'doc-tarjeta-desc'}

# Clases de la tarjeta de unidad ejecutora (editor de publicaciones):
# spans internos y enlaces (imagen y nombre de la unidad).
_CLASES_TARJETA_UNIDAD = {
    'unidad-tarjeta-contenido', 'unidad-tarjeta-unidad',
    'unidad-tarjeta-tipo', 'unidad-tarjeta-titulo', 'unidad-tarjeta-texto',
}
_CLASES_ENLACE_UNIDAD = {'unidad-tarjeta-imagen', 'unidad-tarjeta-unidad'}

# Clases de la tarjeta personalizada (editor de publicaciones): imagen de
# biblioteca, título y contenido.
_CLASES_TARJETA_PERSONALIZADA = {
    'tarjeta-personalizada-imagen', 'tarjeta-personalizada-contenido',
    'tarjeta-personalizada-titulo', 'tarjeta-personalizada-texto',
}

# Bloques preservados como <div> (no se convierten en <p>):
# galería de imágenes, tarjeta de unidad ejecutora y tarjeta personalizada.
_CLASE_GALERIA = 'galeria-imagenes'
_CLASE_TARJETA_UNIDAD = 'unidad-tarjeta'
_CLASE_TARJETA_PERSONALIZADA = 'tarjeta-personalizada'

# Slug de unidad admitido en el atributo data-unidad-slug de la tarjeta.
_RE_SLUG_UNIDAD = re.compile(r'^[A-Za-z0-9_-]{1,128}$')

# Etiquetas cuyo contenido se descarta por completo. `iframe` solo es válido
# como embed de YouTube (ver _src_youtube_seguro); el resto siempre se descarta.
_TAGS_DESCARTADOS = {
    'script', 'style', 'iframe', 'object', 'embed', 'svg', 'math',
}

# Etiquetas transparentes: se elimina la etiqueta pero se conserva el texto.
# (span se maneja aparte: solo sobreviven las clases de la tarjeta-documento.)
_TAGS_TRANSPARENTES = {'font'}

_TAGS_SIN_CIERRE = {'br', 'hr', 'img'}

_HREF_ESQUEMAS_PERMITIDOS = {'http', 'https', 'mailto', 'tel'}

_HOSTS_YOUTUBE = {
    'www.youtube.com', 'youtube.com',
    'www.youtube-nocookie.com', 'youtube-nocookie.com',
}
_RE_EMBED_YOUTUBE = re.compile(r'^/embed/([A-Za-z0-9_-]{6,20})/?$')
_RE_DIMENSION_IMG = re.compile(r'^\d+%?$')
# id de ancla seguro en encabezados (índice «En esta página» de publicaciones).
_RE_ID_ANCLA = re.compile(r'^[A-Za-z0-9_-]{1,64}$')
_TAGS_ENCABEZADO = {'h1', 'h2', 'h3', 'h4'}
_RE_DIMENSION_IFRAME = re.compile(r'^\d+$')
_ALLOW_YOUTUBE = {
    'accelerometer', 'autoplay', 'clipboard-write', 'encrypted-media',
    'gyroscope', 'picture-in-picture', 'web-share',
}
_REFERRERPOLICY_YOUTUBE = {'strict-origin-when-cross-origin', 'no-referrer'}
_LOADING_PERMITIDO = {'lazy', 'eager'}

_BLOQUES_TEXTO = {
    'p', 'div', 'li', 'h1', 'h2', 'h3', 'h4',
    'blockquote', 'pre', 'tr', 'figure', 'figcaption',
}

# Caracteres invisibles que no cuentan como contenido real.
_INVISIBLES = dict.fromkeys(
    ord(c) for c in '\u200b\u200c\u200d\u2060\ufeff\u00ad')


def _href_seguro(valor):
    """Devuelve el href si es seguro para mostrarlo; si no, None."""
    if not valor:
        return None
    valor = valor.strip()
    if not valor:
        return None
    partes = urlsplit(valor)
    esquema = (partes.scheme or '').lower()
    if esquema:
        return valor if esquema in _HREF_ESQUEMAS_PERMITIDOS else None
    # Evita URLs protocol-relative (//sitio o \\sitio) y esquemas camuflados.
    if (len(valor) >= 2 and valor[0] in ('/', '\\')
            and valor[1] in ('/', '\\')):
        return None
    if ':' in valor.split('/', 1)[0].split('?', 1)[0]:
        return None
    return valor


def _src_img_seguro(valor):
    """Devuelve el src de una imagen si es seguro; si no, None.

    Solo URL absolutas http/https o rutas absolutas del propio sitio
    (empiezan por `/` pero no por `//`). data:/javascript:/etc. se rechazan.
    """
    if not valor:
        return None
    valor = valor.strip()
    if not valor or any(c.isspace() for c in valor):
        return None
    partes = urlsplit(valor)
    esquema = (partes.scheme or '').lower()
    if esquema:
        if esquema in ('http', 'https') and partes.netloc:
            return valor
        return None
    if valor.startswith('/') and not valor.startswith('//') and not valor.startswith('/\\'):
        return valor
    return None


def _src_youtube_seguro(valor):
    """Normaliza un src de iframe a embed de YouTube; si no aplica, None."""
    if not valor:
        return None
    valor = valor.strip()
    if not valor or any(c.isspace() for c in valor):
        return None
    try:
        partes = urlsplit(valor)
        puerto = partes.port
    except ValueError:
        return None
    esquema = (partes.scheme or '').lower()
    if esquema not in ('http', 'https'):
        return None
    host = (partes.hostname or '').lower()
    if host not in _HOSTS_YOUTUBE:
        return None
    if partes.username or partes.password or puerto is not None:
        return None
    coincidencia = _RE_EMBED_YOUTUBE.match(partes.path or '')
    if not coincidencia:
        return None
    return f'https://{host}/embed/{coincidencia.group(1)}'


def _atributos_dict(attrs):
    resultado = {}
    for clave, valor in attrs:
        clave = (clave or '').lower()
        if clave not in resultado:
            resultado[clave] = valor
    return resultado


def _atributo_escapado(nombre, valor):
    return f' {nombre}="{escape(valor, quote=True)}"'


# Proveedor opcional de imágenes (variantes optimizadas): recibe el src
# pedido y devuelve (url_original, url_vista) para mostrar la vista y
# enlazar al original.
_proveedor_imagen = None


def establecer_proveedor_imagen(proveedor):
    global _proveedor_imagen
    _proveedor_imagen = proveedor


def _resolver_imagen(src):
    if _proveedor_imagen is None:
        return src, src
    try:
        resultado = _proveedor_imagen(src)
    except Exception:
        return src, src
    if (isinstance(resultado, tuple) and len(resultado) == 2
            and resultado[0] and resultado[1]):
        return resultado[0], resultado[1]
    return src, src


def _atributos_img(attrs, es_primera=False):
    """Devuelve (atributos, url_original) para <img>, o None si el src no es seguro.

    La primera imagen válida del fragmento se marca eager con prioridad alta
    (suele ser la candidata a LCP en las páginas públicas); el resto va lazy.
    Un `loading` explícito válido del autor siempre se respeta.
    """
    datos = _atributos_dict(attrs)
    src = _src_img_seguro(datos.get('src'))
    if src is None:
        return None
    src_original, src_vista = _resolver_imagen(src)
    salida = _atributo_escapado('src', src_vista)
    for nombre in ('alt', 'title'):
        if datos.get(nombre) is not None:
            salida += _atributo_escapado(nombre, datos[nombre])
    for nombre in ('width', 'height'):
        valor = datos.get(nombre)
        if valor is not None and _RE_DIMENSION_IMG.match(valor.strip()):
            salida += _atributo_escapado(nombre, valor.strip())
    loading = (datos.get('loading') or '').strip().lower()
    # Se conserva un fetchpriority valido del autor (o de una pasada previa
    # del saneador, que ya lo habia emitido para la primera imagen), para
    # que sanear dos veces el mismo HTML sea idempotente en este atributo.
    prioridad = (datos.get('fetchpriority') or '').strip().lower()
    if prioridad not in ('high', 'low', 'auto'):
        prioridad = ''
    if loading in _LOADING_PERMITIDO:
        salida += _atributo_escapado('loading', loading)
    elif es_primera:
        salida += ' loading="eager"'
        if not prioridad:
            salida += ' fetchpriority="high"'
    else:
        salida += ' loading="lazy"'
    if prioridad:
        salida += _atributo_escapado('fetchpriority', prioridad)
    return salida, src_original


def _atributos_iframe(attrs):
    """Atributos seguros para <iframe> de YouTube, o None si no es válido."""
    datos = _atributos_dict(attrs)
    src = _src_youtube_seguro(datos.get('src'))
    if src is None:
        return None
    salida = _atributo_escapado('src', src)
    for nombre in ('width', 'height'):
        valor = datos.get(nombre)
        if valor is not None and _RE_DIMENSION_IFRAME.match(valor.strip()):
            salida += _atributo_escapado(nombre, valor.strip())
    if datos.get('title') is not None:
        salida += _atributo_escapado('title', datos['title'])
    else:
        salida += ' title="Video de YouTube"'
    if datos.get('allow') is not None:
        tokens = [t.lower() for t in re.split(r'[\s;]+', datos['allow'].strip()) if t]
        permitidos = []
        for token in tokens:
            if token in _ALLOW_YOUTUBE and token not in permitidos:
                permitidos.append(token)
        if permitidos:
            salida += _atributo_escapado('allow', '; '.join(permitidos))
    if 'allowfullscreen' in datos:
        salida += ' allowfullscreen'
    loading = (datos.get('loading') or '').strip().lower()
    if loading in _LOADING_PERMITIDO:
        salida += _atributo_escapado('loading', loading)
    else:
        salida += ' loading="lazy"'
    referrerpolicy = (datos.get('referrerpolicy') or '').strip().lower()
    if referrerpolicy in _REFERRERPOLICY_YOUTUBE:
        salida += _atributo_escapado('referrerpolicy', referrerpolicy)
    return salida


class _LimpiadorHTML(HTMLParser):
    def __init__(self, nivel_minimo_encabezado=1, nivel_maximo_encabezado=4):
        super().__init__(convert_charrefs=True)
        self._salida = []
        self._pila = []
        self._en_pila = set()
        self._saltar = 0
        self._nivel_minimo_encabezado = nivel_minimo_encabezado
        self._nivel_maximo_encabezado = nivel_maximo_encabezado
        self._imagenes_vistas = 0

    def _encabezado_fuera_de_rango(self, tag):
        nivel = int(tag[1])
        return nivel < self._nivel_minimo_encabezado or nivel > self._nivel_maximo_encabezado

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag == 'iframe':
            # Solo se conserva un embed válido de YouTube; cualquier otro
            # iframe se descarta con su contenido, como antes.
            if self._saltar:
                self._saltar += 1
                return
            atributos = _atributos_iframe(attrs)
            if atributos is None:
                self._saltar += 1
                return
            self._salida.append(f'<iframe{atributos}>')
            self._pila.append('iframe')
            self._en_pila.add('iframe')
            return
        if tag in _TAGS_DESCARTADOS:
            self._saltar += 1
            return
        if self._saltar:
            return
        if tag == 'span':
            # Solo se conservan los spans con clase propia de las tarjetas
            # de documento y de unidad; el resto sigue transparente.
            clase = (next((v for k, v in attrs if k.lower() == 'class'), '') or '').strip()
            if (clase in _CLASES_TARJETA_DOC or clase in _CLASES_TARJETA_UNIDAD
                    or clase in _CLASES_TARJETA_PERSONALIZADA):
                self._salida.append(f'<span class="{clase}">')
                self._pila.append('span')
                self._en_pila.add('span')
            return
        if tag in _TAGS_TRANSPARENTES:
            return
        if tag == 'div':
            clase = (next((v for k, v in attrs if k.lower() == 'class'), '') or '').strip()
            if clase == _CLASE_GALERIA:
                self._salida.append(f'<div class="{_CLASE_GALERIA}">')
                self._pila.append('div')
                self._en_pila.add('div')
                return
            if clase == _CLASE_TARJETA_UNIDAD:
                slug = (next(
                    (v for k, v in attrs if k.lower() == 'data-unidad-slug'),
                    '') or '').strip()
                extra = ''
                if slug and _RE_SLUG_UNIDAD.match(slug):
                    extra = f' data-unidad-slug="{escape(slug, quote=True)}"'
                self._salida.append(
                    f'<div class="{_CLASE_TARJETA_UNIDAD}"{extra}>')
                self._pila.append('div')
                self._en_pila.add('div')
                return
            if clase == _CLASE_TARJETA_PERSONALIZADA:
                self._salida.append(
                    f'<div class="{_CLASE_TARJETA_PERSONALIZADA}">')
                self._pila.append('div')
                self._en_pila.add('div')
                return
            tag = 'p'
        if tag in _TAGS_ENCABEZADO and self._encabezado_fuera_de_rango(tag):
            # Encabezado fuera del rango permitido (p. ej. un <h1> dentro del
            # contenido de una publicación): se degrada a párrafo.
            tag = 'p'
        if tag not in _TAGS_PERMITIDOS:
            return

        atributos = ''
        if tag == 'a':
            href = next((v for k, v in attrs if k.lower() == 'href'), None)
            seguro = _href_seguro(href)
            if seguro is not None:
                clase = (next((v for k, v in attrs if k.lower() == 'class'), '') or '').strip()
                if (clase == 'doc-tarjeta' or clase == 'tarjeta-personalizada-imagen'
                        or clase in _CLASES_ENLACE_UNIDAD):
                    atributos = (f' class="{clase}" href="{escape(seguro, quote=True)}"'
                                 ' target="_blank" rel="noopener noreferrer"')
                else:
                    atributos = (f' href="{escape(seguro, quote=True)}"'
                                 ' rel="noopener noreferrer"')
        elif tag in _TAGS_ENCABEZADO:
            ident = next((v for k, v in attrs if k.lower() == 'id'), None)
            if ident and _RE_ID_ANCLA.match(ident.strip()):
                atributos = f' id="{escape(ident.strip(), quote=True)}"'
        elif tag == 'img':
            resuelto = _atributos_img(attrs, es_primera=self._imagenes_vistas == 0)
            if resuelto is None:
                return
            self._imagenes_vistas += 1
            atributos, src_original = resuelto
            # La imagen se enlaza a su original (nueva pestaña) para poder
            # verla en tamaño completo; si ya está dentro de un enlace
            # del autor, se respeta ese destino sin anidar otro <a>.
            if 'a' not in self._en_pila:
                if src_original:
                    self._salida.append(
                        f'<a href="{escape(src_original, quote=True)}" target="_blank" '
                        'rel="noopener noreferrer">')
                    self._salida.append(f'<img{atributos}></a>')
                    return
        self._salida.append(f'<{tag}{atributos}>')
        if tag not in _TAGS_SIN_CIERRE:
            self._pila.append(tag)
            self._en_pila.add(tag)

    def handle_startendtag(self, tag, attrs):
        tag = tag.lower()
        if tag == 'iframe':
            if self._saltar:
                return
            atributos = _atributos_iframe(attrs)
            if atributos is not None:
                self._salida.append(f'<iframe{atributos}></iframe>')
            return
        # Una etiqueta descartada autocerrada no abre un bloque que haya que
        # saltar: si se incrementara el contador, se perdería el texto siguiente.
        if tag in _TAGS_DESCARTADOS:
            return
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == 'iframe' and self._saltar:
            # Cierre de un iframe descartado (inválido o anidado en un bloque
            # descartado); el iframe válido en pila no pasa por aquí.
            self._saltar -= 1
            return
        if tag != 'iframe' and tag in _TAGS_DESCARTADOS:
            if self._saltar:
                self._saltar -= 1
            return
        if self._saltar:
            return
        if tag == 'div' and 'div' in self._en_pila:
            while self._pila:
                actual = self._pila.pop()
                self._en_pila.discard(actual)
                self._salida.append(f'</{actual}>')
                if actual == 'div':
                    break
            return
        if tag == 'div':
            tag = 'p'
        if tag in _TAGS_ENCABEZADO and self._encabezado_fuera_de_rango(tag):
            # Cierre del encabezado degradado a párrafo en la apertura.
            tag = 'p'
        if (tag in _TAGS_TRANSPARENTES or tag not in _TAGS_PERMITIDOS
                or tag in _TAGS_SIN_CIERRE):
            return
        if tag in self._en_pila:
            while self._pila:
                actual = self._pila.pop()
                self._en_pila.discard(actual)
                self._salida.append(f'</{actual}>')
                if actual == tag:
                    break

    def handle_data(self, data):
        if not self._saltar:
            self._salida.append(escape(data))

    def resultado(self):
        while self._pila:
            actual = self._pila.pop()
            self._en_pila.discard(actual)
            self._salida.append(f'</{actual}>')
        return ''.join(self._salida)


# Proveedor opcional de metadatos de documentos (biblioteca de medios):
# si está registrado, el HTML saneado pasa por él para refrescar las
# tarjetas de documento con el título/descripción actuales del archivo.
_proveedor_metadatos = None


def establecer_proveedor_metadatos(proveedor):
    global _proveedor_metadatos
    _proveedor_metadatos = proveedor


# Proveedor opcional de tarjetas de unidad ejecutora: recibe el HTML ya
# saneado y refresca cada tarjeta con la imagen, el nombre y el tipo
# actuales de la unidad en la base de datos.
_proveedor_unidad = None


def establecer_proveedor_unidad(proveedor):
    global _proveedor_unidad
    _proveedor_unidad = proveedor


def sanitizar_html(texto, nivel_minimo_encabezado=1, nivel_maximo_encabezado=4):
    """Devuelve el HTML del mensaje limitado a etiquetas y atributos seguros.

    El rango de encabezados permitido degrada a párrafo lo que quede fuera
    (las publicaciones usan 2–3 para no competir con el <h1> de la
    plantilla; mensajería conserva el rango histórico completo de 1–4).
    """
    if not texto:
        return ''
    parser = _LimpiadorHTML(
        nivel_minimo_encabezado=nivel_minimo_encabezado,
        nivel_maximo_encabezado=nivel_maximo_encabezado)
    parser.feed(texto)
    parser.close()
    resultado = parser.resultado()
    if _proveedor_unidad is not None and 'unidad-tarjeta' in resultado:
        try:
            resultado = _proveedor_unidad(resultado)
        except Exception:
            pass  # Sin datos de la unidad se muestra la tarjeta tal cual venía.
    if _proveedor_metadatos is not None and 'doc-tarjeta' in resultado:
        try:
            resultado = _proveedor_metadatos(resultado)
        except Exception:
            pass  # Sin metadatos se muestra la tarjeta tal cual venía.
    return resultado


class _ExtractorTexto(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._partes = []
        self._saltar = 0

    def _salto(self):
        if self._partes and not self._partes[-1].endswith('\n'):
            self._partes.append('\n')

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in _TAGS_DESCARTADOS:
            self._saltar += 1
            return
        if self._saltar:
            return
        if tag == 'br':
            self._partes.append('\n')
        elif tag in _BLOQUES_TEXTO:
            self._salto()
            if tag == 'li':
                self._partes.append('- ')

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in _TAGS_DESCARTADOS:
            if self._saltar:
                self._saltar -= 1
            return
        if self._saltar:
            return
        if tag in _BLOQUES_TEXTO:
            self._salto()

    def handle_data(self, data):
        if not self._saltar:
            self._partes.append(data)

    def texto(self):
        crudo = ''.join(self._partes).translate(_INVISIBLES)
        lineas = [linea.strip() for linea in crudo.splitlines()]
        resultado = []
        for linea in lineas:
            if not linea and (not resultado or not resultado[-1]):
                continue
            resultado.append(linea)
        return '\n'.join(resultado).strip()


def html_a_texto(texto_html):
    """Convierte el HTML del mensaje en texto plano legible."""
    if not texto_html:
        return ''
    parser = _ExtractorTexto()
    parser.feed(texto_html)
    parser.close()
    return parser.texto()
