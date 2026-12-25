"""Tests del texto enriquecido de la mensajería interna.

El cuerpo de un mensaje puede redactarse con formato (negrita, listas,
enlaces). Antes de guardarlo se sanitiza para impedir HTML peligroso.
"""

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.rich_text import sanitizar_html, html_a_texto


def test_conserva_formato_permitido():
    html = ('<p><strong>Hola</strong> <em>mundo</em></p>'
            '<ul><li>uno</li><li>dos</li></ul>')
    assert sanitizar_html(html) == html


def test_elimina_scripts_y_su_contenido():
    limpio = sanitizar_html('<p>Antes</p><script>alert("x")</script><p>Después</p>')
    assert 'script' not in limpio.lower()
    assert 'alert' not in limpio
    assert 'Antes' in limpio and 'Después' in limpio


def test_elimina_atributos_peligrosos():
    limpio = sanitizar_html('<p onclick="alert(1)">Texto</p>')
    assert 'onclick' not in limpio
    assert limpio == '<p>Texto</p>'


def test_rechaza_enlaces_javascript():
    limpio = sanitizar_html('<a href="javascript:alert(1)">clic</a>')
    assert 'javascript' not in limpio.lower()
    assert 'href' not in limpio
    assert 'clic' in limpio


def test_acepta_enlaces_seguros():
    limpio = sanitizar_html('<a href="https://css.gob.pa">CSS</a>')
    assert 'href="https://css.gob.pa"' in limpio
    assert 'rel="noopener noreferrer"' in limpio


def test_normaliza_div_y_span():
    limpio = sanitizar_html('<div>Hola <span>mundo</span></div>')
    assert limpio == '<p>Hola mundo</p>'


def test_html_a_texto_extrae_contenido_legible():
    texto = html_a_texto('<p>Hola <strong>mundo</strong></p><ul><li>uno</li></ul>')
    assert texto == 'Hola mundo\n- uno'


def test_html_a_texto_ignora_scripts():
    assert html_a_texto('<p>Visible</p><script>secreto</script>') == 'Visible'


def test_html_a_texto_vacio():
    assert html_a_texto('<p><br></p>') == ''


def test_autocerrado_descartado_no_pierde_lo_siguiente():
    assert sanitizar_html('<svg/>hola') == 'hola'
    assert sanitizar_html('<p>a</p><script/>b') == '<p>a</p>b'


def test_rechaza_protocol_relative_con_barra_invertida():
    assert 'href' not in sanitizar_html('<a href="\\\\evil.test">x</a>')


def test_texto_invisible_no_cuenta_como_contenido():
    assert html_a_texto('<p>&#8203;</p>') == ''
    assert html_a_texto('<p>&shy;</p>') == ''
    assert html_a_texto('<p>\ufeff</p>') == ''


def test_editor_tiene_fallback_sin_javascript():
    ruta = os.path.join(
        os.path.dirname(__file__), '..', 'templates', '_editor_rico.html')
    with open(ruta, encoding='utf-8') as archivo:
        contenido = archivo.read()
    assert 'name="cuerpo"' in contenido
    assert '<noscript>' in contenido


# --- Galerías de imágenes ---

def test_conserva_galeria_de_imagenes():
    html = ('<div class="galeria-imagenes">'
            '<figure><img src="/static/uploads/imagenes/a.jpg" alt="A">'
            '<figcaption>Primera</figcaption></figure>'
            '<figure><img src="/static/uploads/imagenes/b.jpg" alt="B"></figure>'
            '</div>')
    limpio = sanitizar_html(html)
    assert limpio.startswith('<div class="galeria-imagenes">')
    assert limpio.endswith('</div>')
    assert limpio.count('<figure>') == 2
    assert '<figcaption>Primera</figcaption>' in limpio
    assert 'src="/static/uploads/imagenes/a.jpg"' in limpio
    assert 'src="/static/uploads/imagenes/b.jpg"' in limpio


def test_div_comun_o_con_clase_ajena_sigue_siendo_parrafo():
    assert sanitizar_html('<div>Hola</div>') == '<p>Hola</p>'
    assert sanitizar_html('<div class="galeria-otra">Hola</div>') == '<p>Hola</p>'


def test_galeria_rechaza_atributos_peligrosos_e_imagenes_inseguras():
    limpio = sanitizar_html(
        '<div class="galeria-imagenes" onclick="alert(1)" style="color:red">'
        '<figure><img src="javascript:alert(1)" onerror="alert(2)">'
        '<img src="data:image/png;base64,xx"></figure></div>')
    assert 'onclick' not in limpio
    assert 'onerror' not in limpio
    assert 'javascript' not in limpio.lower()
    assert 'data:image' not in limpio
    assert 'style=' not in limpio
    assert '<div class="galeria-imagenes">' in limpio


def test_galeria_descarta_scripts():
    limpio = sanitizar_html(
        '<div class="galeria-imagenes"><script>alert(1)</script>'
        '<figure><img src="/static/uploads/imagenes/a.jpg"></figure></div>')
    assert 'script' not in limpio.lower()
    assert 'alert' not in limpio
    assert 'src="/static/uploads/imagenes/a.jpg"' in limpio


def test_galeria_sobrevive_a_doble_saneado():
    html = ('<div class="galeria-imagenes">'
            '<figure><img src="/static/uploads/imagenes/a.jpg" alt="A"></figure>'
            '</div>')
    assert '<div class="galeria-imagenes">' in sanitizar_html(sanitizar_html(html))


def test_editor_rico_incluye_galeria_y_hoja_masonry():
    base = os.path.join(os.path.dirname(__file__), '..')
    with open(os.path.join(base, 'templates', '_editor_rico.html'), encoding='utf-8') as archivo:
        plantilla = archivo.read()
    assert 'data-comando="galeria"' in plantilla
    assert '_galeria_modal' in plantilla
    assert 'galeria-imagenes' in plantilla
    with open(os.path.join(base, 'static', 'css', 'custom.css'), encoding='utf-8') as archivo:
        estilos = archivo.read()
    assert '.galeria-imagenes' in estilos
    assert 'column-count' in estilos


# --- Lightbox público: modal imagen por imagen (solo post/convocatoria/página) ---

def test_plantillas_publicas_cargan_lightbox():
    base = os.path.join(os.path.dirname(__file__), '..')
    for plantilla in ('publico_post.html', 'publico_convocatoria.html',
                      'publico_pagina.html'):
        with open(os.path.join(base, 'templates', plantilla), encoding='utf-8') as archivo:
            contenido = archivo.read()
        assert "filename='js/lightbox.js'" in contenido, plantilla
    with open(os.path.join(base, 'static', 'js', 'lightbox.js'), encoding='utf-8') as archivo:
        script = archivo.read()
    assert 'showModal' in script
    assert '.mensaje-rico' in script
    with open(os.path.join(base, 'static', 'css', 'custom.css'), encoding='utf-8') as archivo:
        estilos = archivo.read()
    assert '.lightbox-dialog' in estilos


# --- SEO (S9): primera imagen eager, YouTube perezoso, nivel maximo ---

def test_primera_imagen_eager_y_resto_lazy():
    import re
    salida = sanitizar_html(
        '<p><img src="/static/uploads/imagenes/a.jpg" alt="A">'
        '<img src="/static/uploads/imagenes/b.jpg" alt="B"></p>')
    imagenes = re.findall(r'<img[^>]*>', salida)
    assert len(imagenes) == 2
    assert 'loading="eager"' in imagenes[0]
    assert 'fetchpriority="high"' in imagenes[0]
    assert 'loading="lazy"' in imagenes[1]


def test_primera_imagen_con_fetchpriority_del_autor_no_se_duplica():
    salida = sanitizar_html(
        '<p><img src="/static/uploads/imagenes/a.jpg" fetchpriority="low"></p>')
    assert salida.count('fetchpriority=') == 1
    assert 'fetchpriority="low"' in salida
    assert 'loading="eager"' in salida


def test_imagen_con_loading_explicito_se_respeta():
    salida = sanitizar_html('<p><img src="/static/uploads/imagenes/a.jpg" loading="lazy"></p>')
    assert 'loading="lazy"' in salida
    assert 'fetchpriority' not in salida


def test_iframe_youtube_gana_lazy_y_titulo_por_defecto():
    salida = sanitizar_html(
        '<iframe src="https://www.youtube.com/embed/dQw4w9WgXcQ"></iframe>')
    assert 'loading="lazy"' in salida
    assert 'title="Video de YouTube"' in salida


def test_iframe_youtube_conserva_titulo_del_autor():
    salida = sanitizar_html(
        '<iframe src="https://www.youtube.com/embed/dQw4w9WgXcQ" title="Mi video"></iframe>')
    assert 'title="Mi video"' in salida


def test_nivel_maximo_encabezado_convierte_h1_y_h4_en_parrafo():
    salida = sanitizar_html(
        '<h1>Titular</h1><h2>Seccion</h2><h4>Detalle</h4>',
        nivel_minimo_encabezado=2, nivel_maximo_encabezado=3)
    assert '<h1' not in salida and '<p>Titular</p>' in salida
    assert '<h2>Seccion</h2>' in salida
    assert '<h4' not in salida and '<p>Detalle</p>' in salida


def test_nivel_por_defecto_conserva_h1():
    # Comportamiento previo (mensajeria) intacto sin el parametro nuevo.
    assert '<h1>Titular</h1>' in sanitizar_html('<h1>Titular</h1>')
