"""Regresiones de uso real en publicaciones:

1. Contenido recodificado (`&lt;p&gt;`, `&amp;lt;br&amp;gt;`) al editar/pegar
   HTML como texto: al guardar se repara a etiquetas reales y se sanea.
2. La fecha/hora del post se guarda aunque el estado sea publicado
   (antes solo se conservaba en «programado»; publicar la borraba).
3. El editor carga el contenido guardado como HTML en publicaciones
   (no innerText) y las imágenes ocupan el ancho del contenedor,
   en su ubicación entre párrafos.
"""
import os
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest

from app.publicaciones import services as pub_services
from app.rich_text import sanitizar_html
from test_publicaciones_posts import FakeCollection, _crear_app, _entrar

RAIZ = Path(__file__).resolve().parent.parent


@pytest.fixture()
def cliente(monkeypatch):
    pub_services.paginas = FakeCollection()
    pub_services.posts = FakeCollection()
    pub_services.categorias = FakeCollection()
    pub_services.convocatorias = FakeCollection()
    for modulo in ('admin_posts', 'admin', 'admin_convocatorias'):
        try:
            import importlib
            mod = importlib.import_module(f'app.publicaciones.{modulo}')
            monkeypatch.setattr(mod, 'log_event', lambda mensaje: None)
        except Exception:
            pass
    app = _crear_app()
    with app.test_client() as client:
        _entrar(client, 'administrador')
        yield client
    pub_services.paginas = pub_services.posts = None
    pub_services.categorias = pub_services.convocatorias = None


def _guardar_post(client, **kwargs):
    datos = {
        'titulo': kwargs.get('titulo', 'Taller EKG'),
        'slug': kwargs.get('slug', ''),
        'resumen': kwargs.get('resumen', ''),
        'estado': kwargs.get('estado', 'publicado'),
        'fecha_programada': kwargs.get('fecha_programada', ''),
        'imagen_destacada': kwargs.get('imagen_destacada', ''),
        'cuerpo_html': kwargs.get('cuerpo_html', '<p>Contenido</p>'),
    }
    return client.post('/tablero/publicaciones/posts/nuevo', data=datos)


# --- Reparación de contenido recodificado ---

def test_reparar_solo_codificado():
    crudo = '&lt;p&gt;Hola&lt;/p&gt;&lt;p&gt;&lt;img src="/x.png" alt=""&gt;&lt;/p&gt;'
    reparado = pub_services.reparar_html_codificado(crudo)
    assert '<p>Hola</p>' in reparado
    assert '<img src="/x.png"' in reparado


def test_reparar_doble_codificacion():
    crudo = 'Texto.&amp;lt;br&amp;gt;&amp;lt;br&amp;gt;Otro.&amp;lt;p&amp;gt;&amp;lt;img src=&amp;quot;/i.png&amp;quot;&amp;gt;&amp;lt;/p&amp;gt;'
    reparado = pub_services.reparar_html_codificado(crudo)
    assert '&lt;' not in reparado
    assert '<br>' in reparado and '<p>' in reparado and '<img' in reparado


def test_reparar_no_toca_contenido_normal():
    assert pub_services.reparar_html_codificado('<p>Ya está bien.</p>') == '<p>Ya está bien.</p>'
    assert pub_services.reparar_html_codificado('Pan & vino') == 'Pan & vino'
    assert pub_services.reparar_html_codificado('') == ''


def test_guardar_post_con_html_codificado_queda_saneado(cliente):
    respuesta = _guardar_post(
        cliente,
        cuerpo_html='&lt;p&gt;Hola&lt;/p&gt;&lt;p&gt;&lt;img src="/static/uploads/imagenes/x.png" alt=""&gt;&lt;/p&gt;')
    assert respuesta.status_code == 302
    guardado = pub_services.posts.docs[0]
    assert '<p>Hola</p>' in guardado['contenido']
    assert '<img src="/static/uploads/imagenes/x.png"' in guardado['contenido']
    assert '&lt;p&gt;' not in guardado['contenido']
    assert '&lt;img' not in guardado['contenido']


def test_guardar_post_doble_codificado_queda_legible(cliente):
    respuesta = _guardar_post(
        cliente,
        cuerpo_html='Texto.&amp;lt;br&amp;gt;&amp;lt;p&amp;gt;&amp;lt;img src=&amp;quot;/i.png&amp;quot;&amp;gt;&amp;lt;/p&amp;gt;')
    assert respuesta.status_code == 302
    guardado = pub_services.posts.docs[0]
    assert '&lt;' not in guardado['contenido']
    assert '<img' in guardado['contenido']


# --- Fecha/hora del post ---

def test_fecha_se_guarda_aunque_este_publicado(cliente):
    respuesta = _guardar_post(cliente, estado='publicado',
                               fecha_programada='2026-09-25T10:30')
    assert respuesta.status_code == 302
    assert pub_services.posts.docs[0]['fecha_programada'] == datetime(2026, 9, 25, 10, 30)


def test_publicar_conserva_la_fecha(cliente):
    _guardar_post(cliente, estado='borrador', fecha_programada='2026-09-25T10:30')
    post = pub_services.posts.docs[0]
    respuesta = cliente.post(f"/tablero/publicaciones/posts/{post['_id']}/publicar")
    assert respuesta.status_code == 302
    assert post['estado'] == 'publicado'
    assert post['fecha_programada'] == datetime(2026, 9, 25, 10, 30)


def test_fecha_invalida_no_se_descarta_en_silencio(cliente):
    respuesta = _guardar_post(cliente, estado='publicado',
                               fecha_programada='no-es-fecha')
    assert respuesta.status_code == 200
    assert pub_services.posts.docs == []


def test_sin_fecha_usa_la_fecha_al_guardar(cliente):
    antes = pub_services.ahora_panama()
    respuesta = _guardar_post(cliente, estado='publicado', fecha_programada='')
    despues = pub_services.ahora_panama()
    assert respuesta.status_code == 302
    fecha = pub_services.posts.docs[0]['fecha_programada']
    assert fecha is not None and antes <= fecha <= despues


def test_programado_sin_fecha_usa_la_fecha_al_guardar(cliente):
    respuesta = _guardar_post(cliente, estado='programado', fecha_programada='')
    assert respuesta.status_code == 302
    assert pub_services.posts.docs[0]['fecha_programada'] is not None


def test_publicar_sin_fecha_asigna_la_fecha_actual(cliente):
    pub_services.posts.insert_one({
        'titulo': 'Viejo', 'slug': 'viejo', 'resumen': '',
        'contenido': '<p>x</p>', 'estado': 'borrador',
        'fecha_programada': None, 'categoria_ids': [],
    })
    post = pub_services.posts.docs[0]
    antes = pub_services.ahora_panama()
    respuesta = cliente.post(f"/tablero/publicaciones/posts/{post['_id']}/publicar")
    despues = pub_services.ahora_panama()
    assert respuesta.status_code == 302
    assert antes <= post['fecha_programada'] <= despues


# --- Imagen destacada (posts y convocatorias) ---

def test_post_imagen_destacada_se_guarda(cliente):
    respuesta = _guardar_post(
        cliente, imagen_destacada='/static/uploads/imagenes/foto.jpg')
    assert respuesta.status_code == 302
    assert pub_services.posts.docs[0]['imagen_destacada'] == '/static/uploads/imagenes/foto.jpg'


def test_post_imagen_destacada_ajena_rechazada(cliente):
    respuesta = _guardar_post(
        cliente, imagen_destacada='https://example.com/x.jpg')
    assert respuesta.status_code == 200
    assert pub_services.posts.docs == []


def test_convocatoria_imagen_destacada_se_guarda(cliente):
    respuesta = _guardar_convocatoria(
        cliente, imagen_destacada='/static/uploads/imagenes/conv.jpg',
        fecha_examen='2026-03-15')
    assert respuesta.status_code == 302
    assert pub_services.convocatorias.docs[0]['imagen_destacada'] == '/static/uploads/imagenes/conv.jpg'


def test_formularios_tienen_espacio_imagen_destacada():
    parcial = (RAIZ / 'templates' / '_imagen_destacada.html').read_text(encoding='utf-8')
    assert 'Imagen destacada' in parcial
    assert 'aspect-video' in parcial
    assert 'Elegir de la biblioteca' in parcial
    assert 'destacada_biblioteca_url' in parcial
    for nombre in ('publicaciones_post_form.html', 'publicaciones_convocatoria_form.html'):
        texto = (RAIZ / 'templates' / nombre).read_text(encoding='utf-8')
        assert '_imagen_destacada.html' in texto, nombre
        assert 'destacada_biblioteca_url' in texto, nombre


def test_editar_post_sin_imagen_destacada_no_envia_none(cliente):
    assert _guardar_post(cliente, titulo='Sin imagen', slug='sin-imagen').status_code == 302
    doc = pub_services.posts.docs[0]
    assert doc['imagen_destacada'] is None
    respuesta = cliente.get(f"/tablero/publicaciones/posts/{doc['_id']}/editar")
    assert respuesta.status_code == 200
    cuerpo = respuesta.get_data(as_text=True)
    assert 'value="None"' not in cuerpo
    assert 'id="post_valor" value=""' in cuerpo
    # Guardar sin tocar la imagen (blanco) debe seguir funcionando.
    edicion = cliente.post(
        f"/tablero/publicaciones/posts/{doc['_id']}/editar",
        data={'titulo': 'Sin imagen', 'slug': 'sin-imagen', 'estado': 'publicado',
              'imagen_destacada': '', 'cuerpo_html': '<p>x</p>'})
    assert edicion.status_code == 302


def test_editar_post_con_imagen_borrada_se_guarda(cliente):
    pub_services.posts.insert_one({
        'titulo': 'Con imagen', 'slug': 'con-imagen', 'resumen': '',
        'contenido': '<p>x</p>', 'estado': 'publicado',
        'fecha_programada': None, 'categoria_ids': [],
        'imagen_destacada': '/static/uploads/imagenes/foto.jpg',
    })
    doc = pub_services.posts.docs[0]
    respuesta = cliente.post(
        f"/tablero/publicaciones/posts/{doc['_id']}/editar",
        data={'titulo': 'Con imagen', 'slug': 'con-imagen', 'estado': 'publicado',
              'imagen_destacada': '', 'cuerpo_html': '<p>x</p>'})
    assert respuesta.status_code == 302
    assert pub_services.posts.docs[0]['imagen_destacada'] is None


def test_editar_convocatoria_sin_imagen_destacada_no_envia_none(cliente):
    assert _guardar_convocatoria(cliente, titulo='Sin imagen', slug='sin-imagen').status_code == 302
    doc = pub_services.convocatorias.docs[0]
    assert doc['imagen_destacada'] is None
    respuesta = cliente.get(f"/tablero/publicaciones/convocatorias/{doc['_id']}/editar")
    assert respuesta.status_code == 200
    cuerpo = respuesta.get_data(as_text=True)
    assert 'value="None"' not in cuerpo
    assert 'id="convocatoria_valor" value=""' in cuerpo


# --- Layout de los formularios: main + sidebar ---

FORMULARIO_LAYOUT = {
    'post': '/tablero/publicaciones/posts/nuevo',
    'convocatoria': '/tablero/publicaciones/convocatorias/nueva',
    'pagina': '/tablero/publicaciones/paginas/nueva',
}


def _formulario_layout(cliente, tipo):
    respuesta = cliente.get(FORMULARIO_LAYOUT[tipo])
    assert respuesta.status_code == 200
    cuerpo = respuesta.get_data(as_text=True)
    # Las tres vistas comparten la rejilla principal + sidebar.
    assert 'lg:grid-cols-3' in cuerpo
    assert 'lg:col-span-2' in cuerpo
    assert '<aside' in cuerpo
    return cuerpo


def _ordenados(cuerpo, marcas):
    posiciones = [cuerpo.index(marca) for marca in marcas]
    assert posiciones == sorted(posiciones), posiciones


def test_post_form_orden_titulo_slug_main_y_sidebar(cliente):
    pub_services.categorias.insert_one({'nombre': 'Salud', 'slug': 'salud'})
    cuerpo = _formulario_layout(cliente, 'post')
    _ordenados(cuerpo, [
        'name="titulo"', 'name="slug"',
        'name="cuerpo_html"', 'name="resumen"',
        'name="fecha_programada"', 'name="estado"',
        'name="categoria_ids"', 'name="imagen_destacada"',
    ])


def test_convocatoria_form_orden_sidebar_y_documentos_bajo_contenido(cliente):
    cuerpo = _formulario_layout(cliente, 'convocatoria')
    _ordenados(cuerpo, [
        'name="titulo"', 'name="slug"',
        'name="cuerpo_html"', 'name="documentos"',
        'name="estado"', 'name="fecha_examen"',
        'name="fecha_apertura"', 'name="fecha_cierre"',
        'name="imagen_destacada"',
    ])


def test_pagina_form_orden_sidebar_estado_padre_y_orden(cliente):
    cuerpo = _formulario_layout(cliente, 'pagina')
    _ordenados(cuerpo, [
        'name="titulo"', 'name="slug"',
        'name="cuerpo_html"',
        'name="estado"', 'name="padre_tipo"',
        'name="padre_id"', 'name="padre_seccion"',
        'name="orden"',
    ])


# --- Editor e imagen a ancho completo ---

def test_normalizar_linea_en_blanco_separa_parrafos():
    assert pub_services.normalizar_parrafos('Texto uno.\n\nTexto dos.') == \
        '<p>Texto uno.</p><p>Texto dos.</p>'
    assert pub_services.normalizar_parrafos('Texto uno.<br><br>Texto dos.') == \
        '<p>Texto uno.</p><p>Texto dos.</p>'
    assert pub_services.normalizar_parrafos(
        '<p>Texto uno.</p><p></p><p>Texto dos.</p>') == \
        '<p>Texto uno.</p><p>Texto dos.</p>'


def test_normalizar_salto_simple_queda_dentro_del_parrafo():
    assert pub_services.normalizar_parrafos('Linea uno.\nLinea dos.') == \
        '<p>Linea uno.<br>Linea dos.</p>'


def test_normalizar_no_toca_bloques_ni_pre():
    assert pub_services.normalizar_parrafos('<p>Ya es parrafo.</p>') == \
        '<p>Ya es parrafo.</p>'
    con_pre = '<pre>linea 1\n\nlinea 2</pre>'
    assert pub_services.normalizar_parrafos(con_pre) == con_pre


def test_normalizar_envuelve_texto_suelto_alrededor_de_bloques():
    assert pub_services.normalizar_parrafos('Intro<p>Uno</p>Fin') == \
        '<p>Intro</p><p>Uno</p><p>Fin</p>'
    assert pub_services.normalizar_parrafos('Hola<div>Mundo</div>') == \
        '<p>Hola</p><p>Mundo</p>'
    assert pub_services.normalizar_parrafos('<div>Hola</div>') == '<p>Hola</p>'


def test_normalizar_respeta_encabezados_listas_y_citas():
    original = ('<h2>Título</h2><p>Texto</p><ul><li>Uno</li></ul>'
                '<blockquote><p>Cita</p></blockquote>')
    assert pub_services.normalizar_parrafos(original) == original
    assert pub_services.normalizar_parrafos('<h2>Título</h2>Suelto') == \
        '<h2>Título</h2><p>Suelto</p>'


def test_normalizar_respeta_figura_con_pie_de_foto():
    original = ('<figure><img src="/static/uploads/imagenes/foto.jpg" alt="Foto">'
                '<figcaption>Pie de foto</figcaption></figure>')
    assert pub_services.normalizar_parrafos(original) == original


def test_sanitizer_conserva_figura_con_pie_de_foto():
    salida = sanitizar_html(
        '<figure><img src="/static/uploads/imagenes/foto.jpg" alt="Foto">'
        '<figcaption>Pie de foto</figcaption></figure>')
    assert '<figure>' in salida
    assert '<figcaption>Pie de foto</figcaption>' in salida
    assert '<img src="/static/uploads/imagenes/foto.jpg" alt="Foto"' in salida


def test_imagenes_con_borde_redondeado_y_pie_en_editor():
    css = (RAIZ / 'static' / 'css' / 'custom.css').read_text(encoding='utf-8')
    inicio = css.index('.mensaje-rico img')
    bloque = css[inicio:css.index('}', inicio)]
    assert 'border-radius' in bloque
    assert '.mensaje-rico figcaption' in css
    editor = (RAIZ / 'templates' / '_editor_rico.html').read_text(encoding='utf-8')
    assert 'Pie de foto (opcional)' in editor
    assert 'function insertarImagen(url, alt, descripcion)' in editor
    assert '<figcaption>' in editor


def test_editor_rico_tiene_bloques_de_titulo_sin_prewrap():
    editor = (RAIZ / 'templates' / '_editor_rico.html').read_text(encoding='utf-8')
    for valor in ('p', 'h2', 'h3', 'h4'):
        assert f'data-bloque="{valor}"' in editor
    assert 'Párrafo' in editor
    assert '>H2<' in editor and '>H3<' in editor
    # El editor y la vista pública no dependen de espacios preformateados:
    # el contenido se guarda con <p>/<br> reales.
    assert 'whitespace-pre-wrap' not in editor
    assert 'normalizarContenido' in editor
    assert "editor.addEventListener('paste'" in editor
    for nombre in ('publico_post.html', 'publico_pagina.html', 'publico_convocatoria.html'):
        html = (RAIZ / 'templates' / nombre).read_text(encoding='utf-8')
        assert 'whitespace-pre-wrap' not in html, nombre


def test_css_tamanos_de_encabezados_en_contenido_rico():
    import re
    css = (RAIZ / 'static' / 'css' / 'custom.css').read_text(encoding='utf-8')
    for etiqueta, tam in (('h2', '1.5rem'), ('h3', '1.25rem'), ('h4', '1.125rem')):
        patron = rf'\.mensaje-rico {etiqueta}\s*\{{[^}}]*font-size:\s*{re.escape(tam)}'
        assert re.search(patron, css), etiqueta


def test_guardar_post_saltos_de_linea_como_parrafos(cliente):
    respuesta = _guardar_post(cliente, cuerpo_html='Texto uno.\n\nTexto dos.')
    assert respuesta.status_code == 302
    contenido = pub_services.posts.docs[0]['contenido']
    assert '<p>Texto uno.</p>' in contenido
    assert '<p>Texto dos.</p>' in contenido


def _guardar_convocatoria(client, **kwargs):
    datos = {
        'titulo': kwargs.get('titulo', 'Convocatoria'),
        'slug': kwargs.get('slug', ''),
        'resumen': kwargs.get('resumen', ''),
        'estado': kwargs.get('estado', 'publicada'),
        'fecha_apertura': kwargs.get('fecha_apertura', ''),
        'fecha_cierre': kwargs.get('fecha_cierre', ''),
        'fecha_examen': kwargs.get('fecha_examen', ''),
        'imagen_destacada': kwargs.get('imagen_destacada', ''),
        'documentos': '',
        'cuerpo_html': '<p>Bases</p>',
    }
    return client.post('/tablero/publicaciones/convocatorias/nueva', data=datos)


def test_convocatoria_solo_examen_se_guarda_sin_periodo(cliente):
    from datetime import date
    respuesta = _guardar_convocatoria(
        cliente, titulo='Examen general', estado='publicada',
        fecha_examen='2026-03-15')
    assert respuesta.status_code == 302
    doc = pub_services.convocatorias.docs[0]
    assert doc['fecha_apertura'] is None and doc['fecha_cierre'] is None
    assert doc['fecha_examen'] == datetime(2026, 3, 15)


def test_convocatoria_sin_ninguna_fecha_se_guarda(cliente):
    respuesta = _guardar_convocatoria(cliente, titulo='Sin fechas')
    assert respuesta.status_code == 302
    doc = pub_services.convocatorias.docs[0]
    assert doc['fecha_apertura'] is None
    assert doc['fecha_cierre'] is None
    assert doc['fecha_examen'] is None


def test_convocatoria_solo_apertura_se_guarda(cliente):
    respuesta = _guardar_convocatoria(
        cliente, titulo='Solo apertura', fecha_apertura='2026-01-01',
        fecha_examen='2026-03-15')
    assert respuesta.status_code == 302
    doc = pub_services.convocatorias.docs[0]
    assert doc['fecha_cierre'] is None


def test_estado_derivado_solo_examen():
    from datetime import date
    conv = {'estado': 'publicada', 'fecha_apertura': None,
            'fecha_cierre': None, 'fecha_examen': date(2026, 3, 15)}
    assert pub_services.estado_convocatoria(conv, date(2026, 3, 15)) == 'Vigente'
    assert pub_services.estado_convocatoria(conv, date(2026, 3, 16)) == 'Archivado'
    assert pub_services.estado_convocatoria(conv, date(2026, 3, 1)) == 'Vigente'
    # Sin ninguna fecha: publicada y vigente (se muestra tal cual).
    assert pub_services.estado_convocatoria(
        {'estado': 'publicada'}, date(2026, 3, 1)) == 'Vigente'


def test_ics_solo_examen_usa_la_fecha_de_examen():
    from datetime import date
    conv = {'slug': 'examen-general', 'titulo': 'Examen general',
            'resumen': '', 'fecha_apertura': None, 'fecha_cierre': None,
            'fecha_examen': date(2026, 3, 15)}
    ics = pub_services.generar_ics(conv, 'http://t/examen-general')
    assert 'DTSTART;VALUE=DATE:20260315' in ics
    assert 'DTEND;VALUE=DATE:20260316' in ics


def test_convocatoria_fechas_codificables_en_bson(cliente):
    # Regresión producción: PyMongo/BSON no codifica datetime.date puro
    # (InvalidDocument al crear la convocatoria). Lo guardado debe ser
    # datetime codificable para Mongo real.
    import bson
    respuesta = _guardar_convocatoria(
        cliente, titulo='Con fechas', estado='publicada',
        fecha_apertura='2026-01-15', fecha_cierre='2026-02-15',
        fecha_examen='2026-03-15')
    assert respuesta.status_code == 302
    doc = pub_services.convocatorias.docs[0]
    codificado = bson.encode(doc)  # no debe lanzar InvalidDocument
    assert codificado


def test_sanitizer_conserva_tarjeta_documento():
    salida = sanitizar_html(
        '<p>Texto</p><a class="doc-tarjeta" href="/static/uploads/documentos/a.pdf" '
        'target="_blank" rel="noopener noreferrer">'
        '<span class="doc-tarjeta-titulo">Bases 2026</span>'
        '<span class="doc-tarjeta-desc">Requisitos y fechas</span></a>')
    assert 'class="doc-tarjeta"' in salida
    assert 'href="/static/uploads/documentos/a.pdf"' in salida
    assert 'target="_blank"' in salida
    assert '<span class="doc-tarjeta-titulo">Bases 2026</span>' in salida
    assert '<span class="doc-tarjeta-desc">Requisitos y fechas</span>' in salida


def test_sanitizer_clases_no_permitidas_se_descartan():
    salida = sanitizar_html(
        '<p><span class="otra-clase">Hola</span> '
        '<a class="evil" href="https://example.com/x.pdf">Enlace</a></p>')
    assert 'otra-clase' not in salida
    assert '<span' not in salida
    assert 'evil' not in salida
    assert 'href="https://example.com/x.pdf"' in salida


def test_editor_inserta_tarjeta_documento_con_descripcion():
    editor = (RAIZ / 'templates' / '_editor_rico.html').read_text(encoding='utf-8')
    assert 'doc-tarjeta' in editor
    assert 'Descripción breve del documento' in editor


def test_editor_pide_titulo_texto_y_tiene_biblioteca():
    editor = (RAIZ / 'templates' / '_editor_rico.html').read_text(encoding='utf-8')
    # Al insertar un documento se puede editar título y descripción.
    assert 'Título del documento' in editor
    assert 'Descripción breve del documento' in editor
    # Al insertar una imagen se puede dar texto alternativo.
    assert 'Texto alternativo' in editor
    # Biblioteca para reutilizar lo ya subido.
    assert 'Biblioteca de medios' in editor
    assert 'biblioteca_url' in editor
    # Flujo tipo WordPress: subir desde la biblioteca y, al terminar la
    # subida, completar un formulario de detalle (título/descripción)
    # cuyos valores van a la tarjeta; sin prompt() para título/texto.
    assert 'Subir archivos' in editor
    assert 'Insertar en el contenido' in editor
    assert 'adjunto_titulo' in editor
    assert "prompt('Título del documento:'" not in editor
    assert "prompt('Texto alternativo" not in editor
    # Borrar archivos desde la misma biblioteca.
    assert 'data-eliminar' in editor
    assert 'biblioteca/eliminar' in editor
    # Editar título/descripción del archivo en la biblioteca: se guardan
    # como metadatos y las tarjetas ya insertadas los reflejan al mostrar.
    assert 'data-editar' in editor
    assert 'biblioteca/metadatos' in editor
    assert 'Guardar cambios' in editor
    for nombre in ('publicaciones_pagina_form.html', 'publicaciones_post_form.html',
                   'publicaciones_convocatoria_form.html'):
        texto = (RAIZ / 'templates' / nombre).read_text(encoding='utf-8')
        assert 'biblioteca_url' in texto, nombre


def test_procesar_metadatos_reemplaza_titulo_y_descripcion():
    # La tarjeta guardada en el contenido es una foto del momento; al
    # mostrar, los metadatos actuales del archivo mandan.
    clase_falsa = type('C', (), {})  # placeholder, se usa FakeCollection real abajo
    from test_publicaciones_posts import FakeCollection
    pub_services.multimedia = FakeCollection()
    try:
        pub_services.multimedia.insert_one({
            'url': '/static/uploads/documentos/a.pdf',
            'nombre': 'Título nuevo',
            'descripcion': 'Descripción nueva',
        })
        html = ('<p>x</p><a class="doc-tarjeta" href="/static/uploads/documentos/a.pdf" '
                'target="_blank" rel="noopener noreferrer">'
                '<span class="doc-tarjeta-titulo">Título viejo</span>'
                '<span class="doc-tarjeta-desc">Descripción vieja</span></a>')
        salida = pub_services.procesar_metadatos_tarjetas(html)
        assert 'Título nuevo' in salida
        assert 'Descripción nueva' in salida
        assert 'Título viejo' not in salida
        # Sin metadatos para esa URL, la tarjeta queda como está.
        sin_meta = '<a class="doc-tarjeta" href="/static/uploads/documentos/otra.pdf" target="_blank" rel="noopener noreferrer"><span class="doc-tarjeta-titulo">Intacta</span></a>'
        assert pub_services.procesar_metadatos_tarjetas(sin_meta) == sin_meta
    finally:
        pub_services.multimedia = None


def test_editor_carga_html_solo_si_la_plantilla_lo_pide():
    editor = (RAIZ / 'templates' / '_editor_rico.html').read_text(encoding='utf-8')
    assert 'cargar_como_html' in editor
    assert 'editor.innerHTML = normalizarContenido(inicial)' in editor
    assert 'editor.innerText = inicial' in editor
    for nombre in ('publicaciones_pagina_form.html', 'publicaciones_post_form.html',
                   'publicaciones_convocatoria_form.html'):
        texto = (RAIZ / 'templates' / nombre).read_text(encoding='utf-8')
        assert 'cargar_como_html' in texto, nombre
    for nombre in ('mensaje_nuevo.html', 'mensaje_ver.html'):
        ruta = RAIZ / 'templates' / nombre
        if ruta.exists():
            assert 'cargar_como_html' not in ruta.read_text(encoding='utf-8'), nombre


def test_editor_toggle_html_solo_en_publicaciones(cliente):
    editor = (RAIZ / 'templates' / '_editor_rico.html').read_text(encoding='utf-8')
    assert 'permitir_html' in editor
    assert 'Ver HTML' in editor
    assert 'Ocultar HTML' in editor
    assert 'html_fuente' in editor
    # El modo fuente muestra el HTML formateado (un bloque por línea),
    # sin cambiar lo que recibe el editor visual.
    assert 'function formatearHtml(html)' in editor
    assert 'fuenteHtml.value = formatearHtml(normalizado)' in editor
    assert 'editor.innerHTML = normalizado' in editor
    assert "if (tag === 'pre' || tag === 'hr')" in editor
    for nombre in ('publicaciones_pagina_form.html', 'publicaciones_post_form.html',
                   'publicaciones_convocatoria_form.html'):
        texto = (RAIZ / 'templates' / nombre).read_text(encoding='utf-8')
        assert 'permitir_html = true' in texto, nombre
    for ruta in ('/tablero/publicaciones/posts/nuevo',
                 '/tablero/publicaciones/convocatorias/nueva',
                 '/tablero/publicaciones/paginas/nueva'):
        respuesta = cliente.get(ruta)
        assert respuesta.status_code == 200
        cuerpo = respuesta.get_data(as_text=True)
        assert 'Ver HTML' in cuerpo, ruta
        assert '_html_fuente' in cuerpo, ruta


def test_imagen_enlazada_a_si_misma_para_verla_grande():
    salida = sanitizar_html(
        '<p>Antes</p><p><img src="/static/uploads/imagenes/x.png" alt="Foto"></p>')
    assert ('<a href="/static/uploads/imagenes/x.png" target="_blank" '
            'rel="noopener noreferrer"><img src="/static/uploads/imagenes/x.png"') in salida
    assert '</a>' in salida


def test_imagen_ya_enlazada_no_se_envuelve_dos_veces():
    salida = sanitizar_html(
        '<p><a href="https://example.com/foto"><img src="/x.png"></a></p>')
    assert salida.count('<a href=') == 1
    assert 'https://example.com/foto' in salida


def test_imagen_ocupa_el_ancho_en_su_ubicacion():
    css = (RAIZ / 'static' / 'css' / 'custom.css').read_text(encoding='utf-8')
    inicio = css.index('.mensaje-rico img')
    bloque = css[inicio:css.index('}', inicio)]
    assert 'display: block' in bloque
    assert 'width: 100%' in bloque


# --- Galerías de imágenes en publicaciones ---

def test_normalizar_parrafos_conserva_galeria():
    galeria = ('<div class="galeria-imagenes">'
               '<figure><img src="/static/uploads/imagenes/a.jpg" alt="A"></figure>'
               '</div>')
    assert pub_services.normalizar_parrafos(galeria) == galeria
    assert pub_services.normalizar_parrafos('<div>Hola</div>') == '<p>Hola</p>'


def test_guardar_post_con_galeria_la_conserva(cliente):
    galeria = ('<div class="galeria-imagenes">'
               '<figure><img src="/static/uploads/imagenes/a.jpg" alt="A">'
               '<figcaption>Pie</figcaption></figure>'
               '<figure><img src="/static/uploads/imagenes/b.jpg" alt="B"></figure>'
               '</div>')
    respuesta = _guardar_post(
        cliente, cuerpo_html='<p>Antes</p>' + galeria + '<p>Después</p>')
    assert respuesta.status_code == 302
    guardado = pub_services.posts.docs[0]['contenido']
    assert '<div class="galeria-imagenes">' in guardado
    assert guardado.count('<figure>') == 2
    assert 'src="/static/uploads/imagenes/a.jpg"' in guardado
    assert 'src="/static/uploads/imagenes/b.jpg"' in guardado
    assert 'Pie' in guardado
    assert '<p>Antes</p>' in guardado and '<p>Después</p>' in guardado


def test_sanitizar_conserva_galeria_y_descarta_lo_peligroso():
    limpio = sanitizar_html(
        '<div class="galeria-imagenes" onclick="alert(1)" style="color:red">'
        '<script>alert(2)</script>'
        '<figure><img src="/static/uploads/imagenes/a.jpg" alt="A">'
        '<figcaption>Pie</figcaption></figure>'
        '<figure><img src="javascript:alert(3)"></figure></div>')
    assert limpio.startswith('<div class="galeria-imagenes">')
    assert limpio.endswith('</div>')
    assert 'onclick' not in limpio and 'style=' not in limpio
    assert 'script' not in limpio.lower() and 'javascript' not in limpio.lower()
    assert 'src="/static/uploads/imagenes/a.jpg"' in limpio
    assert '<figcaption>Pie</figcaption>' in limpio
    assert sanitizar_html('<div class="otra">Hola</div>') == '<p>Hola</p>'


def test_editor_y_css_incluyen_galeria_masonry():
    editor = (RAIZ / 'templates' / '_editor_rico.html').read_text(encoding='utf-8')
    assert 'data-comando="galeria"' in editor
    assert '_galeria_modal' in editor
    assert 'marcarGalerias' in editor
    assert "closest('.galeria-imagenes')" in editor
    assert "=== 'galeria-imagenes'" in editor
    assert 'data-agregar-url' in editor
    assert 'data-quitar-indice' in editor
    css = (RAIZ / 'static' / 'css' / 'custom.css').read_text(encoding='utf-8')
    assert '.galeria-imagenes' in css
    assert 'column-count: 3' in css


TARJETA_PERSONALIZADA = (
    '<div class="tarjeta-personalizada">'
    '<a class="tarjeta-personalizada-imagen" href="/static/uploads/imagenes/x.jpg" '
    'target="_blank" rel="noopener noreferrer">'
    '<img src="/static/uploads/imagenes/x.jpg" alt="Foto"></a>'
    '<span class="tarjeta-personalizada-contenido">'
    '<span class="tarjeta-personalizada-titulo">Título</span>'
    '<span class="tarjeta-personalizada-texto">Línea 1\n\nLínea 2</span>'
    '</span></div>'
)


def test_sanitizer_conserva_tarjeta_personalizada():
    limpio = sanitizar_html(TARJETA_PERSONALIZADA, 2, 3)
    assert '<div class="tarjeta-personalizada">' in limpio
    assert 'class="tarjeta-personalizada-imagen"' in limpio
    assert 'target="_blank"' in limpio
    assert '<span class="tarjeta-personalizada-titulo">Título</span>' in limpio
    assert 'Línea 1\n\nLínea 2' in limpio
    assert sanitizar_html(limpio, 2, 3) == limpio
    sucio = limpio.replace('</span></div>', '<script>alert(1)</script></span></div>')
    assert 'script' not in sanitizar_html(sucio, 2, 3).lower()


def test_tarjeta_personalizada_admite_enlaces_en_contenido():
    html = TARJETA_PERSONALIZADA.replace(
        'Línea 1\n\nLínea 2',
        'Consulta <a href="https://css.gob.pa" target="_blank">la CSS</a> '
        '<a href="javascript:alert(1)">malo</a>')
    limpio = sanitizar_html(html, 2, 3)
    assert 'href="https://css.gob.pa"' in limpio
    assert 'la CSS</a>' in limpio
    assert 'javascript:' not in limpio.lower()
    assert 'malo' in limpio
    assert '<div class="tarjeta-personalizada">' in limpio


def test_normalizar_parrafos_preserva_tarjeta_personalizada():
    salida = pub_services.normalizar_parrafos(
        '<p>Antes</p>' + TARJETA_PERSONALIZADA + '<p>Después</p>')
    assert salida.count('<div class="tarjeta-personalizada">') == 1
    assert '<p>Antes</p>' in salida and '<p>Después</p>' in salida
    bloque = salida.split('<div class="tarjeta-personalizada">', 1)[1].split('</div>', 1)[0]
    assert 'Línea 1' in bloque and 'Línea 2' in bloque


def test_guardar_post_con_tarjeta_personalizada(cliente):
    respuesta = _guardar_post(cliente, cuerpo_html='<p>Antes</p>' + TARJETA_PERSONALIZADA)
    assert respuesta.status_code == 302
    guardado = pub_services.posts.docs[0]['contenido']
    assert '<div class="tarjeta-personalizada">' in guardado
    assert 'tarjeta-personalizada-titulo' in guardado
    assert 'Línea 1' in guardado and 'Línea 2' in guardado


def test_editor_y_css_incluyen_tarjeta_personalizada():
    editor = (RAIZ / 'templates' / '_editor_rico.html').read_text(encoding='utf-8')
    assert 'data-comando="tarjeta-personalizada"' in editor
    assert '_tarjeta_modal' in editor
    assert 'construirTarjetaPersonalizada' in editor
    assert 'limpiarContenidoTarjeta' in editor
    assert 'tarjeta-personalizada-titulo' in editor
    assert "closest('.tarjeta-personalizada')" in editor
    css = (RAIZ / 'static' / 'css' / 'custom.css').read_text(encoding='utf-8')
    assert '.tarjeta-personalizada' in css
    assert '.tarjeta-picker-item' in css


def test_editor_rico_tiene_barra_fija_al_hacer_scroll():
    editor = (RAIZ / 'templates' / '_editor_rico.html').read_text(encoding='utf-8')
    assert 'editor-rico-barra' in editor
    assert 'function ajustarTopBarraEditor()' in editor
    assert "header.sticky" in editor
    css = (RAIZ / 'static' / 'css' / 'custom.css').read_text(encoding='utf-8')
    inicio = css.index('.editor-rico-barra')
    bloque = css[inicio:css.index('}', inicio)]
    assert 'position: sticky' in bloque
    assert '--editor-rico-barra-top' in bloque


def test_editor_rico_permite_mover_bloques_arriba_y_abajo():
    editor = (RAIZ / 'templates' / '_editor_rico.html').read_text(encoding='utf-8')
    # Botones en la barra + controles flotantes por bloque y atajos Alt+↑/↓.
    assert 'data-comando="bloque-arriba"' in editor
    assert 'data-comando="bloque-abajo"' in editor
    assert 'Mover bloque hacia arriba' in editor
    assert 'Mover bloque hacia abajo' in editor
    assert 'function moverBloqueActivo(direccion)' in editor
    assert 'function moverBloque(bloque, direccion)' in editor
    assert 'function bloqueDeNodo(nodo)' in editor
    assert 'editor-rico-bloque-controles' in editor
    assert "evento.key === 'ArrowUp' || evento.key === 'ArrowDown'" in editor
    css = (RAIZ / 'static' / 'css' / 'custom.css').read_text(encoding='utf-8')
    assert '.editor-rico-bloque-controles' in css
    assert '.editor-rico-bloque-boton' in css
