"""Tests de multimedia de publicaciones (C2: T4, S6/S7-part).

Saneador de imágenes/iframe de YouTube en app.rich_text, endpoints de subida
en app/publicaciones/multimedia.py y extensión del editor rico.
Sin Mongo: app Flask mínima con el blueprint y static_folder temporal.
"""

import base64
import io
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest
from flask import Flask
from flask_login import LoginManager, UserMixin, login_user
from jinja2 import ChoiceLoader, DictLoader, FileSystemLoader

from app import helpers as helpers_mod
from app.publicaciones import publicaciones_bp
from app.publicaciones import multimedia as pub_multimedia
from app.rich_text import sanitizar_html


_RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))

_PNG_1X1 = base64.b64decode(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=')
_PDF = b'%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<<>>\n%%EOF\n'
_ID_YT = 'dQw4w9WgXcQ'


# --- Saneador: imágenes ---

def test_img_ruta_raiz_conservada_y_primera_eager_el_resto_lazy():
    # SEO (S9): la primera imagen va eager con prioridad; las demas, lazy.
    limpio = sanitizar_html(
        '<p>x</p><img src="/static/uploads/imagenes/a.png" alt="Foto">'
        '<img src="/static/uploads/imagenes/b.png" alt="Otra">')
    assert 'src="/static/uploads/imagenes/a.png"' in limpio
    assert 'alt="Foto"' in limpio
    assert 'loading="eager"' in limpio and 'fetchpriority="high"' in limpio
    assert 'loading="lazy"' in limpio


def test_img_https_conservada():
    limpio = sanitizar_html('<img src="https://example.com/a.jpg" width="640" height="480" loading="eager">')
    assert 'src="https://example.com/a.jpg"' in limpio
    assert 'width="640"' in limpio
    assert 'height="480"' in limpio
    assert 'loading="eager"' in limpio


def test_img_data_y_javascript_descartadas():
    for src in ('data:image/png;base64,AAAA', 'javascript:alert(1)', 'vbscript:x'):
        limpio = sanitizar_html(f'<img src="{src}" alt="x">')
        assert '<img' not in limpio


def test_img_protocol_relative_y_relativa_descartada():
    assert '<img' not in sanitizar_html('<img src="//evil.test/a.png">')
    assert '<img' not in sanitizar_html('<img src="imagen.png">')


def test_img_atributos_peligrosos_eliminados():
    limpio = sanitizar_html(
        '<img src="/a.png" onerror="alert(1)" style="x" class="y" onclick="z()">')
    assert 'onerror' not in limpio
    assert 'alert' not in limpio
    assert 'style' not in limpio
    assert 'onclick' not in limpio
    assert 'src="/a.png"' in limpio


def test_img_ancho_porcentaje_y_basura():
    limpio = sanitizar_html('<img src="/a.png" width="100%" height="10px;evil">')
    assert 'width="100%"' in limpio
    assert '10px' not in limpio
    assert 'evil' not in limpio


def test_img_loading_invalido_eliminado():
    limpio = sanitizar_html('<img src="/a.png" loading="evil">')
    assert 'evil' not in limpio
    assert 'src="/a.png"' in limpio


# --- Saneador: iframe de YouTube ---

def test_iframe_youtube_embed_conservado():
    limpio = sanitizar_html(
        f'<iframe width="560" height="315" src="https://www.youtube.com/embed/{_ID_YT}" allowfullscreen></iframe>')
    assert '<iframe' in limpio
    assert f'src="https://www.youtube.com/embed/{_ID_YT}"' in limpio
    assert 'width="560"' in limpio
    assert 'height="315"' in limpio
    assert 'allowfullscreen' in limpio


def test_iframe_youtube_nocookie_y_http_actualizado():
    limpio = sanitizar_html(
        f'<iframe src="http://www.youtube-nocookie.com/embed/{_ID_YT}?rel=0"></iframe>')
    assert f'src="https://www.youtube-nocookie.com/embed/{_ID_YT}"' in limpio
    assert 'src="http://' not in limpio
    assert 'rel=0' not in limpio  # query eliminada


def test_iframe_watch_y_host_externo_descartados():
    limpio = sanitizar_html(
        f'<iframe src="https://www.youtube.com/watch?v={_ID_YT}"></iframe><p>ok</p>')
    assert '<iframe' not in limpio
    assert 'ok' in limpio
    limpio = sanitizar_html('<iframe src="https://vimeo.com/12345"></iframe><p>ok</p>')
    assert '<iframe' not in limpio
    assert 'ok' in limpio
    limpio = sanitizar_html(f'<iframe src="https://evil.test/embed/{_ID_YT}"></iframe>')
    assert '<iframe' not in limpio


def test_iframe_atributos_peligrosos_y_allow_filtrado():
    limpio = sanitizar_html(
        f'<iframe src="https://www.youtube.com/embed/{_ID_YT}" srcdoc="<script>" onload="alert(1)" '
        'style="x" allow="autoplay; camera; encrypted-media" loading="lazy" '
        'referrerpolicy="strict-origin-when-cross-origin"></iframe>')
    assert 'srcdoc' not in limpio
    assert 'onload' not in limpio
    assert 'style' not in limpio
    assert 'camera' not in limpio
    assert 'autoplay' in limpio
    assert 'encrypted-media' in limpio
    assert 'loading="lazy"' in limpio
    assert 'referrerpolicy="strict-origin-when-cross-origin"' in limpio


def test_script_sigue_descartado_y_enlace_igual():
    limpio = sanitizar_html('<p>Antes</p><script>alert("x")</script>')
    assert 'script' not in limpio.lower()
    assert 'alert' not in limpio
    limpio = sanitizar_html('<a href="javascript:alert(1)">clic</a>')
    assert 'href' not in limpio
    limpio = sanitizar_html('<a href="https://css.gob.pa">CSS</a>')
    assert 'href="https://css.gob.pa"' in limpio
    assert 'rel="noopener noreferrer"' in limpio


# --- App mínima y subida ---

class FakeUser(UserMixin):
    def __init__(self, id, rol):
        self.id = id
        self.rol = rol


_USUARIOS = {}


def _crear_app(static_folder):
    app = Flask(__name__, template_folder=os.path.join(_RAIZ, 'templates'),
                static_folder=static_folder)
    app.secret_key = 'secreto-pruebas'
    app.testing = True
    stubs = DictLoader({
        'tablero-header.html': '',
        'tablero-sidebar.html': '',
        'tablero-footer.html': '',
    })
    app.jinja_loader = ChoiceLoader([stubs, FileSystemLoader(os.path.join(_RAIZ, 'templates'))])
    login = LoginManager(app)

    @login.user_loader
    def cargar_usuario(user_id):
        return _USUARIOS.get(str(user_id))

    @app.route('/_entrar/<rol>')
    def entrar(rol):
        usuario = FakeUser(id=f'user-{rol}', rol=rol)
        _USUARIOS[str(usuario.id)] = usuario
        login_user(usuario)
        return 'ok'

    app.register_blueprint(publicaciones_bp)
    return app


@pytest.fixture()
def cliente(tmp_path, monkeypatch):
    mensajes_log = []
    monkeypatch.setattr(pub_multimedia, 'log_event', lambda mensaje: mensajes_log.append(mensaje))
    app = _crear_app(str(tmp_path / 'static'))
    app.config['_TMP_STATIC'] = str(tmp_path / 'static')
    app.config['_LOG'] = mensajes_log
    with app.test_client() as client:
        yield client


def _entrar(client, rol):
    respuesta = client.get(f'/_entrar/{rol}')
    assert respuesta.status_code == 200


def _subir(client, url, nombre, datos, tipo='application/octet-stream'):
    return client.post(url, data={'archivo': (io.BytesIO(datos), nombre, tipo)},
                       content_type='multipart/form-data')


def test_subir_imagen_anonimo_401_y_participante_403(cliente):
    respuesta = _subir(cliente, '/tablero/publicaciones/subir-imagen', 'foto.png', _PNG_1X1, 'image/png')
    assert respuesta.status_code == 401
    _entrar(cliente, 'participante')
    respuesta = _subir(cliente, '/tablero/publicaciones/subir-imagen', 'foto.png', _PNG_1X1, 'image/png')
    assert respuesta.status_code == 403


def test_subir_imagen_denadoi_png_ok_y_existe_en_disco(cliente, tmp_path):
    _entrar(cliente, 'denadoi')
    respuesta = _subir(cliente, '/tablero/publicaciones/subir-imagen', 'foto.png', _PNG_1X1, 'image/png')
    assert respuesta.status_code == 200
    datos = respuesta.get_json()
    assert datos['nombre'] == 'foto.png'
    assert datos['url'].startswith('/static/uploads/imagenes/')
    archivo = tmp_path / 'static' / 'uploads' / 'imagenes' / os.path.basename(datos['url'])
    assert archivo.is_file()
    assert archivo.read_bytes() == _PNG_1X1


def test_subir_documento_pdf_ok(cliente, tmp_path):
    _entrar(cliente, 'administrador')
    respuesta = _subir(cliente, '/tablero/publicaciones/subir-documento', 'bases.pdf', _PDF, 'application/pdf')
    assert respuesta.status_code == 200
    datos = respuesta.get_json()
    assert datos['nombre'] == 'bases.pdf'
    assert datos['url'].startswith('/static/uploads/documentos/')
    archivo = tmp_path / 'static' / 'uploads' / 'documentos' / os.path.basename(datos['url'])
    assert archivo.is_file()


def test_biblioteca_lista_imagenes_y_documentos_subidos(cliente):
    _entrar(cliente, 'denadoi')
    _subir(cliente, '/tablero/publicaciones/subir-imagen', 'foto.png', _PNG_1X1, 'image/png')
    _subir(cliente, '/tablero/publicaciones/subir-documento', 'bases.pdf', _PDF, 'application/pdf')
    respuesta = cliente.get('/tablero/publicaciones/biblioteca')
    assert respuesta.status_code == 200
    archivos = respuesta.get_json()['archivos']
    por_tipo = {a['tipo']: a for a in archivos}
    assert por_tipo['imagen']['nombre'] == 'foto.png'
    assert por_tipo['imagen']['url'].startswith('/static/uploads/imagenes/')
    assert por_tipo['documento']['nombre'] == 'bases.pdf'
    assert por_tipo['documento']['url'].startswith('/static/uploads/documentos/')
    assert archivos[0]['tipo'] == 'documento'  # el más reciente primero


def test_biblioteca_anonimo_401_y_participante_403(cliente):
    assert cliente.get('/tablero/publicaciones/biblioteca').status_code == 401
    _entrar(cliente, 'participante')
    assert cliente.get('/tablero/publicaciones/biblioteca').status_code == 403


def test_biblioteca_eliminar_archivo_subido(cliente):
    _entrar(cliente, 'denadoi')
    subida = _subir(cliente, '/tablero/publicaciones/subir-documento', 'bases.pdf', _PDF, 'application/pdf')
    url = subida.get_json()['url']
    respuesta = cliente.post('/tablero/publicaciones/biblioteca/eliminar', json={'url': url})
    assert respuesta.status_code == 200
    archivos = cliente.get('/tablero/publicaciones/biblioteca').get_json()['archivos']
    assert all(a['url'] != url for a in archivos)


def test_biblioteca_eliminar_rechaza_rutas_fuera(cliente):
    _entrar(cliente, 'administrador')
    for url in ('../../etc/passwd', '/static/uploads/imagenes/../documentos/x.pdf',
                '/static/otra/cosa.txt', 'https://example.com/x.pdf'):
        respuesta = cliente.post('/tablero/publicaciones/biblioteca/eliminar', json={'url': url})
        assert respuesta.status_code == 404, url


def test_biblioteca_eliminar_anonimo_401_y_participante_403(cliente):
    assert cliente.post('/tablero/publicaciones/biblioteca/eliminar',
                        json={'url': '/static/uploads/imagenes/x.png'}).status_code == 401
    _entrar(cliente, 'participante')
    assert cliente.post('/tablero/publicaciones/biblioteca/eliminar',
                        json={'url': '/static/uploads/imagenes/x.png'}).status_code == 403


def test_biblioteca_metadatos_se_guardan_y_se_listan(cliente):
    from app.publicaciones import services as pub_services
    from test_publicaciones_posts import FakeCollection
    pub_services.multimedia = FakeCollection()
    try:
        _entrar(cliente, 'denadoi')
        subida = _subir(cliente, '/tablero/publicaciones/subir-documento', 'bases.pdf', _PDF, 'application/pdf')
        url = subida.get_json()['url']
        respuesta = cliente.post('/tablero/publicaciones/biblioteca/metadatos', json={
            'url': url, 'titulo': 'Bases 2027', 'descripcion': 'Requisitos del proceso'})
        assert respuesta.status_code == 200
        archivos = cliente.get('/tablero/publicaciones/biblioteca').get_json()['archivos']
        doc = [a for a in archivos if a['url'] == url][0]
        assert doc['nombre'] == 'Bases 2027'
        assert doc['descripcion'] == 'Requisitos del proceso'
    finally:
        pub_services.multimedia = None


def test_biblioteca_metadatos_roles_y_ruta_invalida(cliente):
    from app.publicaciones import services as pub_services
    from test_publicaciones_posts import FakeCollection
    pub_services.multimedia = FakeCollection()
    try:
        assert cliente.post('/tablero/publicaciones/biblioteca/metadatos', json={
            'url': '/static/uploads/documentos/x.pdf', 'titulo': 'X', 'descripcion': ''}).status_code == 401
        _entrar(cliente, 'participante')
        assert cliente.post('/tablero/publicaciones/biblioteca/metadatos', json={
            'url': '/static/uploads/documentos/x.pdf', 'titulo': 'X', 'descripcion': ''}).status_code == 403
        _entrar(cliente, 'administrador')
        assert cliente.post('/tablero/publicaciones/biblioteca/metadatos', json={
            'url': '../../etc/passwd', 'titulo': 'X', 'descripcion': ''}).status_code == 404
    finally:
        pub_services.multimedia = None


def test_subir_sin_archivo_y_extension_invalida_400(cliente):
    _entrar(cliente, 'denadoi')
    respuesta = cliente.post('/tablero/publicaciones/subir-imagen', data={})
    assert respuesta.status_code == 400
    assert 'error' in respuesta.get_json()
    respuesta = _subir(cliente, '/tablero/publicaciones/subir-imagen', 'foto.exe', _PNG_1X1)
    assert respuesta.status_code == 400
    assert 'error' in respuesta.get_json()
    respuesta = _subir(cliente, '/tablero/publicaciones/subir-documento', 'foto.png', _PNG_1X1, 'image/png')
    assert respuesta.status_code == 400


def test_subir_contenido_basura_con_extension_png(cliente):
    _entrar(cliente, 'denadoi')
    respuesta = _subir(cliente, '/tablero/publicaciones/subir-imagen', 'falsa.png',
                       b'esto no es una imagen', 'image/png')
    if helpers_mod.MAGIC_AVAILABLE:
        assert respuesta.status_code == 400
    else:
        # Sin libmagic, validate_file_content cae a solo extensión (comportamiento existente).
        assert respuesta.status_code == 200


def test_subir_imagen_demasiado_grande_400(cliente, monkeypatch):
    monkeypatch.setattr(pub_multimedia, 'MAX_IMAGEN_BYTES', 1)
    _entrar(cliente, 'denadoi')
    respuesta = _subir(cliente, '/tablero/publicaciones/subir-imagen', 'foto.png', _PNG_1X1, 'image/png')
    assert respuesta.status_code == 400
    assert 'error' in respuesta.get_json()


def test_subir_documento_demasiado_grande_400(cliente, monkeypatch):
    monkeypatch.setattr(pub_multimedia, 'MAX_DOCUMENTO_BYTES', 1)
    _entrar(cliente, 'denadoi')
    respuesta = _subir(cliente, '/tablero/publicaciones/subir-documento', 'bases.pdf', _PDF, 'application/pdf')
    assert respuesta.status_code == 400


# --- Editor rico y formulario (fuente) ---

def _leer(rel):
    with open(os.path.join(_RAIZ, rel), encoding='utf-8') as fh:
        return fh.read()


def test_editor_params_y_botones_condicionales():
    contenido = _leer('templates/_editor_rico.html')
    assert "subir_imagen_url" in contenido
    assert "subir_documento_url" in contenido
    assert '{% if subir_imagen_url %}' in contenido
    assert '{% if subir_documento_url %}' in contenido
    assert 'data-comando="youtube"' in contenido
    # Botones previos siguen presentes cuando se omiten los parámetros nuevos.
    assert 'data-comando="bold"' in contenido
    assert 'data-comando="enlace"' in contenido


def test_formulario_pagina_pasa_urls_de_subida():
    contenido = _leer('templates/publicaciones_pagina_form.html')
    assert "url_for('publicaciones.subir_imagen')" in contenido
    assert "url_for('publicaciones.subir_documento')" in contenido


def test_css_editor_imagen_e_iframe():
    contenido = _leer('static/css/custom.css')
    assert '.mensaje-rico img' in contenido
    assert '.mensaje-rico iframe' in contenido
    assert 'max-width: 100%' in contenido


# --- Variantes optimizadas de imágenes ---

def _jpeg_grande(ancho=2000, alto=1000):
    from PIL import Image
    buffer = io.BytesIO()
    Image.new('RGB', (ancho, alto), (30, 80, 140)).save(buffer, 'JPEG', quality=90)
    return buffer.getvalue()


def _ruta_variante(tmp_path, url_imagen):
    nombre = os.path.basename(url_imagen)
    return tmp_path / 'static' / 'uploads' / 'imagenes' / 'variantes' / (nombre + '.webp')


def test_subir_imagen_genera_variante_webp_redimensionada(cliente, tmp_path):
    from PIL import Image
    _entrar(cliente, 'denadoi')
    respuesta = _subir(cliente, '/tablero/publicaciones/subir-imagen', 'grande.jpg',
                       _jpeg_grande(2000, 1000), 'image/jpeg')
    assert respuesta.status_code == 200
    datos = respuesta.get_json()
    assert datos['url'].startswith('/static/uploads/imagenes/')
    assert datos['url_vista'].startswith('/static/uploads/imagenes/variantes/')
    variante = _ruta_variante(tmp_path, datos['url'])
    assert variante.is_file()
    with Image.open(variante) as imagen:
        assert imagen.format == 'WEBP'
        assert imagen.size == (1600, 800)


def test_biblioteca_incluye_url_vista_de_imagen(cliente):
    _entrar(cliente, 'denadoi')
    datos = _subir(cliente, '/tablero/publicaciones/subir-imagen', 'grande.jpg',
                   _jpeg_grande(), 'image/jpeg').get_json()
    archivos = cliente.get('/tablero/publicaciones/biblioteca').get_json()['archivos']
    imagen = [a for a in archivos if a['tipo'] == 'imagen'][0]
    assert imagen['url'] == datos['url']
    assert imagen['url_vista'] == datos['url_vista']


def test_eliminar_imagen_borra_su_variante(cliente, tmp_path):
    _entrar(cliente, 'denadoi')
    datos = _subir(cliente, '/tablero/publicaciones/subir-imagen', 'grande.jpg',
                   _jpeg_grande(), 'image/jpeg').get_json()
    variante = _ruta_variante(tmp_path, datos['url'])
    assert variante.is_file()
    respuesta = cliente.post('/tablero/publicaciones/biblioteca/eliminar',
                             json={'url': datos['url']})
    assert respuesta.status_code == 200
    assert not variante.exists()


def test_contenido_muestra_variante_y_enlaza_al_original(cliente):
    _entrar(cliente, 'denadoi')
    datos = _subir(cliente, '/tablero/publicaciones/subir-imagen', 'grande.jpg',
                   _jpeg_grande(), 'image/jpeg').get_json()
    with cliente.application.app_context():
        limpio = sanitizar_html('<p>Antes</p><img src="' + datos['url'] + '" alt="Foto">')
    assert 'src="' + datos['url_vista'] + '"' in limpio
    assert 'href="' + datos['url'] + '"' in limpio
    assert 'alt="Foto"' in limpio


def test_contenido_guardado_con_original_muestra_variante(cliente):
    _entrar(cliente, 'denadoi')
    datos = _subir(cliente, '/tablero/publicaciones/subir-imagen', 'grande.jpg',
                   _jpeg_grande(), 'image/jpeg').get_json()
    guardado = ('<p><a href="' + datos['url'] + '" target="_blank" rel="noopener noreferrer">'
                '<img src="' + datos['url'] + '" alt="Foto"></a></p>')
    with cliente.application.app_context():
        limpio = sanitizar_html(guardado)
    assert 'src="' + datos['url_vista'] + '"' in limpio
    assert 'href="' + datos['url'] + '"' in limpio


def test_contenido_con_url_de_variante_enlaza_al_original(cliente):
    _entrar(cliente, 'denadoi')
    datos = _subir(cliente, '/tablero/publicaciones/subir-imagen', 'grande.jpg',
                   _jpeg_grande(), 'image/jpeg').get_json()
    with cliente.application.app_context():
        limpio = sanitizar_html('<figure><img src="' + datos['url_vista'] + '" alt="Foto"></figure>')
    assert 'href="' + datos['url'] + '"' in limpio
    assert 'src="' + datos['url_vista'] + '"' in limpio


def test_imagen_sin_variante_o_externa_conserva_su_url(cliente, tmp_path):
    carpeta = tmp_path / 'static' / 'uploads' / 'imagenes'
    carpeta.mkdir(parents=True, exist_ok=True)
    (carpeta / 'vieja.jpg').write_bytes(b'no-es-variante')
    with cliente.application.app_context():
        vieja = sanitizar_html('<img src="/static/uploads/imagenes/vieja.jpg" alt="Vieja">')
        externa = sanitizar_html('<img src="https://example.com/a.jpg" alt="Externa">')
    assert 'src="/static/uploads/imagenes/vieja.jpg"' in vieja
    assert 'href="/static/uploads/imagenes/vieja.jpg"' in vieja
    assert 'src="https://example.com/a.jpg"' in externa
    assert 'variantes' not in externa


def test_editor_usa_url_vista_en_biblioteca_y_galeria():
    editor = _leer('templates/_editor_rico.html')
    assert 'url_vista' in editor
    assert 'data-url-vista' in editor
    assert 'data-agregar-vista' in editor


def test_editor_borra_imagen_suelta_usa_biblioteca_en_imagen_y_conserva_cursor():
    editor = _leer('templates/_editor_rico.html')
    # Imagen suelta: controles de selección y borrado con botón/teclado.
    assert 'editor-rico-imagen-eliminar' in editor
    assert 'eliminarImagenSeleccionada' in editor
    # El botón Imagen abre la biblioteca filtrada a imágenes.
    assert "abrirBiblioteca('imagen')" in editor
    # Se guarda y restaura el rango para insertar donde estaba el cursor.
    assert 'rangoGuardado' in editor
    assert 'restaurarSeleccion' in editor
    assert 'selectionchange' in editor
    css = _leer('static/css/custom.css')
    assert '.editor-rico-imagen-eliminar' in css
    assert '.editor-rico-imagen-marco' in css
