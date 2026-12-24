"""Tests de integracion de publicaciones (C6: T7 sidebar + resto de T8).

Cubre S10 (acordeon «Publicaciones» del sidebar), S11 (matriz de roles y
smoke entre unidades) y la preservacion de rutas existentes de app.py,
combinando los estilos de test_publicaciones_publico.py (chrome publico
sustituido por stubs, colecciones falsas en servicios) y
test_publicaciones_paginas.py (LoginManager con usuario falso).

Nota sobre el smoke al pasar a borrador: las vistas de detalle (pagina,
post, convocatoria e .ics) devuelven 404, pero las paginas de listado
(/prensa/<slug> y /docencia/convocatorias) siguen 200 con el
contenido oculto, que es el comportamiento ya fijado en C5
(test_publicaciones_publico.py); aqui se afirma la ausencia del titulo.
"""

import os
import sys
from datetime import timedelta

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest
from bson import ObjectId
from flask import Flask
from flask_login import LoginManager, UserMixin, login_user
from jinja2 import ChoiceLoader, DictLoader, FileSystemLoader

from app.publicaciones import publicaciones_bp
from app.publicaciones import admin as pub_admin
from app.publicaciones import admin_convocatorias as pub_admin_convs
from app.publicaciones import admin_posts as pub_admin_posts
from app.publicaciones import services as pub_services
from app.rich_text import sanitizar_html


def _raiz():
    return os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


def _leer(relativo):
    with open(os.path.join(_raiz(), relativo), encoding='utf-8') as archivo:
        return archivo.read()


# --- Coleccion falsa (misma forma que test_publicaciones_publico) ---

class _ResultadoInsert:
    def __init__(self, inserted_id):
        self.inserted_id = inserted_id


class _ResultadoUpdate:
    def __init__(self, matched=0, modified=0):
        self.matched_count = matched
        self.modified_count = modified


def _coincide(doc, filtro):
    for clave, esperado in (filtro or {}).items():
        valor = doc.get(clave)
        if isinstance(esperado, dict) and any(str(k).startswith('$') for k in esperado):
            for operacion, operando in esperado.items():
                if operacion == '$ne' and valor == operando:
                    return False
                if operacion == '$in' and valor not in operando:
                    return False
            continue
        if isinstance(valor, list):
            if any(str(v) == str(esperado) for v in valor):
                continue
            return False
        if valor != esperado:
            if isinstance(valor, (str, ObjectId)) and isinstance(esperado, (str, ObjectId)):
                if str(valor) != str(esperado):
                    return False
                continue
            return False
    return True


class FakeCursor:
    def __init__(self, docs):
        self._docs = list(docs)

    def sort(self, clave, direccion=1):
        self._docs.sort(key=lambda d: (d.get(clave) is None, d.get(clave)), reverse=direccion < 0)
        return self

    def __iter__(self):
        return iter(self._docs)

    def __len__(self):
        return len(self._docs)


class FakeCollection:
    def __init__(self):
        self.docs = []

    def insert_one(self, doc):
        nuevo = dict(doc)
        if '_id' not in nuevo:
            nuevo['_id'] = ObjectId()
        self.docs.append(nuevo)
        return _ResultadoInsert(nuevo['_id'])

    def find_one(self, filtro=None):
        for doc in self.docs:
            if _coincide(doc, filtro):
                return doc
        return None

    def find(self, filtro=None):
        return FakeCursor([d for d in self.docs if _coincide(d, filtro)])

    def update_one(self, filtro, actualizacion):
        for doc in self.docs:
            if _coincide(doc, filtro):
                cambios = actualizacion.get('$set', actualizacion) if isinstance(actualizacion, dict) else {}
                doc.update(cambios)
                return _ResultadoUpdate(1, 1)
        return _ResultadoUpdate(0, 0)

    def delete_one(self, filtro):
        for i, doc in enumerate(self.docs):
            if _coincide(doc, filtro):
                del self.docs[i]
                return _ResultadoUpdate(1, 1)
        return _ResultadoUpdate(0, 0)

    def delete_many(self, filtro):
        antes = len(self.docs)
        self.docs = [d for d in self.docs if not _coincide(d, filtro)]
        return _ResultadoUpdate(antes - len(self.docs), antes - len(self.docs))

    def create_index(self, claves, **kwargs):
        return 'indice_falso'


class FakeUser(UserMixin):
    def __init__(self, id, rol):
        self.id = id
        self.rol = rol


_USUARIOS = {}


def _crear_app():
    raiz = _raiz()
    app = Flask(__name__, template_folder=os.path.join(raiz, 'templates'),
                static_folder=os.path.join(raiz, 'static'))
    app.secret_key = 'secreto-pruebas'
    app.testing = True
    app.jinja_env.filters['rich_text'] = sanitizar_html

    stubs = DictLoader({
        '_navbar_publico.html': '<!-- stub navbar -->',
        '_hero_fondo.html': '<!-- stub hero fondo -->',
        '_hero_curva_patria.html': '<!-- stub hero curva -->',
        '_footer_oscuro.html': '<!-- stub footer -->',
        'tablero-header.html': '',
        'tablero-sidebar.html': '',
        'tablero-footer.html': '',
    })
    app.jinja_loader = ChoiceLoader([stubs, FileSystemLoader(os.path.join(raiz, 'templates'))])

    @app.context_processor
    def inyectar_contexto():
        return {'mes_de_la_patria': False, 'version': 'test',
                'BASE_URL': 'http://test', 'UMAMI_URL': ''}

    @app.route('/')
    def home():
        return 'inicio'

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
def cliente(monkeypatch):
    pub_services.paginas = FakeCollection()
    pub_services.posts = FakeCollection()
    pub_services.categorias = FakeCollection()
    pub_services.convocatorias = FakeCollection()
    mensajes_log = []
    for modulo in (pub_admin, pub_admin_posts, pub_admin_convs):
        monkeypatch.setattr(modulo, 'log_event',
                            lambda mensaje: mensajes_log.append(mensaje), raising=False)
    app = _crear_app()
    with app.test_client() as client:
        yield client
    pub_services.paginas = pub_services.posts = None
    pub_services.categorias = pub_services.convocatorias = None


def _entrar(client, rol):
    respuesta = client.get(f'/_entrar/{rol}')
    assert respuesta.status_code == 200


def _texto(respuesta):
    return respuesta.get_data(as_text=True)


# --- Sidebar «Publicaciones» (S10/T7, estilo fuente) ---

def _region_publicaciones(texto):
    """Tramo desde el gate de roles previo al acordeon hasta «Busqueda avanzada»."""
    pos_tablero = texto.index("url_for('tablero_coordinadores')")
    pos_gate = texto.index('{% if current_user.rol in roles_permitidos %}', pos_tablero)
    pos_busqueda = texto.index('Búsqueda avanzada')
    return texto[pos_gate:pos_busqueda]


def test_sidebar_orden_tablero_publicaciones_busqueda():
    texto = _leer('templates/tablero-sidebar.html')
    assert texto.index('Tablero') < texto.index('Publicaciones') < texto.index('Búsqueda avanzada')
    # Orden estricto del item Tablero (no solo el breadcrumb) y de la busqueda.
    assert texto.index("url_for('tablero_coordinadores')") < texto.index('Publicaciones')
    assert texto.index('Publicaciones') < texto.index('Búsqueda avanzada')


def test_sidebar_bloque_publicaciones_restringido_y_completo():
    texto = _leer('templates/tablero-sidebar.html')
    region = _region_publicaciones(texto)
    assert 'Publicaciones' in region
    assert 'hs-accordion-toggle' in region
    assert 'hs-accordion-content' in region
    assert 'aria-controls="hs-accordion-publicaciones"' in region
    assert 'id="hs-accordion-publicaciones"' in region
    # Exactamente tres subitems, en orden, con su active_section.
    esperados = [
        ('Páginas', "url_for('publicaciones.listar_paginas')", 'publicaciones-paginas'),
        ('Posts', "url_for('publicaciones.listar_posts')", 'publicaciones-posts'),
        ('Convocatorias', "url_for('publicaciones.listar_convocatorias')",
         'publicaciones-convocatorias'),
    ]
    posiciones = []
    for etiqueta, endpoint, seccion in esperados:
        assert endpoint in region
        assert seccion in region
        assert etiqueta in region
        posiciones.append(region.index(endpoint))
    assert posiciones == sorted(posiciones)
    assert region.count("url_for('publicaciones.") == 3
    assert 'bg-gray-100' in region


def test_sidebar_sin_enlace_a_categorias():
    texto = _leer('templates/tablero-sidebar.html')
    assert 'listar_categorias' not in texto
    assert 'listar_categorias' not in _region_publicaciones(texto)


# --- Registro de endpoints del blueprint ---

def test_registro_endpoints_admin_y_publicos():
    app = Flask(__name__)
    app.secret_key = 'secreto-pruebas'
    app.register_blueprint(publicaciones_bp)
    funciones = set(app.view_functions)
    esperados_admin = {
        'publicaciones.listar_paginas', 'publicaciones.crear_pagina',
        'publicaciones.editar_pagina', 'publicaciones.publicar_pagina',
        'publicaciones.despublicar_pagina', 'publicaciones.eliminar_pagina',
        'publicaciones.listar_posts', 'publicaciones.crear_post',
        'publicaciones.editar_post', 'publicaciones.publicar_post',
        'publicaciones.despublicar_post', 'publicaciones.eliminar_post',
        'publicaciones.listar_categorias', 'publicaciones.crear_categoria',
        'publicaciones.editar_categoria', 'publicaciones.eliminar_categoria',
        'publicaciones.listar_convocatorias', 'publicaciones.crear_convocatoria',
        'publicaciones.editar_convocatoria', 'publicaciones.publicar_convocatoria',
        'publicaciones.despublicar_convocatoria', 'publicaciones.eliminar_convocatoria',
        'publicaciones.subir_imagen', 'publicaciones.subir_documento',
    }
    esperados_publicos = {
        'publicaciones.ver_pagina', 'publicaciones.ver_pagina_docencia',
        'publicaciones.ver_pagina_investigacion', 'publicaciones.ver_post',
        'publicaciones.ver_post_categoria',
        'publicaciones.listar_convocatorias_publico',
        'publicaciones.ver_convocatoria', 'publicaciones.descargar_convocatoria_ics',
    }
    assert esperados_admin <= funciones
    assert esperados_publicos <= funciones


# --- Smoke entre unidades: publicado 200, borrador 404/oculto ---

def _insertar_pagina_docencia():
    doc = {
        'titulo': 'Pagina integracion docencia',
        'slug': 'pagina-integracion',
        'estado': 'publicada',
        'padre_tipo': 'seccion',
        'padre_id': '',
        'padre_seccion': 'docencia',
        'padre_clave': 'seccion:docencia',
        'orden': 0,
        'contenido': '<p>Contenido integracion</p>',
    }
    doc['_id'] = pub_services.paginas.insert_one(doc).inserted_id
    return doc


def _insertar_post_con_categoria():
    categoria = {'nombre': 'Integracion', 'slug': 'integracion'}
    categoria['_id'] = pub_services.categorias.insert_one(categoria).inserted_id
    post = {
        'titulo': 'Post integracion',
        'slug': 'post-integracion',
        'resumen': 'Resumen integracion',
        'contenido': '<p>Cuerpo integracion</p>',
        'estado': 'publicado',
        'categoria_ids': [str(categoria['_id'])],
        'fecha_programada': None,
    }
    post['_id'] = pub_services.posts.insert_one(post).inserted_id
    return post


def _insertar_convocatoria_publicada():
    hoy = pub_services.ahora_panama().date()
    doc = {
        'titulo': 'Convocatoria integracion',
        'slug': 'conv-integracion',
        'resumen': 'Resumen convocatoria integracion',
        'contenido': '<p>Bases integracion</p>',
        'estado': 'publicada',
        'fecha_apertura': hoy - timedelta(days=5),
        'fecha_cierre': hoy + timedelta(days=10),
        'fecha_examen': None,
        'documentos': [],
    }
    doc['_id'] = pub_services.convocatorias.insert_one(doc).inserted_id
    return doc


def test_smoke_publicado_200_y_borrador_no_publico(cliente):
    _insertar_pagina_docencia()
    _insertar_post_con_categoria()
    _insertar_convocatoria_publicada()

    rutas_detalle = [
        '/docencia/pagina-integracion',
        '/prensa/post-integracion',
        '/docencia/convocatorias/conv-integracion',
        '/docencia/convocatorias/conv-integracion/calendario.ics',
    ]
    rutas_listado = [
        '/prensa/integracion',
        '/docencia/convocatorias',
    ]
    for ruta in rutas_detalle + rutas_listado:
        assert cliente.get(ruta).status_code == 200, ruta

    # Todo a borrador en las colecciones falsas.
    pub_services.paginas.update_one(
        {'slug': 'pagina-integracion'}, {'$set': {'estado': 'borrador'}})
    pub_services.posts.update_one(
        {'slug': 'post-integracion'}, {'$set': {'estado': 'borrador'}})
    pub_services.convocatorias.update_one(
        {'slug': 'conv-integracion'}, {'$set': {'estado': 'borrador'}})

    for ruta in rutas_detalle:
        assert cliente.get(ruta).status_code == 404, ruta
    # Los listados permanecen 200 pero sin el contenido en borrador.
    cuerpo_categoria = _texto(cliente.get('/prensa/integracion'))
    assert 'Post integracion' not in cuerpo_categoria
    cuerpo_listado = _texto(cliente.get('/docencia/convocatorias'))
    assert 'Convocatoria integracion' not in cuerpo_listado


# --- Matriz de roles en los tres listados admin (S2/S11) ---

@pytest.mark.parametrize('ruta', [
    '/tablero/publicaciones/paginas',
    '/tablero/publicaciones/posts',
    '/tablero/publicaciones/convocatorias',
])
def test_matriz_roles_listados_admin(cliente, ruta):
    assert cliente.get(ruta).status_code == 401
    _entrar(cliente, 'participante')
    assert cliente.get(ruta).status_code == 403
    _entrar(cliente, 'denadoi')
    assert cliente.get(ruta).status_code == 200


# --- Guardas de comportamiento existente (estilo fuente) ---

def test_app_py_preserva_docencia_investigacion_y_fallback():
    fuente = _leer('app.py')

    pos_docencia = fuente.index("@app.route('/docencia')")
    assert 'def docencia():' in fuente[pos_docencia:pos_docencia + 200]

    pos_investigacion = fuente.index("@app.route('/investigacion')")
    assert 'def investigacion():' in fuente[pos_investigacion:pos_investigacion + 200]

    inicio = fuente.index('def redirigir_ruta_corta')
    tramo = fuente[inicio:inicio + 1200]
    assert "redirect(url_for('registrar_participante', codigo_evento=codigo_evento))" in tramo
    assert 'from app.publicaciones.publico import render_pagina_publica' in tramo
    assert 'render_pagina_publica([codigo_evento])' in tramo


def test_sidebar_preserva_busqueda_avanzada_despues_del_bloque():
    texto = _leer('templates/tablero-sidebar.html')
    region = _region_publicaciones(texto)
    assert region  # el bloque existe antes de la busqueda (si no, RED en C6)
    assert texto.index('Búsqueda avanzada') > texto.index('Publicaciones')
    assert 'Búsqueda avanzada' in texto


def test_investigacion_tarjeta_normativa_condicional():
    html = _leer('templates/investigacion.html')
    fuente = _leer('app.py')
    # Una sola tarjeta (Normativa), condicional a que exista la pagina.
    assert 'tarjetas_investigacion.normativa_url' in html
    assert '{% if tarjetas_investigacion.normativa_url %}' in html
    assert html.count('tarjeta-institucional group') == 1
    assert '>Normativa</span>' in html
    assert 'href="#"' not in html
    # El context processor expone las tarjetas como en /docencia.
    assert 'def tarjetas_investigacion_contexto' in fuente
    assert 'tarjetas_investigacion()' in fuente


def test_enlaces_edicion_publica_solo_para_roles_de_publicaciones():
    from app.publicaciones.decoradores import (
        ROLES_PUBLICACIONES, usuario_puede_editar_publicaciones)

    class Usuario:
        def __init__(self, rol=None, autenticado=True, role=None):
            self.is_authenticated = autenticado
            self.rol = rol
            if role is not None:
                self.role = role

    assert ROLES_PUBLICACIONES == ('administrador', 'denadoi')
    assert usuario_puede_editar_publicaciones(Usuario('denadoi'))
    assert usuario_puede_editar_publicaciones(Usuario('administrador'))
    assert not usuario_puede_editar_publicaciones(Usuario('participante'))
    assert not usuario_puede_editar_publicaciones(Usuario('denadoi', autenticado=False))
    assert usuario_puede_editar_publicaciones(Usuario(None, role='denadoi'))

    fuente = _leer('app.py')
    assert 'def permisos_publicaciones_contexto' in fuente
    assert 'usuario_puede_editar_publicaciones()' in fuente

    post = _leer('templates/publico_post.html')
    assert "{% if puede_editar_publicaciones %}" in post
    assert "url_for('publicaciones.editar_post', id=post._id)" in post
    assert post.index('<h1') < post.index('Publicado el') < post.index('Editar post')

    conv = _leer('templates/publico_convocatoria.html')
    assert "{% if puede_editar_publicaciones %}" in conv
    assert "url_for('publicaciones.editar_convocatoria', id=convocatoria._id)" in conv
    assert conv.index('{{ estado_derivado }}') < conv.index('Editar convocatoria') \
        < conv.index('Añadir al calendario')

    pagina = _leer('templates/publico_pagina.html')
    assert "{% if puede_editar_publicaciones %}" in pagina
    assert "url_for('publicaciones.editar_pagina', id=pagina._id)" in pagina
    assert pagina.index('eyebrow-institucional') < pagina.index('<h1') \
        < pagina.index('Editar página')


def test_navbar_prensa_entre_investigacion_y_revista():
    navbar = _leer('templates/_navbar_publico.html')
    assert "url_for('publicaciones.prensa_publica')" in navbar
    assert '>Prensa</a>' in navbar
    assert (navbar.rindex("url_for('investigacion')")
            < navbar.index("url_for('publicaciones.prensa_publica')")
            < navbar.index('revistamedicacss.edu.pa'))
    assert 'href="#">Prensa' not in navbar


def test_navbar_fijo_docencia_investigacion_con_paginas_dinamicas():
    navbar = _leer('templates/_navbar_publico.html')
    fuente = _leer('app.py')
    # Docencia e Investigación siguen fijos (páginas hardcodeadas) y sus
    # desplegables se alimentan de las páginas publicadas marcadas.
    assert "url_for('docencia')" in navbar
    assert "url_for('investigacion')" in navbar
    assert 'id="submenu-docencia"' in navbar
    assert 'id="submenu-investigacion"' in navbar
    assert 'menu_paginas.secciones.docencia' in navbar
    assert 'menu_paginas.secciones.investigacion' in navbar
    assert 'menu_paginas.raiz' in navbar
    assert 'tarjetas_investigacion.normativa_url' not in navbar
    # El menú llega por context processor con fallback seguro.
    assert 'def menu_publico_contexto' in fuente
    assert 'menu_publico()' in fuente
