"""Tests del CRUD admin de páginas de publicaciones (C1: T1+T2, S2/S3/S10).

Sin Mongo/Docker: colección falsa inyectada en servicios y app Flask mínima
con el blueprint registrado. El chrome del tablero (header/sidebar/footer)
se sustituye por stubs vacíos porque referencia endpoints de toda la app.
"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest
from bson import ObjectId
from flask import Flask, render_template
from flask_login import LoginManager, UserMixin, login_user
from jinja2 import ChoiceLoader, DictLoader, FileSystemLoader

from app.publicaciones import publicaciones_bp
from app.publicaciones import services as pub_services
from app.publicaciones import admin as pub_admin


# --- Colección falsa (misma forma que test_publicaciones_servicios) ---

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
        self.indices = []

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
        self.indices.append((claves, kwargs))
        return 'indice_falso'


class FakeUser(UserMixin):
    def __init__(self, id, rol):
        self.id = id
        self.rol = rol


_USUARIOS = {}


def _crear_app():
    raiz = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    app = Flask(__name__, template_folder=os.path.join(raiz, 'templates'),
                static_folder=os.path.join(raiz, 'static'))
    app.secret_key = 'secreto-pruebas'
    app.testing = True

    stubs = DictLoader({
        'tablero-header.html': '',
        'tablero-sidebar.html': '',
        'tablero-footer.html': '',
    })
    app.jinja_loader = ChoiceLoader([stubs, FileSystemLoader(os.path.join(raiz, 'templates'))])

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

    @app.route('/_probar/<rol>')
    def probar(rol):
        # Ruta mínima con el decorador para verificar 401/403 sin plantillas.
        from app.publicaciones.decoradores import publicaciones_required

        @publicaciones_required
        def vista():
            return 'permitido'

        return vista()

    app.register_blueprint(publicaciones_bp)
    return app


@pytest.fixture()
def cliente(monkeypatch):
    pub_services.paginas = FakeCollection()
    pub_services.posts = FakeCollection()
    pub_services.categorias = FakeCollection()
    pub_services.convocatorias = FakeCollection()
    mensajes_log = []
    monkeypatch.setattr(pub_admin, 'log_event', lambda mensaje: mensajes_log.append(mensaje))
    app = _crear_app()
    with app.test_client() as client:
        yield client
    pub_services.paginas = pub_services.posts = None
    pub_services.categorias = pub_services.convocatorias = None


def _entrar(client, rol='administrador'):
    respuesta = client.get(f'/_entrar/{rol}')
    assert respuesta.status_code == 200


def _crear_pagina(client, **kwargs):
    datos = {
        'titulo': kwargs.get('titulo', 'Pagina de prueba'),
        'slug': kwargs.get('slug', ''),
        'estado': kwargs.get('estado', 'borrador'),
        'padre_tipo': kwargs.get('padre_tipo', ''),
        'padre_id': kwargs.get('padre_id', ''),
        'padre_seccion': kwargs.get('padre_seccion', ''),
        'orden': kwargs.get('orden', '0'),
        'mostrar_menu': kwargs.get('mostrar_menu', '1'),
        'mostrar_pie': kwargs.get('mostrar_pie', '1'),
        'cuerpo_html': kwargs.get('cuerpo_html', '<p>Contenido</p>'),
    }
    return client.post('/tablero/publicaciones/paginas/nueva', data=datos)


def test_pagina_mostrar_menu_por_defecto_y_desmarcado(cliente):
    _entrar(cliente)
    assert _crear_pagina(cliente, titulo='Visible', slug='visible').status_code == 302
    assert _crear_pagina(cliente, titulo='Oculta', slug='oculta',
                         mostrar_menu='').status_code == 302
    docs = {d['slug']: d for d in pub_services.paginas.docs}
    assert docs['visible']['mostrar_menu'] is True
    assert docs['oculta']['mostrar_menu'] is False


def test_pagina_mostrar_pie_por_defecto_y_desmarcado(cliente):
    _entrar(cliente)
    assert _crear_pagina(cliente, titulo='Pie visible', slug='pie-visible').status_code == 302
    assert _crear_pagina(cliente, titulo='Pie oculto', slug='pie-oculto',
                         mostrar_pie='').status_code == 302
    docs = {d['slug']: d for d in pub_services.paginas.docs}
    assert docs['pie-visible']['mostrar_pie'] is True
    assert docs['pie-oculto']['mostrar_pie'] is False


def test_formulario_pagina_tiene_checkbox_mostrar_menu(cliente):
    _entrar(cliente)
    respuesta = cliente.get('/tablero/publicaciones/paginas/nueva')
    assert respuesta.status_code == 200
    cuerpo = respuesta.get_data(as_text=True)
    assert 'name="mostrar_menu"' in cuerpo
    assert 'Mostrar en el menú de navegación' in cuerpo
    assert 'name="mostrar_pie"' in cuerpo
    assert 'Mostrar en el pie de página' in cuerpo


# --- Acceso por rol (S2) ---

def test_anonimo_recibe_401(cliente):
    respuesta = cliente.get('/tablero/publicaciones/paginas')
    assert respuesta.status_code == 401


def test_rol_participante_recibe_403(cliente):
    _entrar(cliente, 'participante')
    respuesta = cliente.get('/tablero/publicaciones/paginas')
    assert respuesta.status_code == 403


def test_roles_permitidos_ven_listado(cliente):
    for rol in ('administrador', 'denadoi'):
        _entrar(cliente, rol)
        respuesta = cliente.get('/tablero/publicaciones/paginas')
        assert respuesta.status_code == 200


def test_decorador_401_403_y_ok(cliente):
    assert cliente.get('/_probar/administrador').status_code == 401
    _entrar(cliente, 'participante')
    assert cliente.get('/_probar/participante').status_code == 403
    _entrar(cliente, 'denadoi')
    respuesta = cliente.get('/_probar/denadoi')
    assert respuesta.status_code == 200
    assert b'permitido' in respuesta.data


# --- Creación (S3) ---

def test_crear_pagina_raiz(cliente):
    _entrar(cliente)
    respuesta = _crear_pagina(cliente, titulo='Página Principal', estado='publicada')
    assert respuesta.status_code == 302
    assert len(pub_services.paginas.docs) == 1
    doc = pub_services.paginas.docs[0]
    assert doc['titulo'] == 'Página Principal'
    assert doc['slug'] == 'pagina-principal'
    assert doc['estado'] == 'publicada'
    assert doc['padre_clave'] == ''
    assert doc['padre_tipo'] == ''


def test_crear_hija_bajo_seccion_virtual(cliente):
    _entrar(cliente)
    respuesta = _crear_pagina(
        cliente, titulo='Convocatoria X', slug='convocatoria-x',
        padre_tipo='seccion', padre_seccion='docencia')
    assert respuesta.status_code == 302
    doc = pub_services.paginas.docs[0]
    assert doc['padre_clave'] == 'seccion:docencia'
    assert pub_services.construir_url_pagina(doc) == '/docencia/convocatoria-x'


def test_slug_duplicado_mismo_padre_rechazado(cliente):
    _entrar(cliente)
    assert _crear_pagina(cliente, titulo='Uno', slug='compartido').status_code == 302
    respuesta = _crear_pagina(cliente, titulo='Dos', slug='compartido')
    assert respuesta.status_code == 200  # formulario con error (patrón votacion)
    assert len(pub_services.paginas.docs) == 1


def test_mismo_slug_distinto_padre_aceptado(cliente):
    _entrar(cliente)
    assert _crear_pagina(cliente, titulo='Raiz', slug='compartido').status_code == 302
    respuesta = _crear_pagina(
        cliente, titulo='En docencia', slug='compartido',
        padre_tipo='seccion', padre_seccion='docencia')
    assert respuesta.status_code == 302
    assert len(pub_services.paginas.docs) == 2


def test_slug_reservado_en_raiz_rechazado(cliente):
    _entrar(cliente)
    respuesta = _crear_pagina(cliente, titulo='Docencia', slug='docencia')
    assert respuesta.status_code == 200
    assert len(pub_services.paginas.docs) == 0


def test_contenido_saneado_al_guardar(cliente):
    _entrar(cliente)
    _crear_pagina(cliente, titulo='Con script',
                  cuerpo_html='<p>Hola</p><script>alert("x")</script>')
    doc = pub_services.paginas.docs[0]
    assert 'script' not in doc['contenido'].lower()
    assert 'alert' not in doc['contenido']
    assert 'Hola' in doc['contenido']


# --- Edición, publicar/despublicar, eliminar ---

def test_editar_pagina(cliente):
    _entrar(cliente)
    _crear_pagina(cliente, titulo='Original', slug='original')
    doc = pub_services.paginas.docs[0]
    respuesta = cliente.post(f"/tablero/publicaciones/paginas/{doc['_id']}/editar", data={
        'titulo': 'Editada', 'slug': 'editada', 'estado': 'publicada',
        'padre_tipo': '', 'padre_id': '', 'padre_seccion': '', 'orden': '3',
        'cuerpo_html': '<p>Nuevo</p>',
    })
    assert respuesta.status_code == 302
    assert len(pub_services.paginas.docs) == 1
    assert doc['titulo'] == 'Editada'
    assert doc['slug'] == 'editada'
    assert doc['orden'] == 3


def test_publicar_y_despublicar(cliente):
    _entrar(cliente)
    _crear_pagina(cliente, titulo='Publicable', slug='publicable')
    doc = pub_services.paginas.docs[0]
    pid = str(doc['_id'])
    respuesta = cliente.post(f'/tablero/publicaciones/paginas/{pid}/publicar')
    assert respuesta.status_code == 302
    assert doc['estado'] == 'publicada'
    respuesta = cliente.post(f'/tablero/publicaciones/paginas/{pid}/despublicar')
    assert respuesta.status_code == 302
    assert doc['estado'] == 'borrador'


def test_eliminar_bloqueado_con_hijas_y_ok_sin_hijas(cliente):
    _entrar(cliente)
    _crear_pagina(cliente, titulo='Padre', slug='padre')
    padre = pub_services.paginas.docs[0]
    _crear_pagina(cliente, titulo='Hija', slug='hija',
                  padre_tipo='pagina', padre_id=str(padre['_id']))
    hija = pub_services.paginas.docs[1]

    respuesta = cliente.post(f"/tablero/publicaciones/paginas/{padre['_id']}/eliminar")
    assert respuesta.status_code == 302
    assert len(pub_services.paginas.docs) == 2  # no se borró: tiene hija

    cliente.post(f"/tablero/publicaciones/paginas/{hija['_id']}/eliminar")
    assert len(pub_services.paginas.docs) == 1

    cliente.post(f"/tablero/publicaciones/paginas/{padre['_id']}/eliminar")
    assert len(pub_services.paginas.docs) == 0


def test_id_invalido_o_inexistente_404(cliente):
    _entrar(cliente)
    assert cliente.get('/tablero/publicaciones/paginas/no-es-id/editar').status_code == 404
    inexistente = str(ObjectId())
    assert cliente.post(f'/tablero/publicaciones/paginas/{inexistente}/publicar').status_code == 404
    assert cliente.post(f'/tablero/publicaciones/paginas/{inexistente}/eliminar').status_code == 404


def test_listado_muestra_paginas(cliente):
    _entrar(cliente)
    _crear_pagina(cliente, titulo='Visible', slug='visible')
    respuesta = cliente.get('/tablero/publicaciones/paginas')
    assert respuesta.status_code == 200
    assert b'Visible' in respuesta.data
    assert b'/visible' in respuesta.data


def test_formulario_nueva_renderiza(cliente):
    _entrar(cliente)
    respuesta = cliente.get('/tablero/publicaciones/paginas/nueva')
    assert respuesta.status_code == 200
    assert b'cuerpo_html' in respuesta.data


# --- Registro en app.py / app/__init__.py (estilo fuente, como otros tests) ---

def test_registro_en_app_y_colecciones_en_init():
    raiz = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    with open(os.path.join(raiz, 'app.py'), encoding='utf-8') as fh:
        fuente_app = fh.read()
    assert 'init_votacion_services(db)' in fuente_app
    assert 'from app.publicaciones import publicaciones_bp' in fuente_app
    assert 'init_publicaciones_services(db)' in fuente_app
    assert 'app.register_blueprint(publicaciones_bp)' in fuente_app

    with open(os.path.join(raiz, 'app', '__init__.py'), encoding='utf-8') as fh:
        fuente_init = fh.read()
    for nombre in ("db['paginas']", "db['posts']", "db['categorias']", "db['convocatorias']"):
        assert nombre in fuente_init


# --- Redireccion al cambiar el slug de una pagina publicada (S7) ---

def _editar_pagina(client, doc_id, slug, estado):
    return client.post(f'/tablero/publicaciones/paginas/{doc_id}/editar', data={
        'titulo': 'Pagina editada', 'slug': slug, 'estado': estado,
        'padre_tipo': '', 'padre_id': '', 'padre_seccion': '', 'orden': '0',
        'mostrar_menu': '1', 'mostrar_pie': '1', 'cuerpo_html': '<p>Contenido</p>',
    })


def test_editar_pagina_publicada_registra_redireccion_al_cambiar_slug(cliente):
    pub_services.redirecciones = FakeCollection()
    _entrar(cliente)
    assert _crear_pagina(cliente, titulo='Vieja', slug='vieja-seo',
                         estado='publicada').status_code == 302
    doc = pub_services.paginas.docs[0]
    assert _editar_pagina(cliente, doc['_id'], 'nueva-seo', 'publicada').status_code == 302
    pares = [(d['origen'], d['destino']) for d in pub_services.redirecciones.docs]
    assert ('/vieja-seo', '/nueva-seo') in pares


def test_editar_pagina_borrador_no_registra_redireccion(cliente):
    pub_services.redirecciones = FakeCollection()
    _entrar(cliente)
    assert _crear_pagina(cliente, titulo='Borrador', slug='borrador-seo',
                         estado='borrador').status_code == 302
    doc = pub_services.paginas.docs[0]
    assert _editar_pagina(cliente, doc['_id'], 'borrador-nueva',
                          'borrador').status_code == 302
    assert pub_services.redirecciones.docs == []
