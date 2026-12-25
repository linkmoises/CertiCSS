"""Tests del CRUD admin de posts y categorias (C3: T3, S5/S10).

Sin Mongo/Docker: coleccion falsa inyectada en servicios y app Flask minima
con el blueprint registrado. El chrome del tablero (header/sidebar/footer)
se sustituye por stubs vacios porque referencia endpoints de toda la app.
"""

import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest
from bson import ObjectId
from flask import Flask
from flask_login import LoginManager, UserMixin, login_user
from jinja2 import ChoiceLoader, DictLoader, FileSystemLoader

from app.publicaciones import publicaciones_bp
from app.publicaciones import services as pub_services


# --- Coleccion falsa (misma forma que test_publicaciones_paginas) ---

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

    app.register_blueprint(publicaciones_bp)
    return app


@pytest.fixture()
def cliente(monkeypatch):
    pub_services.paginas = FakeCollection()
    pub_services.posts = FakeCollection()
    pub_services.categorias = FakeCollection()
    pub_services.convocatorias = FakeCollection()
    mensajes_log = []
    try:
        from app.publicaciones import admin_posts as pub_admin_posts
    except Exception:
        pub_admin_posts = None
    if pub_admin_posts is not None:
        monkeypatch.setattr(pub_admin_posts, 'log_event',
                            lambda mensaje: mensajes_log.append(mensaje))
    app = _crear_app()
    with app.test_client() as client:
        yield client
    pub_services.paginas = pub_services.posts = None
    pub_services.categorias = pub_services.convocatorias = None


def _entrar(client, rol='administrador'):
    respuesta = client.get(f'/_entrar/{rol}')
    assert respuesta.status_code == 200


def _crear_categoria(client, **kwargs):
    datos = {
        'nombre': kwargs.get('nombre', 'Salud Mental'),
        'slug': kwargs.get('slug', ''),
    }
    return client.post('/tablero/publicaciones/categorias/nueva', data=datos)


def _crear_post(client, **kwargs):
    datos = {
        'titulo': kwargs.get('titulo', 'Post de prueba'),
        'slug': kwargs.get('slug', ''),
        'resumen': kwargs.get('resumen', 'Resumen de prueba'),
        'estado': kwargs.get('estado', 'borrador'),
        'fecha_programada': kwargs.get('fecha_programada', ''),
        'cuerpo_html': kwargs.get('cuerpo_html', '<p>Contenido</p>'),
    }
    if 'categoria_ids' in kwargs:
        datos['categoria_ids'] = kwargs['categoria_ids']
    return client.post('/tablero/publicaciones/posts/nuevo', data=datos)


# --- Acceso por rol (S2) ---

def test_anonimo_recibe_401_en_posts(cliente):
    respuesta = cliente.get('/tablero/publicaciones/posts')
    assert respuesta.status_code == 401


def test_rol_participante_recibe_403_en_posts(cliente):
    _entrar(cliente, 'participante')
    respuesta = cliente.get('/tablero/publicaciones/posts')
    assert respuesta.status_code == 403


def test_anonimo_recibe_401_en_categorias(cliente):
    respuesta = cliente.get('/tablero/publicaciones/categorias')
    assert respuesta.status_code == 401


# --- Creacion de posts (S5) ---

def test_crear_post_publicado_con_dos_categorias(cliente):
    _entrar(cliente)
    assert _crear_categoria(cliente, nombre='Docencia').status_code == 302
    assert _crear_categoria(cliente, nombre='Investigacion Aplicada').status_code == 302
    ids = [str(c['_id']) for c in pub_services.categorias.docs]

    respuesta = _crear_post(
        cliente, titulo='Post destacado', estado='publicado', categoria_ids=ids)
    assert respuesta.status_code == 302
    assert len(pub_services.posts.docs) == 1
    doc = pub_services.posts.docs[0]
    assert doc['titulo'] == 'Post destacado'
    assert doc['estado'] == 'publicado'
    assert sorted(str(c) for c in doc['categoria_ids']) == sorted(ids)


def test_slug_automatico_desde_titulo_con_tildes(cliente):
    _entrar(cliente)
    respuesta = _crear_post(cliente, titulo='Educación Médica en Panamá')
    assert respuesta.status_code == 302
    doc = pub_services.posts.docs[0]
    assert doc['slug'] == 'educacion-medica-en-panama'


def test_slug_duplicado_rechazado(cliente):
    _entrar(cliente)
    assert _crear_post(cliente, titulo='Uno', slug='compartido').status_code == 302
    respuesta = _crear_post(cliente, titulo='Dos', slug='compartido')
    assert respuesta.status_code == 200  # formulario con error (patron C1)
    assert len(pub_services.posts.docs) == 1


def test_slug_categoria_reservado_rechazado(cliente):
    _entrar(cliente)
    respuesta = _crear_post(cliente, titulo='Listado', slug='categoria')
    assert respuesta.status_code == 200
    assert len(pub_services.posts.docs) == 0


def test_post_no_puede_usar_slug_de_categoria(cliente):
    _entrar(cliente)
    assert _crear_categoria(cliente, nombre='Salud', slug='salud').status_code == 302
    respuesta = _crear_post(cliente, titulo='Saludable', slug='salud')
    assert respuesta.status_code == 200
    assert pub_services.posts.docs == []


def test_categoria_no_puede_usar_slug_de_post(cliente):
    _entrar(cliente)
    assert _crear_post(cliente, titulo='Nota', slug='mi-nota').status_code == 302
    respuesta = _crear_categoria(cliente, nombre='Mi nota', slug='mi-nota')
    assert respuesta.status_code == 200
    assert pub_services.categorias.docs == []


def test_editar_post_no_puede_tomar_slug_de_categoria(cliente):
    _entrar(cliente)
    assert _crear_categoria(cliente, nombre='Salud', slug='salud').status_code == 302
    assert _crear_post(cliente, titulo='Nota', slug='mi-nota').status_code == 302
    doc = pub_services.posts.docs[0]
    respuesta = cliente.post(f"/tablero/publicaciones/posts/{doc['_id']}/editar", data={
        'titulo': 'Nota', 'slug': 'salud', 'resumen': '',
        'estado': 'borrador', 'fecha_programada': '',
        'cuerpo_html': '<p>X</p>',
    })
    assert respuesta.status_code == 200
    assert doc['slug'] == 'mi-nota'


def test_editar_categoria_no_puede_tomar_slug_de_post(cliente):
    _entrar(cliente)
    assert _crear_categoria(cliente, nombre='Salud', slug='salud').status_code == 302
    assert _crear_post(cliente, titulo='Nota', slug='mi-nota').status_code == 302
    doc = pub_services.categorias.docs[0]
    respuesta = cliente.post(
        f"/tablero/publicaciones/categorias/{doc['_id']}/editar",
        data={'nombre': 'Salud', 'slug': 'mi-nota'})
    assert respuesta.status_code == 200
    assert doc['slug'] == 'salud'


def test_categoria_ids_desconocidos_se_descartan(cliente):
    _entrar(cliente)
    assert _crear_categoria(cliente, nombre='Valida').status_code == 302
    valida_id = str(pub_services.categorias.docs[0]['_id'])
    respuesta = _crear_post(
        cliente, titulo='Con ids mixtos',
        categoria_ids=[valida_id, str(ObjectId()), 'no-es-id'])
    assert respuesta.status_code == 302
    doc = pub_services.posts.docs[0]
    assert [str(c) for c in doc['categoria_ids']] == [valida_id]


def test_programado_sin_fecha_usa_fecha_al_guardar(cliente):
    _entrar(cliente)
    respuesta = _crear_post(cliente, titulo='Futuro', estado='programado',
                            fecha_programada='')
    assert respuesta.status_code == 302
    assert len(pub_services.posts.docs) == 1
    assert pub_services.posts.docs[0]['fecha_programada'] is not None


def test_programado_fecha_invalida_rechazado(cliente):
    _entrar(cliente)
    respuesta = _crear_post(cliente, titulo='Futuro', estado='programado',
                            fecha_programada='no-es-fecha')
    assert respuesta.status_code == 200
    assert len(pub_services.posts.docs) == 0


def test_programado_con_fecha_persistida_naive(cliente):
    _entrar(cliente)
    respuesta = _crear_post(cliente, titulo='Programado', estado='programado',
                            fecha_programada='2030-01-15T10:30')
    assert respuesta.status_code == 302
    doc = pub_services.posts.docs[0]
    assert doc['estado'] == 'programado'
    assert doc['fecha_programada'] == datetime(2030, 1, 15, 10, 30)
    assert doc['fecha_programada'].tzinfo is None


def test_borrador_conserva_fecha_indicada(cliente):
    _entrar(cliente)
    respuesta = _crear_post(cliente, titulo='Borrador', estado='borrador',
                            fecha_programada='2030-01-15T10:30')
    assert respuesta.status_code == 302
    doc = pub_services.posts.docs[0]
    assert doc['estado'] == 'borrador'
    assert doc['fecha_programada'] == datetime(2030, 1, 15, 10, 30)


def test_contenido_saneado_al_guardar(cliente):
    _entrar(cliente)
    respuesta = _crear_post(cliente, titulo='Con script',
                            cuerpo_html='<p>Hola</p><script>alert("x")</script>')
    assert respuesta.status_code == 302
    doc = pub_services.posts.docs[0]
    assert 'script' not in doc['contenido'].lower()
    assert 'alert' not in doc['contenido']
    assert 'Hola' in doc['contenido']


# --- Editar / publicar / despublicar / eliminar posts ---

def test_editar_post(cliente):
    _entrar(cliente)
    assert _crear_categoria(cliente, nombre='Docencia').status_code == 302
    cat_id = str(pub_services.categorias.docs[0]['_id'])
    assert _crear_post(cliente, titulo='Original', slug='original').status_code == 302
    doc = pub_services.posts.docs[0]
    respuesta = cliente.post(f"/tablero/publicaciones/posts/{doc['_id']}/editar", data={
        'titulo': 'Editado', 'slug': 'editado', 'resumen': 'Nuevo resumen',
        'estado': 'publicado', 'fecha_programada': '',
        'categoria_ids': [cat_id],
        'cuerpo_html': '<p>Nuevo contenido</p>',
    })
    assert respuesta.status_code == 302
    assert len(pub_services.posts.docs) == 1
    assert doc['titulo'] == 'Editado'
    assert doc['slug'] == 'editado'
    assert doc['estado'] == 'publicado'
    assert [str(c) for c in doc['categoria_ids']] == [cat_id]
    assert 'Nuevo contenido' in doc['contenido']


def test_editar_manteniendo_propio_slug(cliente):
    _entrar(cliente)
    assert _crear_post(cliente, titulo='Propio', slug='propio').status_code == 302
    doc = pub_services.posts.docs[0]
    respuesta = cliente.post(f"/tablero/publicaciones/posts/{doc['_id']}/editar", data={
        'titulo': 'Propio editado', 'slug': 'propio', 'resumen': '',
        'estado': 'borrador', 'fecha_programada': '',
        'cuerpo_html': '<p>X</p>',
    })
    assert respuesta.status_code == 302
    assert len(pub_services.posts.docs) == 1


def test_publicar_despublicar_y_eliminar(cliente):
    _entrar(cliente)
    assert _crear_post(cliente, titulo='Transicion', slug='transicion').status_code == 302
    doc = pub_services.posts.docs[0]
    pid = str(doc['_id'])

    respuesta = cliente.post(f'/tablero/publicaciones/posts/{pid}/publicar')
    assert respuesta.status_code == 302
    assert doc['estado'] == 'publicado'
    assert doc['fecha_programada'] is not None

    respuesta = cliente.post(f'/tablero/publicaciones/posts/{pid}/despublicar')
    assert respuesta.status_code == 302
    assert doc['estado'] == 'borrador'

    respuesta = cliente.post(f'/tablero/publicaciones/posts/{pid}/eliminar')
    assert respuesta.status_code == 302
    assert len(pub_services.posts.docs) == 0


def test_publicar_programado_conserva_fecha(cliente):
    _entrar(cliente)
    assert _crear_post(cliente, titulo='Prog', slug='prog', estado='programado',
                       fecha_programada='2030-06-01T08:00').status_code == 302
    doc = pub_services.posts.docs[0]
    respuesta = cliente.post(f"/tablero/publicaciones/posts/{doc['_id']}/publicar")
    assert respuesta.status_code == 302
    assert doc['estado'] == 'publicado'
    assert doc['fecha_programada'] == datetime(2030, 6, 1, 8, 0)


def test_post_id_invalido_o_inexistente_404(cliente):
    _entrar(cliente)
    assert cliente.get('/tablero/publicaciones/posts/no-es-id/editar').status_code == 404
    inexistente = str(ObjectId())
    assert cliente.post(f'/tablero/publicaciones/posts/{inexistente}/publicar').status_code == 404
    assert cliente.post(f'/tablero/publicaciones/posts/{inexistente}/despublicar').status_code == 404
    assert cliente.post(f'/tablero/publicaciones/posts/{inexistente}/eliminar').status_code == 404


# --- Formulario y listado de posts (filtros S10) ---

def test_formulario_nuevo_post_renderiza(cliente):
    _entrar(cliente)
    assert _crear_categoria(cliente, nombre='Docencia').status_code == 302
    respuesta = cliente.get('/tablero/publicaciones/posts/nuevo')
    assert respuesta.status_code == 200
    assert b'name="categoria_ids"' in respuesta.data
    assert b'name="fecha_programada"' in respuesta.data
    assert b'name="cuerpo_html"' in respuesta.data


def test_listado_posts_enlaza_a_categorias(cliente):
    _entrar(cliente)
    respuesta = cliente.get('/tablero/publicaciones/posts')
    assert respuesta.status_code == 200
    assert b'/tablero/publicaciones/categorias' in respuesta.data
    assert b'/tablero/publicaciones/posts/nuevo' in respuesta.data


def _semilla_filtros(cliente):
    assert _crear_categoria(cliente, nombre='Docencia').status_code == 302
    assert _crear_categoria(cliente, nombre='Extension').status_code == 302
    cat_docencia, cat_extension = [str(c['_id']) for c in pub_services.categorias.docs]
    assert _crear_post(cliente, titulo='Alpha borrador', slug='alpha',
                       estado='borrador', categoria_ids=[cat_docencia]).status_code == 302
    assert _crear_post(cliente, titulo='Beta publicado', slug='beta',
                       estado='publicado', categoria_ids=[cat_extension]).status_code == 302
    assert _crear_post(cliente, titulo='Alpine publicado', slug='alpine',
                       estado='publicado', categoria_ids=[cat_docencia]).status_code == 302
    return cat_docencia, cat_extension


def test_filtro_por_estado(cliente):
    _entrar(cliente)
    _semilla_filtros(cliente)
    respuesta = cliente.get('/tablero/publicaciones/posts?estado=publicado')
    assert respuesta.status_code == 200
    assert b'Beta publicado' in respuesta.data
    assert b'Alpine publicado' in respuesta.data
    assert b'Alpha borrador' not in respuesta.data


def test_filtro_por_categoria(cliente):
    _entrar(cliente)
    cat_docencia, _cat_extension = _semilla_filtros(cliente)
    respuesta = cliente.get(f'/tablero/publicaciones/posts?categoria={cat_docencia}')
    assert respuesta.status_code == 200
    assert b'Alpha borrador' in respuesta.data
    assert b'Alpine publicado' in respuesta.data
    assert b'Beta publicado' not in respuesta.data


def test_filtro_por_texto_q(cliente):
    _entrar(cliente)
    _semilla_filtros(cliente)
    respuesta = cliente.get('/tablero/publicaciones/posts?q=ALP')
    assert respuesta.status_code == 200
    assert b'Alpha borrador' in respuesta.data
    assert b'Alpine publicado' in respuesta.data
    assert b'Beta publicado' not in respuesta.data


# --- Categorias CRUD (gestionadas desde el listado de Posts, S10) ---

def test_crear_categoria_slug_automatico(cliente):
    _entrar(cliente)
    respuesta = _crear_categoria(cliente, nombre='Salud Mental')
    assert respuesta.status_code == 302
    assert len(pub_services.categorias.docs) == 1
    doc = pub_services.categorias.docs[0]
    assert doc['nombre'] == 'Salud Mental'
    assert doc['slug'] == 'salud-mental'


def test_categoria_slug_duplicado_rechazado(cliente):
    _entrar(cliente)
    assert _crear_categoria(cliente, nombre='Salud Mental').status_code == 302
    respuesta = _crear_categoria(cliente, nombre='Otra', slug='salud-mental')
    assert respuesta.status_code == 200  # formulario con error (patron C1)
    assert len(pub_services.categorias.docs) == 1


def test_editar_categoria(cliente):
    _entrar(cliente)
    assert _crear_categoria(cliente, nombre='Original', slug='original').status_code == 302
    doc = pub_services.categorias.docs[0]
    respuesta = cliente.post(f"/tablero/publicaciones/categorias/{doc['_id']}/editar",
                             data={'nombre': 'Editada', 'slug': 'editada'})
    assert respuesta.status_code == 302
    assert len(pub_services.categorias.docs) == 1
    assert doc['nombre'] == 'Editada'
    assert doc['slug'] == 'editada'


def test_editar_categoria_manteniendo_slug(cliente):
    _entrar(cliente)
    assert _crear_categoria(cliente, nombre='Propia', slug='propia').status_code == 302
    doc = pub_services.categorias.docs[0]
    respuesta = cliente.post(f"/tablero/publicaciones/categorias/{doc['_id']}/editar",
                             data={'nombre': 'Propia renombrada', 'slug': 'propia'})
    assert respuesta.status_code == 302
    assert doc['nombre'] == 'Propia renombrada'


def test_eliminar_categoria_bloqueado_en_uso(cliente):
    _entrar(cliente)
    assert _crear_categoria(cliente, nombre='En uso').status_code == 302
    cat = pub_services.categorias.docs[0]
    cat_id = str(cat['_id'])
    assert _crear_post(cliente, titulo='Usa categoria', categoria_ids=[cat_id]).status_code == 302

    respuesta = cliente.post(f'/tablero/publicaciones/categorias/{cat_id}/eliminar')
    assert respuesta.status_code == 302
    assert len(pub_services.categorias.docs) == 1  # no se borro: esta en uso


def test_eliminar_categoria_sin_uso_ok(cliente):
    _entrar(cliente)
    assert _crear_categoria(cliente, nombre='Libre').status_code == 302
    cat = pub_services.categorias.docs[0]
    respuesta = cliente.post(f"/tablero/publicaciones/categorias/{cat['_id']}/eliminar")
    assert respuesta.status_code == 302
    assert len(pub_services.categorias.docs) == 0


def test_categoria_id_invalido_404(cliente):
    _entrar(cliente)
    assert cliente.get('/tablero/publicaciones/categorias/no-es-id/editar').status_code == 404
    inexistente = str(ObjectId())
    assert cliente.post(f'/tablero/publicaciones/categorias/{inexistente}/eliminar').status_code == 404


def test_listado_categorias_muestra_nombres(cliente):
    _entrar(cliente)
    assert _crear_categoria(cliente, nombre='Visible Categoria').status_code == 302
    respuesta = cliente.get('/tablero/publicaciones/categorias')
    assert respuesta.status_code == 200
    assert b'Visible Categoria' in respuesta.data
    assert b'visible-categoria' in respuesta.data


# --- Redireccion al cambiar el slug de un post publicado (S7) ---

def test_editar_post_publicado_registra_redireccion_al_cambiar_slug(cliente):
    pub_services.redirecciones = FakeCollection()
    _entrar(cliente)
    assert _crear_post(cliente, titulo='Nota vieja', slug='nota-vieja-seo',
                       estado='publicado').status_code == 302
    doc = pub_services.posts.docs[0]
    respuesta = cliente.post(f"/tablero/publicaciones/posts/{doc['_id']}/editar", data={
        'titulo': 'Nota nueva', 'slug': 'nota-nueva-seo', 'resumen': 'Resumen',
        'estado': 'publicado', 'fecha_programada': '', 'cuerpo_html': '<p>X</p>',
    })
    assert respuesta.status_code == 302
    pares = [(d['origen'], d['destino']) for d in pub_services.redirecciones.docs]
    assert ('/prensa/nota-vieja-seo', '/prensa/nota-nueva-seo') in pares
