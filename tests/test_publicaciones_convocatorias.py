"""Tests del CRUD admin de convocatorias (C4: T9, S12/S10).

Sin Mongo/Docker: coleccion falsa inyectada en servicios y app Flask minima
con el blueprint registrado. El chrome del tablero (header/sidebar/footer)
se sustituye por stubs vacios porque referencia endpoints de toda la app.
"""

import os
import sys
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest
from bson import ObjectId
from flask import Flask
from flask_login import LoginManager, UserMixin, login_user
from jinja2 import ChoiceLoader, DictLoader, FileSystemLoader

from app.publicaciones import publicaciones_bp
from app.publicaciones import services as pub_services


# --- Coleccion falsa (misma forma que test_publicaciones_posts) ---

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
        from app.publicaciones import admin_convocatorias as pub_admin_convocatorias
    except Exception:
        pub_admin_convocatorias = None
    if pub_admin_convocatorias is not None:
        monkeypatch.setattr(pub_admin_convocatorias, 'log_event',
                            lambda mensaje: mensajes_log.append(mensaje))
    app = _crear_app()
    with app.test_client() as client:
        yield client
    pub_services.paginas = pub_services.posts = None
    pub_services.categorias = pub_services.convocatorias = None


def _entrar(client, rol='administrador'):
    respuesta = client.get(f'/_entrar/{rol}')
    assert respuesta.status_code == 200


def _crear_convocatoria(client, **kwargs):
    datos = {
        'titulo': kwargs.get('titulo', 'Convocatoria de prueba'),
        'slug': kwargs.get('slug', ''),
        'resumen': kwargs.get('resumen', 'Resumen de prueba'),
        'estado': kwargs.get('estado', 'borrador'),
        'fecha_apertura': kwargs.get('fecha_apertura', '2026-01-01'),
        'fecha_cierre': kwargs.get('fecha_cierre', '2026-02-01'),
        'fecha_examen': kwargs.get('fecha_examen', '2026-03-01'),
        'documentos': kwargs.get('documentos', ''),
        'cuerpo_html': kwargs.get('cuerpo_html', '<p>Contenido</p>'),
    }
    return client.post('/tablero/publicaciones/convocatorias/nueva', data=datos)


# --- Acceso por rol (S2) ---

def test_anonimo_recibe_401_en_convocatorias(cliente):
    respuesta = cliente.get('/tablero/publicaciones/convocatorias')
    assert respuesta.status_code == 401


def test_rol_participante_recibe_403_en_convocatorias(cliente):
    _entrar(cliente, 'participante')
    respuesta = cliente.get('/tablero/publicaciones/convocatorias')
    assert respuesta.status_code == 403


def test_anonimo_recibe_401_en_formulario_convocatoria(cliente):
    assert cliente.get('/tablero/publicaciones/convocatorias/nueva').status_code == 401


# --- Creacion (S12) ---

def test_crear_borrador_con_fechas_datetime_persistidas(cliente):
    _entrar(cliente)
    respuesta = _crear_convocatoria(cliente, estado='borrador')
    assert respuesta.status_code == 302
    assert len(pub_services.convocatorias.docs) == 1
    doc = pub_services.convocatorias.docs[0]
    assert doc['titulo'] == 'Convocatoria de prueba'
    assert doc['estado'] == 'borrador'
    assert doc['fecha_apertura'] == datetime(2026, 1, 1)
    assert type(doc['fecha_apertura']) is datetime
    assert doc['fecha_cierre'] == datetime(2026, 2, 1)
    assert type(doc['fecha_cierre']) is datetime
    assert doc['fecha_examen'] == datetime(2026, 3, 1)
    assert type(doc['fecha_examen']) is datetime


def test_crear_con_estado_publicada(cliente):
    _entrar(cliente)
    respuesta = _crear_convocatoria(cliente, estado='publicada')
    assert respuesta.status_code == 302
    assert pub_services.convocatorias.docs[0]['estado'] == 'publicada'


def test_slug_automatico_desde_titulo_con_tildes(cliente):
    _entrar(cliente)
    respuesta = _crear_convocatoria(cliente, titulo='Educación Médica en Panamá')
    assert respuesta.status_code == 302
    doc = pub_services.convocatorias.docs[0]
    assert doc['slug'] == 'educacion-medica-en-panama'


def test_slug_duplicado_rechazado(cliente):
    _entrar(cliente)
    assert _crear_convocatoria(cliente, titulo='Uno', slug='compartida').status_code == 302
    respuesta = _crear_convocatoria(cliente, titulo='Dos', slug='compartida')
    assert respuesta.status_code == 200  # formulario con error (patron C1/C3)
    assert len(pub_services.convocatorias.docs) == 1


def test_sin_fecha_cierre_se_guarda(cliente):
    _entrar(cliente)
    respuesta = _crear_convocatoria(cliente, titulo='Sin cierre', fecha_cierre='')
    assert respuesta.status_code == 302
    assert len(pub_services.convocatorias.docs) == 1
    assert pub_services.convocatorias.docs[0]['fecha_cierre'] is None


def test_sin_fecha_apertura_se_guarda(cliente):
    _entrar(cliente)
    respuesta = _crear_convocatoria(cliente, titulo='Sin apertura', fecha_apertura='')
    assert respuesta.status_code == 302
    assert len(pub_services.convocatorias.docs) == 1
    assert pub_services.convocatorias.docs[0]['fecha_apertura'] is None


def test_cierre_anterior_a_apertura_rechazado(cliente):
    _entrar(cliente)
    respuesta = _crear_convocatoria(
        cliente, titulo='Invertida',
        fecha_apertura='2026-02-10', fecha_cierre='2026-02-01')
    assert respuesta.status_code == 200
    assert len(pub_services.convocatorias.docs) == 0


def test_fecha_invalida_rechazada(cliente):
    _entrar(cliente)
    respuesta = _crear_convocatoria(cliente, titulo='Fecha mala', fecha_cierre='no-es-fecha')
    assert respuesta.status_code == 200
    assert len(pub_services.convocatorias.docs) == 0


def test_examen_vacio_guarda_none(cliente):
    _entrar(cliente)
    respuesta = _crear_convocatoria(cliente, titulo='Sin examen', fecha_examen='')
    assert respuesta.status_code == 302
    assert pub_services.convocatorias.docs[0]['fecha_examen'] is None


def test_documentos_parse_conserva_validas_y_descarta_invalidas(cliente):
    _entrar(cliente)
    documentos = '\n'.join([
        'https://example.com/a.pdf',
        '/static/uploads/documentos/x.pdf',
        'javascript:alert(1)',
        '//evil.example.com/x.pdf',
        '',
        '  https://example.com/b.pdf  ',
        'http://example.com/c.pdf',
        'ftp://example.com/d.pdf',
        'relativo.pdf',
    ])
    respuesta = _crear_convocatoria(cliente, titulo='Con documentos', documentos=documentos)
    assert respuesta.status_code == 302
    doc = pub_services.convocatorias.docs[0]
    assert doc['documentos'] == [
        {'url': 'https://example.com/a.pdf', 'nombre': 'https://example.com/a.pdf', 'descripcion': ''},
        {'url': '/static/uploads/documentos/x.pdf', 'nombre': '/static/uploads/documentos/x.pdf', 'descripcion': ''},
        {'url': 'https://example.com/b.pdf', 'nombre': 'https://example.com/b.pdf', 'descripcion': ''},
        {'url': 'http://example.com/c.pdf', 'nombre': 'http://example.com/c.pdf', 'descripcion': ''},
    ]


def test_contenido_saneado_al_guardar(cliente):
    _entrar(cliente)
    respuesta = _crear_convocatoria(
        cliente, titulo='Con script',
        cuerpo_html='<p>Hola</p><script>alert("x")</script>')
    assert respuesta.status_code == 302
    doc = pub_services.convocatorias.docs[0]
    assert 'script' not in doc['contenido'].lower()
    assert 'alert' not in doc['contenido']
    assert 'Hola' in doc['contenido']


def test_estado_invalido_cae_a_borrador(cliente):
    _entrar(cliente)
    respuesta = _crear_convocatoria(cliente, titulo='Estado raro', estado='programado')
    assert respuesta.status_code == 302
    assert pub_services.convocatorias.docs[0]['estado'] == 'borrador'


# --- Editar / publicar / despublicar / eliminar ---

def test_editar_convocatoria_persiste_cambios(cliente):
    _entrar(cliente)
    assert _crear_convocatoria(cliente, titulo='Original', slug='original').status_code == 302
    doc = pub_services.convocatorias.docs[0]
    respuesta = cliente.post(f"/tablero/publicaciones/convocatorias/{doc['_id']}/editar", data={
        'titulo': 'Editada',
        'slug': 'editada',
        'resumen': 'Nuevo resumen',
        'estado': 'publicada',
        'fecha_apertura': '2026-01-05',
        'fecha_cierre': '2026-02-10',
        'fecha_examen': '2026-03-15',
        'documentos': 'https://example.com/nuevo.pdf',
        'cuerpo_html': '<p>Nuevo contenido</p>',
    })
    assert respuesta.status_code == 302
    assert len(pub_services.convocatorias.docs) == 1
    assert doc['titulo'] == 'Editada'
    assert doc['slug'] == 'editada'
    assert doc['resumen'] == 'Nuevo resumen'
    assert doc['estado'] == 'publicada'
    assert doc['fecha_apertura'] == datetime(2026, 1, 5)
    assert doc['fecha_cierre'] == datetime(2026, 2, 10)
    assert doc['fecha_examen'] == datetime(2026, 3, 15)
    assert doc['documentos'] == [
        {'url': 'https://example.com/nuevo.pdf', 'nombre': 'https://example.com/nuevo.pdf', 'descripcion': ''}]
    assert 'Nuevo contenido' in doc['contenido']


def test_editar_manteniendo_propio_slug(cliente):
    _entrar(cliente)
    assert _crear_convocatoria(cliente, titulo='Propio', slug='propio').status_code == 302
    doc = pub_services.convocatorias.docs[0]
    respuesta = cliente.post(f"/tablero/publicaciones/convocatorias/{doc['_id']}/editar", data={
        'titulo': 'Propio editado', 'slug': 'propio', 'resumen': '',
        'estado': 'borrador', 'fecha_apertura': '2026-01-01',
        'fecha_cierre': '2026-02-01', 'fecha_examen': '',
        'documentos': '', 'cuerpo_html': '<p>X</p>',
    })
    assert respuesta.status_code == 302
    assert len(pub_services.convocatorias.docs) == 1
    assert doc['titulo'] == 'Propio editado'


def test_publicar_despublicar_y_eliminar(cliente):
    _entrar(cliente)
    assert _crear_convocatoria(cliente, titulo='Transicion', slug='transicion').status_code == 302
    doc = pub_services.convocatorias.docs[0]
    pid = str(doc['_id'])

    respuesta = cliente.post(f'/tablero/publicaciones/convocatorias/{pid}/publicar')
    assert respuesta.status_code == 302
    assert doc['estado'] == 'publicada'

    respuesta = cliente.post(f'/tablero/publicaciones/convocatorias/{pid}/despublicar')
    assert respuesta.status_code == 302
    assert doc['estado'] == 'borrador'

    respuesta = cliente.post(f'/tablero/publicaciones/convocatorias/{pid}/eliminar')
    assert respuesta.status_code == 302
    assert len(pub_services.convocatorias.docs) == 0


def test_convocatoria_id_invalido_o_inexistente_404(cliente):
    _entrar(cliente)
    assert cliente.get('/tablero/publicaciones/convocatorias/no-es-id/editar').status_code == 404
    inexistente = str(ObjectId())
    assert cliente.post(f'/tablero/publicaciones/convocatorias/{inexistente}/publicar').status_code == 404
    assert cliente.post(f'/tablero/publicaciones/convocatorias/{inexistente}/despublicar').status_code == 404
    assert cliente.post(f'/tablero/publicaciones/convocatorias/{inexistente}/eliminar').status_code == 404
    assert cliente.post(f'/tablero/publicaciones/convocatorias/{inexistente}/editar', data={}).status_code == 404


# --- Formulario y listado ---

def test_formulario_nueva_convocatoria_renderiza(cliente):
    _entrar(cliente)
    respuesta = cliente.get('/tablero/publicaciones/convocatorias/nueva')
    assert respuesta.status_code == 200
    assert b'name="titulo"' in respuesta.data
    assert b'name="slug"' in respuesta.data
    assert b'name="resumen"' in respuesta.data
    assert b'name="fecha_apertura"' in respuesta.data
    assert b'name="fecha_cierre"' in respuesta.data
    assert b'name="fecha_examen"' in respuesta.data
    assert b'name="documentos"' in respuesta.data
    assert b'name="cuerpo_html"' in respuesta.data
    assert b'value="publicada"' in respuesta.data
    assert b'value="borrador"' in respuesta.data


def test_formulario_editar_precarga_fechas_y_documentos(cliente):
    _entrar(cliente)
    assert _crear_convocatoria(
        cliente, titulo='Precargada', slug='precargada',
        documentos='https://example.com/a.pdf\n/static/uploads/documentos/x.pdf',
    ).status_code == 302
    doc = pub_services.convocatorias.docs[0]
    respuesta = cliente.get(f"/tablero/publicaciones/convocatorias/{doc['_id']}/editar")
    assert respuesta.status_code == 200
    assert b'value="2026-01-01"' in respuesta.data
    assert b'value="2026-02-01"' in respuesta.data
    assert b'value="2026-03-01"' in respuesta.data
    assert b'https://example.com/a.pdf' in respuesta.data
    assert b'/static/uploads/documentos/x.pdf' in respuesta.data


def test_listado_muestra_estados_derivados(cliente):
    _entrar(cliente)
    hoy = date.today()

    def iso(d):
        return d.isoformat()

    # Por abrir: publicada, apertura futura.
    assert _crear_convocatoria(
        cliente, titulo='Futura Por abrir', slug='futura',
        estado='publicada',
        fecha_apertura=iso(hoy + timedelta(days=10)),
        fecha_cierre=iso(hoy + timedelta(days=20)),
        fecha_examen='').status_code == 302
    # Vigente: publicada, hoy entre apertura y cierre.
    assert _crear_convocatoria(
        cliente, titulo='Vigente Hoy', slug='vigente',
        estado='publicada',
        fecha_apertura=iso(hoy - timedelta(days=1)),
        fecha_cierre=iso(hoy + timedelta(days=5)),
        fecha_examen='').status_code == 302
    # Cerrada: publicada, cierre pasado.
    assert _crear_convocatoria(
        cliente, titulo='Cerrada Ayer', slug='cerrada',
        estado='publicada',
        fecha_apertura=iso(hoy - timedelta(days=20)),
        fecha_cierre=iso(hoy - timedelta(days=10)),
        fecha_examen='').status_code == 302
    # Borrador: aunque las fechas esten vigentes.
    assert _crear_convocatoria(
        cliente, titulo='Borrador Siempre', slug='borrador-siempre',
        estado='borrador',
        fecha_apertura=iso(hoy - timedelta(days=1)),
        fecha_cierre=iso(hoy + timedelta(days=3)),
        fecha_examen='').status_code == 302

    respuesta = cliente.get('/tablero/publicaciones/convocatorias')
    assert respuesta.status_code == 200
    assert b'Futura Por abrir' in respuesta.data
    assert b'Por abrir' in respuesta.data
    assert b'Vigente' in respuesta.data
    assert b'Cerrada' in respuesta.data
    assert b'Borrador' in respuesta.data


def test_listado_ordena_por_fecha_cierre_ascendente(cliente):
    _entrar(cliente)
    assert _crear_convocatoria(
        cliente, titulo='Cierre Lejano', slug='lejano',
        fecha_apertura='2026-01-01', fecha_cierre='2026-12-01').status_code == 302
    assert _crear_convocatoria(
        cliente, titulo='Cierre Cercano', slug='cercano',
        fecha_apertura='2026-01-01', fecha_cierre='2026-02-01').status_code == 302
    assert _crear_convocatoria(
        cliente, titulo='Cierre Intermedio', slug='intermedio',
        fecha_apertura='2026-01-01', fecha_cierre='2026-06-01').status_code == 302

    respuesta = cliente.get('/tablero/publicaciones/convocatorias')
    assert respuesta.status_code == 200
    datos = respuesta.data
    assert datos.index(b'Cierre Cercano') < datos.index(b'Cierre Intermedio') < datos.index(b'Cierre Lejano')
    # Acciones de fila presentes
    assert b'/editar' in datos
    assert b'/publicar' in datos
    assert b'/eliminar' in datos


# --- Redireccion al cambiar el slug de una convocatoria publicada (S7) ---

def test_editar_convocatoria_publicada_registra_redireccion_al_cambiar_slug(cliente):
    pub_services.redirecciones = FakeCollection()
    _entrar(cliente)
    assert _crear_convocatoria(cliente, titulo='Conv vieja', slug='conv-vieja-seo',
                               estado='publicada').status_code == 302
    doc = pub_services.convocatorias.docs[0]
    respuesta = cliente.post(
        f"/tablero/publicaciones/convocatorias/{doc['_id']}/editar", data={
            'titulo': 'Conv nueva', 'slug': 'conv-nueva-seo', 'resumen': 'Resumen',
            'estado': 'publicada', 'fecha_apertura': '2026-01-01',
            'fecha_cierre': '2026-02-01', 'fecha_examen': '2026-03-01',
            'documentos': '', 'cuerpo_html': '<p>X</p>',
        })
    assert respuesta.status_code == 302
    pares = [(d['origen'], d['destino']) for d in pub_services.redirecciones.docs]
    assert ('/docencia/convocatorias/conv-vieja-seo',
            '/docencia/convocatorias/conv-nueva-seo') in pares
