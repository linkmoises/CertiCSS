"""Tests de la agenda interna del tablero (/tablero/agenda).

Sin Mongo/Docker: colecciones falsas inyectadas en el blueprint y app Flask
minima. El chrome del tablero se sustituye por stubs vacios porque el
sidebar real referencia endpoints de toda la app.

Cubre: solo rol DENADOI (403 para otros), convocatorias publicadas marcadas
en fecha_examen con enlace publico, actividades de la unidad ejecutora del
usuario en modalidad presencial/hibrida/virtual sincronica (con alias de
unidad), sin actividades de otras unidades ni modalidades asincronicas.
"""

import os
import sys
from datetime import date

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest
from bson import ObjectId
from flask import Flask
from flask_login import LoginManager, UserMixin, login_user
from jinja2 import ChoiceLoader, DictLoader, FileSystemLoader

from app.agenda import agenda_bp, construir_datos_agenda, init_agenda_services


# --- Coleccion falsa minima (eq, $in, $ne) ---

def _coincide(doc, filtro):
    for clave, esperado in (filtro or {}).items():
        if clave == '$or':
            if not any(_coincide(doc, sub) for sub in esperado):
                return False
            continue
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

    def __iter__(self):
        return iter(self._docs)

    def __len__(self):
        return len(self._docs)


class FakeCollection:
    def __init__(self, docs=None):
        self.docs = list(docs or [])

    def find_one(self, filtro=None):
        for doc in self.docs:
            if _coincide(doc, filtro):
                return doc
        return None

    def find(self, filtro=None):
        return FakeCursor([d for d in self.docs if _coincide(d, filtro)])


class FakeUser(UserMixin):
    def __init__(self, id, rol):
        self.id = id
        self.rol = rol


ID_DENADOI = ObjectId()
ID_ADMIN = ObjectId()
ID_LOCAL = ObjectId()
_USUARIOS_LOGIN = {}


@pytest.fixture(autouse=True)
def _reset_login():
    _USUARIOS_LOGIN.clear()
    yield
    _USUARIOS_LOGIN.clear()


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
        return _USUARIOS_LOGIN.get(str(user_id))

    ids_por_rol = {'denadoi': ID_DENADOI, 'administrador': ID_ADMIN,
                   'coordinador-local': ID_LOCAL}

    @app.route('/_entrar/<rol>')
    def entrar(rol):
        usuario = FakeUser(id=str(ids_por_rol.get(rol, ObjectId())), rol=rol)
        _USUARIOS_LOGIN[str(usuario.id)] = usuario
        login_user(usuario)
        return 'ok'

    app.register_blueprint(agenda_bp)
    return app


@pytest.fixture()
def cliente():
    usuarios = FakeCollection([
        {'_id': ID_DENADOI, 'rol': 'denadoi', 'region': 'css00',
         'unidad_ejecutora': 'Unidad DENADOI'},
        {'_id': ID_ADMIN, 'rol': 'administrador', 'region': 'css00',
         'unidad_ejecutora': 'Unidad DENADOI'},
        {'_id': ID_LOCAL, 'rol': 'coordinador-local', 'region': 'css00',
         'unidad_ejecutora': 'Unidad DENADOI'},
    ])
    unidades = FakeCollection([
        {'_id': ObjectId(), 'nombre': 'Unidad DENADOI', 'region': 'administrativas',
         'nombres_anteriores': ['Nombre Anterior DENADOI']},
    ])
    convocatorias = FakeCollection([
        {'_id': ObjectId(), 'titulo': 'Convocatoria Publicada', 'slug': 'conv-publicada',
         'estado': 'publicada', 'fecha_examen': date(2026, 3, 15)},
        {'_id': ObjectId(), 'titulo': 'Convocatoria Borrador', 'slug': 'conv-borrador',
         'estado': 'borrador', 'fecha_examen': date(2026, 3, 16)},
        {'_id': ObjectId(), 'titulo': 'Convocatoria Sin Examen', 'slug': 'conv-sin-examen',
         'estado': 'publicada', 'fecha_examen': None, 'fecha_cierre': date(2026, 3, 20)},
    ])
    eventos = FakeCollection([
        {'_id': ObjectId(), 'codigo': 'ACT001', 'nombre': 'Actividad Propia Presencial',
         'unidad_ejecutora': 'Nombre Anterior DENADOI', 'modalidad': 'Presencial',
         'estado_evento': 'publicado', 'fecha_inicio': date(2026, 3, 10),
         'fecha_fin': date(2026, 3, 12)},
        {'_id': ObjectId(), 'codigo': 'ACT002', 'nombre': 'Actividad Hibrida Legacy',
         'unidad_ejecutora': 'Unidad DENADOI', 'modalidad': 'Híbrida',
         'estado_evento': 'publicado', 'fecha_inicio': '2026-03-18 08:00:00',
         'fecha_fin': '2026-03-18 12:00:00'},
        {'_id': ObjectId(), 'codigo': 'ACT003', 'nombre': 'Actividad Virtual Sincronica',
         'unidad_ejecutora': 'Unidad DENADOI', 'modalidad': 'Virtual sincrónica',
         'estado_evento': 'publicado', 'fecha_inicio': date(2026, 3, 20),
         'fecha_fin': date(2026, 3, 20)},
        {'_id': ObjectId(), 'codigo': 'ACT004', 'nombre': 'Actividad Asincronica Excluida',
         'unidad_ejecutora': 'Unidad DENADOI', 'modalidad': 'Virtual asincrónica',
         'estado_evento': 'publicado', 'fecha_inicio': date(2026, 3, 21),
         'fecha_fin': date(2026, 3, 21)},
        {'_id': ObjectId(), 'codigo': 'ACT005', 'nombre': 'Actividad Otra Unidad',
         'unidad_ejecutora': 'Hospital Ajeno', 'modalidad': 'Presencial',
         'estado_evento': 'publicado', 'fecha_inicio': date(2026, 3, 22),
         'fecha_fin': date(2026, 3, 22)},
        {'_id': ObjectId(), 'codigo': 'ACT006', 'nombre': 'Actividad Borrador Excluida',
         'unidad_ejecutora': 'Unidad DENADOI', 'modalidad': 'Presencial',
         'estado_evento': 'borrador', 'fecha_inicio': date(2026, 3, 23),
         'fecha_fin': date(2026, 3, 23)},
    ])
    init_agenda_services(eventos, convocatorias, usuarios, unidades)
    return _crear_app().test_client()


def test_denadoi_ve_convocatorias_publicadas_y_su_unidad(cliente):
    assert cliente.get('/_entrar/denadoi').status_code == 200
    respuesta = cliente.get('/tablero/agenda')
    assert respuesta.status_code == 200
    cuerpo = respuesta.get_data(as_text=True)
    # Convocatoria publicada con examen: marca en su fecha y enlace publico.
    assert 'Convocatoria Publicada' in cuerpo
    assert '/docencia/convocatorias/conv-publicada' in cuerpo
    assert '2026-03-15' in cuerpo
    # Actividades propias por modalidad permitida (alias de unidad incluido).
    assert 'Actividad Propia Presencial' in cuerpo
    assert '/eventos/ACT001' in cuerpo
    assert 'Actividad Hibrida Legacy' in cuerpo
    assert 'Actividad Virtual Sincronica' in cuerpo
    # Los borradores SI se muestran (en gris) para detectar solapes de fechas.
    assert 'Convocatoria Borrador' in cuerpo
    assert 'Actividad Borrador Excluida' in cuerpo
    # Exclusiones: sin examen, asincronica y otra unidad ejecutora.
    assert 'Convocatoria Sin Examen' not in cuerpo
    assert 'Actividad Asincronica Excluida' not in cuerpo
    assert 'Actividad Otra Unidad' not in cuerpo
    # Footer con conteos por mes (actualizados por JS al navegar).
    assert 'data-ag-count-convocatorias' in cuerpo
    assert 'data-ag-count-actividades' in cuerpo
    assert 'Modalidades: Presencial' not in cuerpo
    # Leyenda con un color por modalidad.
    assert 'agenda-marca--presencial' in cuerpo
    assert 'agenda-marca--hibrida' in cuerpo
    assert 'agenda-marca--virtual' in cuerpo
    assert 'agenda-convocatoria--vigente' in cuerpo
    assert 'agenda-convocatoria--borrador' in cuerpo


@pytest.mark.parametrize('rol', ['administrador', 'coordinador-local'])
def test_solo_denadoi_puede_ver_la_agenda(cliente, rol):
    assert cliente.get(f'/_entrar/{rol}').status_code == 200
    respuesta = cliente.get('/tablero/agenda')
    assert respuesta.status_code == 403


def test_sin_sesion_redirige_a_login(cliente):
    # La app real tiene login_view (302); la minima de pruebas no (401).
    # En ambos casos, sin sesion no se sirve la agenda.
    respuesta = cliente.get('/tablero/agenda')
    assert respuesta.status_code in (302, 401)


def test_construir_datos_agenda_expande_rango_de_actividad():
    datos = construir_datos_agenda(
        [{'_id': ObjectId(), 'titulo': 'Convocatoria Marzo', 'slug': 'conv-marzo',
          'estado': 'publicada', 'fecha_examen': date(2026, 3, 15)},
         {'_id': ObjectId(), 'titulo': 'Convocatoria Abril', 'slug': 'conv-abril',
          'estado': 'publicada', 'fecha_examen': date(2026, 4, 2)}],
        [{'_id': ObjectId(), 'codigo': 'ACT001', 'nombre': 'Actividad Larga',
          'unidad_ejecutora': 'Unidad DENADOI', 'modalidad': 'Presencial',
          'estado_evento': 'publicado', 'fecha_inicio': date(2026, 3, 10),
          'fecha_fin': date(2026, 3, 12)}],
        {'Unidad DENADOI'}, date(2026, 3, 1),
        url_convocatoria=lambda slug: f'/conv/{slug}',
        url_actividad=lambda codigo: f'/ev/{codigo}',
    )
    assert datos['actividades'][0]['fechas'] == ['2026-03-10', '2026-03-11', '2026-03-12']
    assert datos['actividades'][0]['url'] == '/ev/ACT001'
    # Conteos del mes actual (hoy) para el footer inicial del servidor.
    assert datos['conteo_mes_actual'] == {'convocatorias': 1, 'actividades': 1}


def test_construir_datos_agenda_incluye_borradores():
    datos = construir_datos_agenda(
        [{'_id': ObjectId(), 'titulo': 'Convocatoria Borrador', 'slug': 'conv-borrador',
          'estado': 'borrador', 'fecha_examen': date(2026, 3, 16)}],
        [{'_id': ObjectId(), 'codigo': 'ACT006', 'nombre': 'Actividad Borrador',
          'unidad_ejecutora': 'Unidad DENADOI', 'modalidad': 'Presencial',
          'estado_evento': 'borrador', 'fecha_inicio': date(2026, 3, 23),
          'fecha_fin': date(2026, 3, 23)}],
        {'Unidad DENADOI'}, date(2026, 3, 1),
        url_convocatoria=lambda slug: f'/conv/{slug}',
        url_actividad=lambda codigo: f'/ev/{codigo}',
    )
    assert datos['convocatorias'][0]['borrador'] is True
    assert datos['convocatorias'][0]['estado_derivado'] == 'Borrador'
    assert datos['actividades'][0]['borrador'] is True
    # El conteo del mes refleja lo que se ve, borradores incluidos.
    assert datos['conteo_mes_actual'] == {'convocatorias': 1, 'actividades': 1}


def test_css_trunca_titulos_y_colorea_por_modalidad():
    raiz = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    with open(os.path.join(raiz, 'static', 'css', 'custom.css'), encoding='utf-8') as fh:
        css = fh.read()
    # La rejilla no puede crecer por el titulo: columnas minmax(0, 1fr).
    assert 'grid-template-columns: repeat(7, minmax(0, 1fr))' in css
    assert '.agenda-actividad--presencial' in css
    assert '.agenda-actividad--hibrida' in css
    assert '.agenda-actividad--virtual' in css
    # Las convocatorias tambien muestran su titulo en la celda, por estado.
    assert '.agenda-convocatoria--vigente' in css
    assert '.agenda-convocatoria--por-abrir' in css
    assert '.agenda-convocatoria--archivado' in css
    # Borradores en gris (convocatoria y actividad), solo vista interna.
    assert '.agenda-convocatoria--borrador' in css
    assert '.agenda-actividad--borrador' in css
    with open(os.path.join(raiz, 'static', 'js', 'agenda.js'), encoding='utf-8') as fh:
        js = fh.read()
    assert 'agenda-actividad--' in js
    assert 'agenda-convocatoria--' in js
    assert '(act.borrador ? "borrador"' in js
    assert '"Borrador": "borrador"' in js
    assert 'data-ag-count-convocatorias' in js


def test_menu_lateral_solo_muestra_agenda_a_denadoi():
    raiz = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    with open(os.path.join(raiz, 'templates', 'tablero-sidebar.html'), encoding='utf-8') as fh:
        contenido = fh.read()
    assert "url_for('agenda.tablero_agenda')" in contenido
    assert "current_user.rol == 'denadoi'" in contenido
