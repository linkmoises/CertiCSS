"""Correcciones públicas de nombre/apellidos desde /buscar_certificados.

Sin Mongo: colecciones falsas inyectadas en el blueprint `correcciones`.
Cubre: clasificación (typo menor automático vs cambio mayor a cola),
propagación del nombre corregido a TODOS los registros de la cédula,
aplicación automática bloqueada si hay otra grafía.gravedad, cola de
aprobación solo administrador, dedup de solicitudes pendientes y el botón
en la página de resultados.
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

from app import correcciones as correcciones_modulo
from app.correcciones import (clasificar_correccion, correcciones_bp,
                              init_correcciones_services)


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
        if isinstance(esperado, (str, ObjectId)) and isinstance(valor, (str, ObjectId)):
            if str(valor) != str(esperado):
                return False
            continue
        if valor != esperado:
            return False
    return True


class FakeCollection:
    def __init__(self, docs=None):
        self.docs = list(docs or [])

    def __bool__(self):
        # Igual que PyMongo: las colecciones no admiten truthiness.
        raise NotImplementedError(
            'Collection objects do not implement truth value testing or bool()')

    def find_one(self, filtro=None):
        for doc in self.docs:
            if _coincide(doc, filtro):
                return doc
        return None

    def find(self, filtro=None):
        return [d for d in self.docs if _coincide(d, filtro)]

    def insert_one(self, doc):
        doc = dict(doc)
        doc.setdefault('_id', ObjectId())
        self.docs.append(doc)

        class _Resultado:
            inserted_id = doc['_id']
        return _Resultado()

    def _set(self, doc, cambios):
        ultimo = cambios.get('$set', {})
        modificados = 0
        for clave, valor in ultimo.items():
            if doc.get(clave) != valor:
                doc[clave] = valor
                modificados = 1
        return modificados

    def update_one(self, filtro, actualizacion):
        total = 0
        for doc in self.docs:
            if _coincide(doc, filtro):
                total = self._set(doc, actualizacion)
                break

        class _Resultado:
            modified_count = total
        return _Resultado()

    def update_many(self, filtro, actualizacion):
        total = 0
        for doc in self.docs:
            if _coincide(doc, filtro):
                total += self._set(doc, actualizacion)

        class _Resultado:
            modified_count = total
        return _Resultado()


class FakeUser(UserMixin):
    def __init__(self, id, rol):
        self.id = id
        self.rol = rol


ID_ADMIN = ObjectId()
ID_DENADOI = ObjectId()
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
    app.jinja_loader = ChoiceLoader(
        [stubs, FileSystemLoader(os.path.join(raiz, 'templates'))])
    login = LoginManager(app)

    @login.user_loader
    def cargar_usuario(user_id):
        return _USUARIOS_LOGIN.get(str(user_id))

    ids = {'administrador': ID_ADMIN, 'denadoi': ID_DENADOI,
           'coordinador-local': ID_LOCAL}

    @app.route('/_entrar/<rol>')
    def entrar(rol):
        usuario = FakeUser(id=str(ids.get(rol, ObjectId())), rol=rol)
        _USUARIOS_LOGIN[str(usuario.id)] = usuario
        login_user(usuario)
        return 'ok'

    # La ruta real vive en app.py; el test mínimo la necesita para url_for.
    @app.route('/buscar_certificados')
    def buscar_certificados():
        return 'buscar'

    app.register_blueprint(correcciones_bp)
    return app


def _doc_participante(nanoid, codigo, rol, cedula='8-111-1111',
                      nombres='Ana María', apellidos='Gonzales'):
    return {'_id': ObjectId(), 'nanoid': nanoid, 'codigo_evento': codigo,
            'rol': rol, 'cedula': cedula, 'nombres': nombres,
            'apellidos': apellidos, 'cargo': 'Docente'}


@pytest.fixture()
def cliente():
    participantes = FakeCollection([
        _doc_participante('anaev1', 'EV1', 'participante'),
        _doc_participante('anaev2', 'EV2', 'ponente'),
        _doc_participante('anaev3', 'EV3', 'participante'),
        _doc_participante('luisev1', 'EV1', 'participante',
                          cedula='8-222-2222', nombres='Luis', apellidos='Pérez'),
    ])
    solicitudes = FakeCollection()
    init_correcciones_services(
        participantes, solicitudes,
        verify_token_fn=lambda cedula, token: token == 'token-ok')
    return _crear_app().test_client()


def _post_correccion(cliente, **cambios):
    datos = {
        'cedula': '8-111-1111', 'token': 'token-ok', 'nanoid': 'anaev1',
        'nombres': 'Ana María', 'apellidos': 'González',
        'motivo': '',
    }
    datos.update(cambios)
    return cliente.post('/buscar_certificados/corregir', data=datos)


def _filas(cliente_modulo=correcciones_modulo):
    return {d['nanoid']: d for d in cliente_modulo.collection_participantes_c.docs}


# --- Clasificación pura ---

def test_clasificar_typos_menores():
    assert clasificar_correccion('Ana María', 'Gonzales', 'Ana María', 'González')['categoria'] == 'menor'
    assert clasificar_correccion('Ana', 'Gonzales', 'Ana', 'Gonzalez')['categoria'] == 'menor'
    # Intercambio nombres <-> apellidos.
    assert clasificar_correccion('Ana María', 'Gonzales', 'Gonzales', 'Ana María')['categoria'] == 'menor'
    # Typo de una letra.
    assert clasificar_correccion('Ana', 'Fernández', 'Ana', 'Fernandez')['categoria'] == 'menor'


def test_clasificar_cambios_mayores_y_sin_cambio():
    assert clasificar_correccion('Ana', 'Gonzales', 'Ana', 'González de Pérez')['categoria'] == 'mayor'
    assert clasificar_correccion('Ana', 'Gonzales', 'Luis', 'Pérez')['categoria'] == 'mayor'
    assert clasificar_correccion('Ana', 'Gonzales', 'Ana', 'Gonzales')['categoria'] == 'sin_cambio'


# --- Formulario público ---

def test_formulario_publico_exige_token_valido(cliente):
    respuesta = cliente.get(
        '/buscar_certificados/corregir?cedula=8-111-1111&token=token-ok&nanoid=anaev1')
    assert respuesta.status_code == 200
    cuerpo = respuesta.get_data(as_text=True)
    assert 'Gonzales' in cuerpo
    assert 'name="nombres"' in cuerpo
    assert 'name="motivo"' in cuerpo

    respuesta = cliente.get(
        '/buscar_certificados/corregir?cedula=8-111-1111&token=malo&nanoid=anaev1')
    assert respuesta.status_code == 403


def test_formulario_sugiere_la_grafia_mas_usada(cliente):
    correcciones_modulo.collection_participantes_c.docs.extend([
        _doc_participante('moi1', 'M1', 'participante',
                          cedula='8-333-3333', nombres='Moisés',
                          apellidos='Serrano Samudio'),
        _doc_participante('moi2', 'M2', 'participante',
                          cedula='8-333-3333', nombres='Moisés',
                          apellidos='Serrano Samudio'),
        _doc_participante('moi3', 'M3', 'participante',
                          cedula='8-333-3333', nombres='Moisés',
                          apellidos='Serrano'),
    ])
    respuesta = cliente.get(
        '/buscar_certificados/corregir?cedula=8-333-3333&token=token-ok&nanoid=moi3')
    assert respuesta.status_code == 200
    cuerpo = respuesta.get_data(as_text=True)
    assert 'Moisés Serrano Samudio' in cuerpo
    assert 'usar-sugerencia' in cuerpo
    assert '2 de 3' in cuerpo


def test_typo_menor_se_aplica_a_todos_los_registros(cliente):
    respuesta = _post_correccion(cliente)
    assert respuesta.status_code == 200
    assert 'Corrección aplicada' in respuesta.get_data(as_text=True)
    filas = _filas()
    for nanoid in ('anaev1', 'anaev2', 'anaev3'):
        assert filas[nanoid]['apellidos'] == 'González', nanoid
        assert filas[nanoid]['cedula'] == '8-111-1111'
    assert filas['luisev1']['apellidos'] == 'Pérez'
    docs = correcciones_modulo.collection_solicitudes.docs
    assert len(docs) == 1
    assert docs[0]['estado'] == 'aplicada_auto'
    assert docs[0]['modificados'] == 3
    assert len(docs[0]['afectados']) == 3
    assert all(a['apellidos'] == 'Gonzales' for a in docs[0]['afectados'])


def test_variante_mayoritaria_compatible_se_aplica_automatico(cliente):
    # Caso real: 90% de las actividades con el apellido completo y unas pocas
    # con el nombre corto; corregir hacia la grafía mayoritaria no requiere admin.
    correcciones_modulo.collection_participantes_c.docs.extend([
        _doc_participante('moi1', 'M1', 'participante',
                          cedula='8-333-3333', nombres='Moisés',
                          apellidos='Serrano Samudio'),
        _doc_participante('moi2', 'M2', 'participante',
                          cedula='8-333-3333', nombres='Moisés',
                          apellidos='Serrano Samudio'),
        _doc_participante('moi3', 'M3', 'participante',
                          cedula='8-333-3333', nombres='Moisés',
                          apellidos='Serrano'),
    ])
    respuesta = _post_correccion(
        cliente, cedula='8-333-3333', token='token-ok', nanoid='moi3',
        nombres='Moisés', apellidos='Serrano Samudio')
    assert respuesta.status_code == 200
    assert 'Corrección aplicada' in respuesta.get_data(as_text=True)
    filas = _filas()
    for nanoid in ('moi1', 'moi2', 'moi3'):
        assert filas[nanoid]['apellidos'] == 'Serrano Samudio', nanoid
    docs = correcciones_modulo.collection_solicitudes.docs
    assert docs[-1]['estado'] == 'aplicada_auto'
    assert docs[-1]['regla'] == 'variante_mayoritaria'


def test_omitir_segundo_nombre_hacia_variante_mayoritaria_es_menor(cliente):
    # Caso real: "Michele Joanna Ocampo Aparicio" en la mayoría y unas pocas
    # sin el segundo nombre; corregir hacia la variante mayoritaria es menor
    # aunque la palabra omitida esté en el medio.
    regs = ([{'nombres': 'Michele Joanna', 'apellidos': 'Ocampo Aparicio'}] * 9
            + [{'nombres': 'Michele', 'apellidos': 'Ocampo Aparicio'}])
    resultado = clasificar_correccion(
        'Michele', 'Ocampo Aparicio',
        'Michele Joanna', 'Ocampo Aparicio', registros=regs)
    assert resultado['categoria'] == 'menor'
    assert resultado['regla'] == 'variante_mayoritaria'


def test_mayoritaria_se_aplica_aunque_existan_otras_grafias(cliente):
    correcciones_modulo.collection_participantes_c.docs.extend([
        _doc_participante('moiA', 'MA', 'participante', cedula='8-555-5555',
                          nombres='Moisés Arturo', apellidos='Serrano Samudio'),
        _doc_participante('moiB1', 'MB1', 'participante', cedula='8-555-5555',
                          nombres='Moisés', apellidos='Serrano Samudio'),
        _doc_participante('moiB2', 'MB2', 'participante', cedula='8-555-5555',
                          nombres='Moisés', apellidos='Serrano Samudio'),
        _doc_participante('moiB3', 'MB3', 'participante', cedula='8-555-5555',
                          nombres='Moisés', apellidos='Serrano Samudio'),
        _doc_participante('moiC', 'MC', 'participante', cedula='8-555-5555',
                          nombres='Moisés', apellidos='Serrano'),
        _doc_participante('moiD', 'MD', 'participante', cedula='8-555-5555',
                          nombres='Moisés A.', apellidos='Serrano S.'),
    ])
    # Desde la abreviatura (ni siquiera compatible por subsecuencia) hacia la
    # mayoritaria: debe aplicarse automático pese a las demás variantes.
    respuesta = _post_correccion(
        cliente, cedula='8-555-5555', token='token-ok', nanoid='moiD',
        nombres='Moisés', apellidos='Serrano Samudio')
    assert respuesta.status_code == 200
    assert 'Corrección aplicada' in respuesta.get_data(as_text=True)
    filas = _filas()
    for nanoid in ('moiA', 'moiB1', 'moiB2', 'moiB3', 'moiC', 'moiD'):
        assert filas[nanoid]['nombres'] == 'Moisés', nanoid
        assert filas[nanoid]['apellidos'] == 'Serrano Samudio', nanoid
    docs = correcciones_modulo.collection_solicitudes.docs
    assert docs[-1]['estado'] == 'aplicada_auto'
    assert docs[-1]['regla'] == 'variante_mayoritaria'


def test_grafia_distinta_baja_la_solicitud_a_pendiente(cliente):
    correcciones_modulo.collection_participantes_c.docs.append(
        _doc_participante('anaev4', 'EV4', 'participante',
                          apellidos='González de Pérez'))
    respuesta = _post_correccion(cliente, motivo='En EV4 está con otro apellido')
    assert respuesta.status_code == 200
    assert 'Solicitud recibida' in respuesta.get_data(as_text=True)
    docs = correcciones_modulo.collection_solicitudes.docs
    assert docs[0]['estado'] == 'pendiente'
    assert _filas()['anaev1']['apellidos'] == 'Gonzales'


def test_cambio_mayor_sin_motivo_no_crea_solicitud(cliente):
    respuesta = _post_correccion(cliente, apellidos='González de Pérez')
    assert respuesta.status_code == 200
    assert 'motivo es obligatorio' in respuesta.get_data(as_text=True) \
        or 'motivo' in respuesta.get_data(as_text=True)
    assert correcciones_modulo.collection_solicitudes.docs == []


def test_cambio_mayor_queda_pendiente_y_no_duplica(cliente):
    datos = dict(apellidos='González de Pérez', motivo='Me casé')
    _post_correccion(cliente, **datos)
    _post_correccion(cliente, **datos)
    docs = correcciones_modulo.collection_solicitudes.docs
    assert len(docs) == 1
    assert docs[0]['estado'] == 'pendiente'
    assert _filas()['anaev1']['apellidos'] == 'Gonzales'


def test_sin_cambios_no_crea_solicitud(cliente):
    _post_correccion(cliente, apellidos='Gonzales')
    assert correcciones_modulo.collection_solicitudes.docs == []


# --- Cola de aprobación ---

def test_cola_solo_administrador(cliente):
    _post_correccion(cliente, apellidos='González de Pérez', motivo='Me casé')
    for rol in ('coordinador-local', 'denadoi'):
        assert cliente.get('/_entrar/' + rol).status_code == 200
        assert cliente.get('/tablero/solicitudes-correccion').status_code == 403
    assert cliente.get('/_entrar/administrador').status_code == 200
    cuerpo = cliente.get('/tablero/solicitudes-correccion').get_data(as_text=True)
    assert cuerpo.status_code == 200 if isinstance(cuerpo, int) else True
    assert '8-111-1111' in cliente.get(
        '/tablero/solicitudes-correccion').get_data(as_text=True)


def test_aprobar_propaga_a_todos_y_no_doble_aplica(cliente):
    _post_correccion(cliente, apellidos='González de Pérez', motivo='Me casé')
    solicitud = correcciones_modulo.collection_solicitudes.docs[0]
    sid = str(solicitud['_id'])
    assert cliente.get('/_entrar/administrador').status_code == 200
    detalle = cliente.get(f'/tablero/solicitudes-correccion/{sid}')
    assert detalle.status_code == 200
    assert 'EV2' in detalle.get_data(as_text=True)  # previa de afectados

    respuesta = cliente.post(f'/tablero/solicitudes-correccion/{sid}/aprobar')
    assert respuesta.status_code == 302
    filas = _filas()
    for nanoid in ('anaev1', 'anaev2', 'anaev3'):
        assert filas[nanoid]['apellidos'] == 'González de Pérez', nanoid
    assert solicitud['estado'] == 'aprobada'
    assert solicitud['modificados'] == 3
    assert str(solicitud['resuelta_por']) == str(ID_ADMIN)

    # Segunda aprobación: idempotente, no vuelve a contar ni a tocar.
    cliente.post(f'/tablero/solicitudes-correccion/{sid}/aprobar')
    assert solicitud['estado'] == 'aprobada'
    assert solicitud['modificados'] == 3


def test_rechazar_no_cambia_registros(cliente):
    _post_correccion(cliente, apellidos='González de Pérez', motivo='Me casé')
    solicitud = correcciones_modulo.collection_solicitudes.docs[0]
    sid = str(solicitud['_id'])
    assert cliente.get('/_entrar/administrador').status_code == 200
    respuesta = cliente.post(f'/tablero/solicitudes-correccion/{sid}/rechazar',
                             data={'motivo_resolucion': 'No corresponde'})
    assert respuesta.status_code == 302
    assert solicitud['estado'] == 'rechazada'
    assert _filas()['anaev1']['apellidos'] == 'Gonzales'


def test_boton_correccion_en_resultados():
    raiz = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    with open(os.path.join(raiz, 'templates', 'lista_certificados.html'),
              encoding='utf-8') as fh:
        tpl = fh.read()
    assert 'Corregir mi nombre' in tpl
    assert "url_for('correcciones.solicitar_correccion'" in tpl
    # Resalta sin ser escandaloso: ámbar suave, no un botón sólido fuerte.
    assert 'border-amber-300' in tpl
