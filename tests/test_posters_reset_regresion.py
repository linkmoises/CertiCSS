"""Regresión del concurso de pósters: reset de contraseña y edición admin."""
import copy
import sys
import os
import tempfile

import pytest
from werkzeug.security import check_password_hash

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import app.posters as posters
from app import app
from flask import Blueprint
from flask_login import LoginManager

if 'posters.reset_contrasena_concurso' not in app.view_functions:
    app.register_blueprint(posters.posters_bp)
if 'events.listar_participantes' not in app.view_functions:
    app.add_url_rule('/__participantes/<codigo_evento>',
                     endpoint='events.listar_participantes',
                     view_func=lambda codigo_evento: '')
app.secret_key = 'test-secret'
app.config['UPLOAD_FOLDER'] = tempfile.mkdtemp(prefix='certicss-test-uploads-')
posters.log_event = lambda *a, **k: None

USUARIOS = {}


class Usuario:
    def __init__(self, uid, rol='participante', cedula=''):
        self.id = uid
        self.rol = rol
        self.cedula = cedula
        self.email = f'{uid}@test.local'
        self.is_authenticated = True
        self.is_active = True
        self.is_anonymous = False

    def get_id(self):
        return self.id

    def has_permission(self, permiso):
        return False


def usuario(uid, rol='participante', cedula=''):
    USUARIOS[uid] = Usuario(uid, rol, cedula)
    return USUARIOS[uid]


_login = LoginManager(app)
_login.user_loader(lambda uid: USUARIOS.get(uid))


class Resultado:
    def __init__(self, matched=0, inserted=None):
        self.matched_count = matched
        self.modified_count = matched
        self.inserted_id = inserted


class Cursor:
    def __init__(self, docs):
        self._docs = list(docs)

    def sort(self, *a, **k):
        return self

    def __iter__(self):
        return iter(self._docs)


class Coleccion:
    def __init__(self, docs=None):
        self.docs = copy.deepcopy(list(docs or []))

    @staticmethod
    def _match(doc, filtro):
        for clave, esperado in filtro.items():
            if isinstance(esperado, dict):
                if '$in' in esperado and doc.get(clave) not in esperado['$in']:
                    return False
                if '$ne' in esperado and doc.get(clave) == esperado['$ne']:
                    return False
            elif doc.get(clave) != esperado:
                return False
        return True

    def find_one(self, filtro=None, *a, **k):
        for doc in self.docs:
            if self._match(doc, filtro or {}):
                return doc
        return None

    def find(self, filtro=None, *a, **k):
        return Cursor([d for d in self.docs if self._match(d, filtro or {})])

    def count_documents(self, filtro):
        return sum(1 for d in self.docs if self._match(d, filtro))

    def update_one(self, filtro, cambio):
        for doc in self.docs:
            if self._match(doc, filtro):
                doc.update(cambio['$set'])
                return Resultado(1)
        return Resultado(0)

    def update_many(self, filtro, cambio):
        n = 0
        for doc in self.docs:
            if self._match(doc, filtro):
                doc.update(cambio['$set'])
                n += 1
        return Resultado(n)


EVENTO = {'codigo': 'EV1', 'nombre': 'Evento', 'concurso_poster': True,
          'estado_evento': 'abierto', 'autor': 'creador', 'modalidad': 'Virtual'}
HASH_VIEJO = 'hash-viejo'


def preparar(participantes=None, posters_=None):
    posters.collection_eventos = Coleccion([dict(EVENTO)])
    posters.collection_participantes = Coleccion(participantes or [])
    posters.collection_posters = Coleccion(posters_ or [])
    posters.collection_evaluaciones_poster = Coleccion([])


def entrar(cliente, uid):
    with cliente.session_transaction() as sesion:
        sesion['_user_id'] = uid
        sesion['_fresh'] = True


def post_reset(cliente, rol, cedula, clave, confirmacion=None, token='tok'):
    confirmacion = clave if confirmacion is None else confirmacion
    with cliente.session_transaction() as sesion:
        sesion['csrf_token'] = 'tok'
    return cliente.post('/tablero/posters/EV1/reset_contrasena', data={
        'csrf_token': token, 'rol': rol, 'cedula': cedula,
        'nueva_passphrase': clave,
        'nueva_passphrase_confirmacion': confirmacion,
    })


def test_r1_reset_respeta_matriz_de_autorizacion():
    jurado = {'codigo_evento': 'EV1', 'cedula': '8-JUR', 'rol': 'jurado_poster',
              'passphrase': HASH_VIEJO}
    admin = usuario('u-admin', 'administrador')
    preparar([dict(jurado)])
    with app.test_client() as cliente:
        entrar(cliente, admin.id)
        post_reset(cliente, 'jurado_poster', '8-JUR', 'clave999')
    assert check_password_hash(
        posters.collection_participantes.find_one({'cedula': '8-JUR'})['passphrase'],
        'clave999')

    for uid, rol, cedula in [
        ('u-ajeno', 'participante', '8-AJENO'),
        ('u-otro', 'organizador', '8-OTRO'),
    ]:
        usuario(uid, rol, cedula)
        otros = [dict(jurado)]
        if uid == 'u-otro':
            otros = [{'codigo_evento': 'EV2', 'cedula': '8-OTRO', 'rol': 'organizador'},
                     dict(jurado)]
        preparar(otros)
        antes = copy.deepcopy(posters.collection_participantes.docs)
        with app.test_client() as cliente:
            entrar(cliente, uid)
            post_reset(cliente, 'jurado_poster', '8-JUR', 'clave999')
        assert posters.collection_participantes.docs == antes


def test_r2_csrf_obligatorio_y_de_un_solo_uso():
    preparar([{'codigo_evento': 'EV1', 'cedula': '8-JUR', 'rol': 'jurado_poster',
               'passphrase': HASH_VIEJO},
              {'codigo_evento': 'EV1', 'cedula': '8-JUR2', 'rol': 'jurado_poster',
               'passphrase': HASH_VIEJO}])
    admin = usuario('u-admin', 'administrador')
    with app.test_client() as cliente:
        entrar(cliente, admin.id)
        with cliente.session_transaction() as sesion:
            sesion['csrf_token'] = 'tok'
        for cedula in ('8-JUR', '8-JUR2'):
            cliente.post('/tablero/posters/EV1/reset_contrasena', data={
                'csrf_token': 'tok', 'rol': 'jurado_poster', 'cedula': cedula,
                'nueva_passphrase': 'clave999',
                'nueva_passphrase_confirmacion': 'clave999'})
    primero = posters.collection_participantes.find_one({'cedula': '8-JUR'})
    segundo = posters.collection_participantes.find_one({'cedula': '8-JUR2'})
    assert primero['passphrase'] != HASH_VIEJO
    assert segundo['passphrase'] == HASH_VIEJO


def test_r3_multiposter_y_login_con_hash_nuevo():
    docs = [{'codigo_evento': 'EV1', 'cedula': '8-PAR', 'nanoid': f'n{i}',
             'numero_poster': i, 'passphrase': HASH_VIEJO} for i in (1, 2, 3)]
    preparar([], docs)
    admin = usuario('u-admin', 'administrador')
    with app.test_client() as cliente:
        entrar(cliente, admin.id)
        post_reset(cliente, 'presentador_poster', '8-PAR', 'clave999')
    registros = [d for d in posters.collection_posters.docs if d['cedula'] == '8-PAR']
    assert len(registros) == 3
    assert all(check_password_hash(d['passphrase'], 'clave999') for d in registros)
    with app.test_client() as cliente:
        with cliente.session_transaction() as sesion:
            sesion['csrf_token'] = 'ct'
        respuesta = cliente.post('/concurso_login/EV1', data={
            'csrf_token': 'ct', 'cedula': '8-PAR', 'passphrase': 'clave999'})
        with cliente.session_transaction() as sesion:
            assert 'poster_user' in sesion
    assert respuesta.status_code == 302


@pytest.mark.parametrize('rol,cedula,clave,confirmacion', [
    ('administrador', '8-JUR', 'clave999', 'clave999'),
    ('jurado_poster', '9-999-9999', 'clave999', 'clave999'),
    ('jurado_poster', '8-JUR', 'abc', 'abc'),
    ('jurado_poster', '8-JUR', 'clave999', 'otra999'),
])
def test_r4_entradas_invalidas_no_mutan(rol, cedula, clave, confirmacion):
    preparar([{'codigo_evento': 'EV1', 'cedula': '8-JUR', 'rol': 'jurado_poster',
               'passphrase': HASH_VIEJO}],
             [{'codigo_evento': 'EV1', 'cedula': '8-PAR', 'passphrase': HASH_VIEJO}])
    antes_part = copy.deepcopy(posters.collection_participantes.docs)
    antes_post = copy.deepcopy(posters.collection_posters.docs)
    admin = usuario('u-admin', 'administrador')
    with app.test_client() as cliente:
        entrar(cliente, admin.id)
        post_reset(cliente, rol, cedula, clave, confirmacion)
    assert posters.collection_participantes.docs == antes_part
    assert posters.collection_posters.docs == antes_post


def test_r5_editar_poster_admin_conserva_cambios_con_clave_corta():
    preparar([], [{'codigo_evento': 'EV1', 'cedula': '8-PAR', 'nanoid': 'n1',
                   'numero_poster': 1, 'passphrase': HASH_VIEJO,
                   'nombres': 'Ana', 'apellidos': 'Paz',
                   'titulo_poster': 'Viejo', 'archivo_poster': None,
                   'institucion': '', 'email': 'a@a.com', 'telefono': ''}])
    admin = usuario('u-admin', 'administrador')
    with app.test_client() as cliente:
        entrar(cliente, admin.id)
        respuesta = cliente.post('/tablero/editar_poster_admin/EV1/n1', data={
            'nombres': 'Bea', 'apellidos': 'Paz', 'titulo_poster': 'Nuevo',
            'nueva_passphrase': 'abc',
        }, content_type='multipart/form-data')
    assert respuesta.status_code == 302
    poster = posters.collection_posters.find_one({'nanoid': 'n1'})
    assert poster['titulo_poster'] == 'Nuevo'
    assert poster['nombres'] == 'Bea'
    assert poster['passphrase'] == HASH_VIEJO
