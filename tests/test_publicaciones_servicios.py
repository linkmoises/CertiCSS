"""Tests de los helpers del sistema de publicación (C1: T1+T2).

Sin Mongo real: se inyecta una colección falsa en el módulo de servicios.
"""

import os
import sys
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest
from bson import ObjectId

from app.publicaciones import services as pub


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


class FakeDB:
    def __init__(self):
        self.colecciones = {}

    def __getitem__(self, nombre):
        if nombre not in self.colecciones:
            self.colecciones[nombre] = FakeCollection()
        return self.colecciones[nombre]


@pytest.fixture(autouse=True)
def _limpiar_globales():
    pub.paginas = FakeCollection()
    pub.posts = FakeCollection()
    pub.categorias = FakeCollection()
    pub.convocatorias = FakeCollection()
    yield
    pub.paginas = pub.posts = pub.categorias = pub.convocatorias = None


def _insertar_pagina(**kwargs):
    doc = {
        'titulo': kwargs.get('titulo', 'Pagina'),
        'slug': kwargs.get('slug', 'pagina'),
        'estado': kwargs.get('estado', 'publicada'),
        'padre_tipo': kwargs.get('padre_tipo', ''),
        'padre_id': kwargs.get('padre_id', ''),
        'padre_seccion': kwargs.get('padre_seccion', ''),
        'padre_clave': kwargs.get('padre_clave', ''),
        'orden': kwargs.get('orden', 0),
        'contenido': kwargs.get('contenido', ''),
    }
    if '_id' in kwargs:
        doc['_id'] = kwargs['_id']
    if 'mostrar_menu' in kwargs:
        doc['mostrar_menu'] = kwargs['mostrar_menu']
    if 'mostrar_pie' in kwargs:
        doc['mostrar_pie'] = kwargs['mostrar_pie']
    resultado = pub.paginas.insert_one(doc)
    doc['_id'] = resultado.inserted_id
    return doc


# --- slugificar ---

def test_slugificar_quita_tildes_y_enie():
    assert pub.slugificar('Convocatoria Año Nuevo 2026!') == 'convocatoria-ano-nuevo-2026'
    assert pub.slugificar('Niño José') == 'nino-jose'


def test_slugificar_espacios_guiones_bajos_y_simbolos():
    assert pub.slugificar('  Hola__mundo  cruel-- ') == 'hola-mundo-cruel'
    assert pub.slugificar('¡Atención: mañana!') == 'atencion-manana'


def test_slugificar_vacio():
    assert pub.slugificar('') == ''
    assert pub.slugificar('   ') == ''
    assert pub.slugificar(None) == ''


# --- padre_clave ---

def test_padre_clave_modos():
    assert pub.padre_clave('pagina', 'abc123') == 'pagina:abc123'
    assert pub.padre_clave('seccion', padre_seccion='docencia') == 'seccion:docencia'
    assert pub.padre_clave('', padre_id='abc', padre_seccion='docencia') == ''
    assert pub.padre_clave('otro') == ''


# --- validar_slug_pagina ---

def test_validar_slug_reservado_en_raiz():
    with pytest.raises(ValueError):
        pub.validar_slug_pagina('docencia', '')
    with pytest.raises(ValueError):
        pub.validar_slug_pagina('tablero', '')
    with pytest.raises(ValueError):
        pub.validar_slug_pagina('nosotros', '')


def test_validar_slug_reservado_valido_bajo_padre():
    pub.validar_slug_pagina('docencia', 'seccion:investigacion')
    pub.validar_slug_pagina('tablero', 'pagina:abc123')


def test_validar_slug_invalido_y_vacio():
    with pytest.raises(ValueError):
        pub.validar_slug_pagina('', '')
    with pytest.raises(ValueError):
        pub.validar_slug_pagina('Hola Mundo', '')
    with pytest.raises(ValueError):
        pub.validar_slug_pagina('-empieza-guion', '')
    with pytest.raises(ValueError):
        pub.validar_slug_pagina('doble--guion', 'seccion:docencia')
    pub.validar_slug_pagina('slug-valido-123', '')


def test_slugs_reservados_contiene_rutas_existentes():
    esperados = {
        'p', 'static', 'tablero', 'catalogo', 'nosotros', 'docencia',
        'investigacion', 'api', 'iniciar_sesion', 'salir', 'registrar',
        'inscripcion', 'votacion', 'nube', 'eventos', 'certificado',
        'constancia', 'repositorio', 'encuesta', 'buscar_certificados',
        'validar_certificado', 'descargar_archivo', 'get-otp', 'carrusel',
        'temporizador', 'randomizer', 'musica-ambiental', 'logs',
        'descargar_log', 'mockups', 'politica-privacidad',
        'coordinadores-docentes', 'reservas', 'resumen', 'evento',
        'preregistro', 'registrar_participante', 'cierre', 'live',
        'bases-de-datos', 'concurso', 'certificado-externo',
    }
    assert esperados <= pub.SLUGS_RESERVADOS_RAIZ


# --- resolver_pagina_publica / cadena / url ---

def test_resolver_pagina_raiz():
    raiz = _insertar_pagina(slug='historia', titulo='Historia')
    encontrado = pub.resolver_pagina_publica(['historia'])
    assert encontrado is not None
    assert str(encontrado['_id']) == str(raiz['_id'])


def test_resolver_hija_bajo_pagina():
    padre = _insertar_pagina(slug='docencia-tema', titulo='Tema', _id=ObjectId())
    _insertar_pagina(slug='hija', titulo='Hija', padre_tipo='pagina',
                     padre_id=str(padre['_id']), padre_clave=f"pagina:{padre['_id']}")
    encontrado = pub.resolver_pagina_publica(['docencia-tema', 'hija'])
    assert encontrado is not None
    assert encontrado['slug'] == 'hija'


def test_resolver_hija_bajo_seccion_virtual():
    _insertar_pagina(slug='convocatoria-2026', titulo='Convocatoria', padre_tipo='seccion',
                     padre_seccion='docencia', padre_clave='seccion:docencia')
    encontrado = pub.resolver_pagina_publica(['docencia', 'convocatoria-2026'])
    assert encontrado is not None
    assert encontrado['slug'] == 'convocatoria-2026'


def test_resolver_borrador_devuelve_none():
    _insertar_pagina(slug='borrador', estado='borrador')
    assert pub.resolver_pagina_publica(['borrador']) is None


def test_resolver_segmento_inexistente_devuelve_none():
    _insertar_pagina(slug='existe')
    assert pub.resolver_pagina_publica(['no-existe']) is None
    assert pub.resolver_pagina_publica(['existe', 'hija-fantasma']) is None
    assert pub.resolver_pagina_publica([]) is None
    assert pub.resolver_pagina_publica(['docencia']) is None


def test_cadena_ancestros_y_url_bajo_seccion():
    hija = _insertar_pagina(slug='hija-doc', titulo='Hija', padre_tipo='seccion',
                            padre_seccion='docencia', padre_clave='seccion:docencia')
    cadena = pub.cadena_ancestros(hija)
    assert cadena[0].get('es_seccion_virtual') is True
    assert cadena[0]['slug'] == 'docencia'
    assert cadena[0]['titulo'] == 'Docencia'
    assert pub.construir_url_pagina(hija) == '/docencia/hija-doc'


def test_cadena_ancestros_investigacion_con_tilde():
    hija = _insertar_pagina(slug='normativa', titulo='Normativa',
                            padre_tipo='seccion', padre_seccion='investigacion',
                            padre_clave='seccion:investigacion')
    cadena = pub.cadena_ancestros(hija)
    assert cadena[0]['slug'] == 'investigacion'
    assert cadena[0]['titulo'] == 'Investigación'


def test_construir_url_raiz_y_anidada():
    raiz = _insertar_pagina(slug='padre', titulo='Padre')
    hija = _insertar_pagina(slug='hija', titulo='Hija', padre_tipo='pagina',
                            padre_id=str(raiz['_id']), padre_clave=f"pagina:{raiz['_id']}")
    nieta = _insertar_pagina(slug='nieta', titulo='Nieta', padre_tipo='pagina',
                             padre_id=str(hija['_id']), padre_clave=f"pagina:{hija['_id']}")
    assert pub.construir_url_pagina(raiz) == '/padre'
    assert pub.construir_url_pagina(hija) == '/padre/hija'
    assert pub.construir_url_pagina(nieta) == '/padre/hija/nieta'


# --- estado_convocatoria ---

def _conv(**kwargs):
    conv = {'estado': 'publicada', 'fecha_apertura': date(2026, 1, 10), 'fecha_cierre': date(2026, 1, 20)}
    conv.update(kwargs)
    return conv


def test_estado_convocatoria_bordes():
    assert pub.estado_convocatoria(_conv(), hoy=date(2026, 1, 9)) == 'Por abrir'
    assert pub.estado_convocatoria(_conv(), hoy=date(2026, 1, 10)) == 'Vigente'
    assert pub.estado_convocatoria(_conv(), hoy=date(2026, 1, 15)) == 'Vigente'
    assert pub.estado_convocatoria(_conv(), hoy=date(2026, 1, 20)) == 'Vigente'
    assert pub.estado_convocatoria(_conv(), hoy=date(2026, 1, 21)) == 'Cerrada'


def test_estado_convocatoria_archivado_tras_fecha_examen():
    conv = _conv(fecha_examen=date(2026, 1, 15))
    # Hasta el día del examen sigue activa; al día siguiente se archiva.
    assert pub.estado_convocatoria(conv, hoy=date(2026, 1, 15)) == 'Vigente'
    assert pub.estado_convocatoria(conv, hoy=date(2026, 1, 16)) == 'Archivado'
    # Con examen futuro, haber cerrado la recepción no la archiva.
    conv_futuro = _conv(fecha_examen=date(2026, 2, 10))
    assert pub.estado_convocatoria(conv_futuro, hoy=date(2026, 1, 25)) == 'Vigente'
    # Solo examen y fecha pasada: Archivado (ya no Cerrada).
    assert pub.estado_convocatoria(
        {'estado': 'publicada', 'fecha_examen': date(2026, 1, 10)},
        hoy=date(2026, 1, 11)) == 'Archivado'


def test_estado_convocatoria_borrador_nunca_publica():
    assert pub.estado_convocatoria(_conv(estado='borrador'), hoy=date(2026, 1, 15)) == 'Borrador'


def test_estado_convocatoria_acepta_str_y_datetime():
    conv = {'estado': 'publicada', 'fecha_apertura': '2026-01-10', 'fecha_cierre': datetime(2026, 1, 20, 23, 59)}
    assert pub.estado_convocatoria(conv, hoy=date(2026, 1, 20)) == 'Vigente'
    assert pub.estado_convocatoria(conv, hoy=datetime(2026, 1, 21, 0, 1)) == 'Cerrada'


# --- es_post_publico ---

def test_es_post_publico_estados():
    ahora = datetime(2026, 6, 1, 12, 0, 0)
    assert pub.es_post_publico({'estado': 'publicado'}, ahora=ahora) is True
    assert pub.es_post_publico({'estado': 'borrador'}, ahora=ahora) is False
    assert pub.es_post_publico(
        {'estado': 'programado', 'fecha_programada': ahora - timedelta(hours=1)}, ahora=ahora) is True
    assert pub.es_post_publico(
        {'estado': 'programado', 'fecha_programada': ahora + timedelta(hours=1)}, ahora=ahora) is False
    assert pub.es_post_publico({'estado': 'programado', 'fecha_programada': None}, ahora=ahora) is False


# --- ahora_panama ---

def test_ahora_panama_es_naive():
    ahora = pub.ahora_panama()
    assert isinstance(ahora, datetime)
    assert ahora.tzinfo is None


# --- generar_ics ---

def test_generar_ics_contenido_minimo():
    conv = {
        'titulo': 'Convocatoria de prueba, con coma',
        'slug': 'convocatoria-prueba',
        'resumen': 'Resumen de la convocatoria.',
        'fecha_apertura': date(2026, 2, 1),
        'fecha_cierre': date(2026, 2, 15),
        'fecha_examen': date(2026, 3, 1),
    }
    ics = pub.generar_ics(conv, 'https://certicss.example/docencia/convocatorias/convocatoria-prueba')
    assert 'BEGIN:VCALENDAR' in ics
    assert 'BEGIN:VEVENT' in ics
    assert 'END:VEVENT' in ics
    assert 'UID:convocatoria-prueba@certicss' in ics
    assert 'DTSTART;VALUE=DATE:20260215' in ics
    assert 'DTEND;VALUE=DATE:20260216' in ics
    assert 'TRIGGER:-P1D' in ics
    assert 'BEGIN:VALARM' in ics
    assert '\r\n' in ics
    assert '2026-02-01' in ics or '20260201' in ics
    assert 'https://certicss.example/docencia/convocatorias/convocatoria-prueba' in ics


def test_generar_ics_acepta_fechas_str():
    conv = {'titulo': 'X', 'slug': 'x', 'resumen': '', 'fecha_cierre': '2026-12-31'}
    ics = pub.generar_ics(conv, 'https://e/x')
    assert 'DTSTART;VALUE=DATE:20261231' in ics
    assert 'DTEND;VALUE=DATE:20270101' in ics


# --- init_publicaciones_services: colecciones e indices ---

def test_init_crea_colecciones_e_indices():
    db = FakeDB()
    pub.init_publicaciones_services(db)
    for nombre in ('paginas', 'posts', 'categorias', 'convocatorias'):
        assert nombre in db.colecciones
    assert pub.paginas is db.colecciones['paginas']
    assert pub.convocatorias is db.colecciones['convocatorias']

    idx_paginas = db.colecciones['paginas'].indices
    assert any(
        claves == [('padre_clave', 1), ('slug', 1)] and kwargs.get('unique')
        for claves, kwargs in idx_paginas
    )
    assert any(claves == [('slug', 1)] and kwargs.get('unique')
               for claves, kwargs in db.colecciones['posts'].indices)
    assert any(claves == [('slug', 1)] and kwargs.get('unique')
               for claves, kwargs in db.colecciones['categorias'].indices)
    assert any(claves == [('slug', 1)] and kwargs.get('unique')
               for claves, kwargs in db.colecciones['convocatorias'].indices)
    assert any(claves == [('fecha_cierre', 1)] and not kwargs.get('unique')
               for claves, kwargs in db.colecciones['convocatorias'].indices)


def test_secciones_virtuales():
    assert pub.SECCIONES_VIRTUALES == ('docencia', 'investigacion')


# --- tarjetas de seccion ---

def test_tarjetas_investigacion_normativa_solo_si_publicada():
    assert pub.tarjetas_investigacion() == {'normativa_url': None}
    _insertar_pagina(slug='normativa', titulo='Normativa', estado='borrador',
                     padre_tipo='seccion', padre_seccion='investigacion',
                     padre_clave='seccion:investigacion')
    assert pub.tarjetas_investigacion()['normativa_url'] is None
    _insertar_pagina(slug='normativa', titulo='Normativa', estado='publicada',
                     padre_tipo='seccion', padre_seccion='investigacion',
                     padre_clave='seccion:investigacion')
    assert pub.tarjetas_investigacion() == {
        'normativa_url': '/investigacion/normativa'}


def test_tarjetas_investigacion_ignora_la_de_docencia():
    _insertar_pagina(slug='normativa', titulo='Normativa', estado='publicada',
                     padre_tipo='seccion', padre_seccion='docencia',
                     padre_clave='seccion:docencia')
    assert pub.tarjetas_investigacion() == {'normativa_url': None}


def test_prensa_es_slug_reservado_en_raiz():
    with pytest.raises(ValueError):
        pub.validar_slug_pagina('prensa', '')


def test_contacto_es_slug_reservado_en_raiz():
    with pytest.raises(ValueError):
        pub.validar_slug_pagina('contacto', '')


def test_extracto_post_usa_resumen_o_contenido_y_limita_a_150():
    largo = 'a' * 200
    assert pub.extracto_post({'resumen': largo, 'contenido': ''}) == 'a' * 149 + '…'
    assert len(pub.extracto_post({'resumen': largo, 'contenido': ''})) == 150
    assert pub.extracto_post({'resumen': 'Corto', 'contenido': '<p>Otro</p>'}) == 'Corto'
    assert pub.extracto_post(
        {'resumen': '  ', 'contenido': '<p>Hola <strong>mundo</strong></p>'}) == 'Hola mundo'
    assert pub.extracto_post({}) == ''


# --- menu publico del navbar ---

def test_menu_publico_por_seccion_orden_y_visibilidad():
    _insertar_pagina(slug='guia', titulo='Guía', orden=2,
                     padre_tipo='seccion', padre_seccion='docencia',
                     padre_clave='seccion:docencia')
    _insertar_pagina(slug='normativa', titulo='Normativa', orden=1,
                     padre_tipo='seccion', padre_seccion='docencia',
                     padre_clave='seccion:docencia')
    _insertar_pagina(slug='borrador', titulo='Borrador', estado='borrador',
                     padre_tipo='seccion', padre_seccion='docencia',
                     padre_clave='seccion:docencia')
    _insertar_pagina(slug='oculta', titulo='Oculta', mostrar_menu=False,
                     padre_tipo='seccion', padre_seccion='docencia',
                     padre_clave='seccion:docencia')
    _insertar_pagina(slug='linea', titulo='Línea',
                     padre_tipo='seccion', padre_seccion='investigacion',
                     padre_clave='seccion:investigacion')
    _insertar_pagina(slug='raiz-menu', titulo='Raíz menú')
    _insertar_pagina(slug='raiz-oculta', titulo='Raíz oculta', mostrar_menu=False)

    menu = pub.menu_publico()
    docencia = menu['secciones']['docencia']
    assert [i['titulo'] for i in docencia] == ['Normativa', 'Guía']
    assert docencia[0]['url'] == '/docencia/normativa'
    assert [i['titulo'] for i in menu['secciones']['investigacion']] == ['Línea']
    assert [i['titulo'] for i in menu['raiz']] == ['Raíz menú']


def test_menu_publico_anida_hijas_y_oculta_subarbol_no_visible():
    padre = _insertar_pagina(slug='padre', titulo='Padre', orden=1)
    _insertar_pagina(slug='hija', titulo='Hija', padre_tipo='pagina',
                     padre_id=str(padre['_id']), padre_clave=f"pagina:{padre['_id']}")
    oculto = _insertar_pagina(slug='oculto', titulo='Oculto', mostrar_menu=False)
    _insertar_pagina(slug='nieta-oculta', titulo='Nieta oculta', padre_tipo='pagina',
                     padre_id=str(oculto['_id']), padre_clave=f"pagina:{oculto['_id']}")

    menu = pub.menu_publico()
    assert [i['titulo'] for i in menu['raiz']] == ['Padre']
    assert menu['raiz'][0]['hijos'][0]['titulo'] == 'Hija'
    assert menu['raiz'][0]['hijos'][0]['url'] == '/padre/hija'


def test_menu_publico_pie_plano_con_su_propia_marca():
    raiz = _insertar_pagina(slug='raiz-pie', titulo='Raíz pie', orden=2)
    _insertar_pagina(slug='hija-pie', titulo='Hija pie', padre_tipo='pagina',
                     padre_id=str(raiz['_id']), padre_clave=f"pagina:{raiz['_id']}")
    _insertar_pagina(slug='doc-pie', titulo='Docencia pie', orden=1,
                     padre_tipo='seccion', padre_seccion='docencia',
                     padre_clave='seccion:docencia')
    _insertar_pagina(slug='inves-pie', titulo='Investigación pie',
                     padre_tipo='seccion', padre_seccion='investigacion',
                     padre_clave='seccion:investigacion')
    _insertar_pagina(slug='no-pie', titulo='No pie', mostrar_pie=False)
    _insertar_pagina(slug='borrador-pie', titulo='Borrador pie', estado='borrador')
    _insertar_pagina(slug='oculto-padre', titulo='Oculto padre', mostrar_pie=False)
    _insertar_pagina(slug='hija-oculta', titulo='Hija oculta', padre_tipo='pagina',
                     padre_id=str(_buscar_id_por_slug('oculto-padre')),
                     padre_clave=f"pagina:{_buscar_id_por_slug('oculto-padre')}")

    menu = pub.menu_publico()
    pie = menu['pie']
    assert [i['titulo'] for i in pie] == [
        'Raíz pie', 'Hija pie', 'Docencia pie', 'Investigación pie']
    assert pie[0]['url'] == '/raiz-pie'
    assert pie[1]['url'] == '/raiz-pie/hija-pie'
    # Las marcas de menú y pie son independientes.
    assert any(i['titulo'] == 'No pie' for i in menu['raiz'])
    assert all(i['titulo'] != 'No pie' for i in pie)


def _buscar_id_por_slug(slug):
    for doc in pub.paginas.find({}):
        if doc.get('slug') == slug:
            return str(doc['_id'])
    raise AssertionError(f'No se encontró la página {slug}')
