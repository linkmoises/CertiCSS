"""Tests de las rutas publicas de publicaciones (C5: T5+T10).

Sin Mongo real: colecciones falsas inyectadas en servicios y app Flask
minima con el blueprint registrado. El chrome publico (navbar/hero/footer)
se sustituye por stubs vacios via ChoiceLoader porque los parciales reales
referencian endpoints de toda la app principal.
"""

import calendar as _calendario
import json
import os
import re
import sys
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest
from bson import ObjectId
from flask import Flask
from jinja2 import ChoiceLoader, DictLoader, FileSystemLoader

from app.publicaciones import publicaciones_bp
from app.publicaciones import services as pub_services
from app.rich_text import sanitizar_html


# --- Coleccion falsa (misma forma que test_publicaciones_servicios) ---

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


def _crear_app():
    raiz = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    app = Flask(__name__, template_folder=os.path.join(raiz, 'templates'),
                static_folder=os.path.join(raiz, 'static'))
    app.secret_key = 'secreto-pruebas'
    app.testing = True
    app.config['BASE_URL'] = 'http://test'
    app.jinja_env.filters['rich_text'] = sanitizar_html

    stubs = DictLoader({
        '_navbar_publico.html': '<!-- stub navbar -->',
        '_hero_fondo.html': '<!-- stub hero fondo -->',
        '_hero_curva_patria.html': '<!-- stub hero curva -->',
        '_footer_oscuro.html': '<!-- stub footer -->',
    })
    app.jinja_loader = ChoiceLoader([stubs, FileSystemLoader(os.path.join(raiz, 'templates'))])

    @app.context_processor
    def inyectar_contexto():
        return {'mes_de_la_patria': False, 'version': 'test',
                'BASE_URL': 'http://test', 'UMAMI_URL': ''}

    @app.route('/')
    def home():
        return 'inicio'

    app.register_blueprint(publicaciones_bp)
    return app


@pytest.fixture()
def cliente():
    pub_services.paginas = FakeCollection()
    pub_services.posts = FakeCollection()
    pub_services.categorias = FakeCollection()
    pub_services.convocatorias = FakeCollection()
    app = _crear_app()
    with app.test_client() as client:
        yield client
    pub_services.paginas = pub_services.posts = None
    pub_services.categorias = pub_services.convocatorias = None


def _texto(respuesta):
    return respuesta.get_data(as_text=True)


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
    resultado = pub_services.paginas.insert_one(doc)
    doc['_id'] = resultado.inserted_id
    return doc


def _insertar_categoria(**kwargs):
    doc = {
        'nombre': kwargs.get('nombre', 'Categoria'),
        'slug': kwargs.get('slug', 'categoria'),
    }
    resultado = pub_services.categorias.insert_one(doc)
    doc['_id'] = resultado.inserted_id
    return doc


def _insertar_post(**kwargs):
    doc = {
        'titulo': kwargs.get('titulo', 'Post'),
        'slug': kwargs.get('slug', 'post'),
        'resumen': kwargs.get('resumen', ''),
        'contenido': kwargs.get('contenido', ''),
        'estado': kwargs.get('estado', 'publicado'),
        'categoria_ids': kwargs.get('categoria_ids', []),
        'imagen_destacada': kwargs.get('imagen_destacada'),
        'fecha_programada': kwargs.get('fecha_programada'),
    }
    resultado = pub_services.posts.insert_one(doc)
    doc['_id'] = resultado.inserted_id
    return doc


def _insertar_convocatoria(**kwargs):
    hoy = pub_services.ahora_panama().date()
    doc = {
        'titulo': kwargs.get('titulo', 'Convocatoria'),
        'slug': kwargs.get('slug', 'convocatoria'),
        'resumen': kwargs.get('resumen', ''),
        'contenido': kwargs.get('contenido', ''),
        'estado': kwargs.get('estado', 'publicada'),
        'fecha_apertura': kwargs.get('fecha_apertura', hoy - timedelta(days=5)),
        'fecha_cierre': kwargs.get('fecha_cierre', hoy + timedelta(days=10)),
        'fecha_examen': kwargs.get('fecha_examen'),
        'imagen_destacada': kwargs.get('imagen_destacada'),
        'documentos': kwargs.get('documentos', []),
    }
    resultado = pub_services.convocatorias.insert_one(doc)
    doc['_id'] = resultado.inserted_id
    return doc


MESES_ES = ['Enero', 'Febrero', 'Marzo', 'Abril', 'Mayo', 'Junio',
            'Julio', 'Agosto', 'Septiembre', 'Octubre', 'Noviembre', 'Diciembre']


def _sumar_meses(base, desplazamiento):
    total = base.year * 12 + (base.month - 1) + desplazamiento
    anio, mes = divmod(total, 12)
    dia = min(base.day, _calendario.monthrange(anio, mes + 1)[1])
    return date(anio, mes + 1, dia)


# --- Paginas publicas ---

def test_pagina_raiz_publicada_200(cliente):
    _insertar_pagina(slug='historia', titulo='Historia DENADOI',
                     contenido='<p>Contenido de la historia</p>')
    respuesta = cliente.get('/historia')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert 'Historia DENADOI' in cuerpo
    assert 'Contenido de la historia' in cuerpo


def test_pagina_hija_bajo_pagina_200(cliente):
    padre = _insertar_pagina(slug='tema', titulo='Tema padre')
    _insertar_pagina(slug='hija-tema', titulo='Pagina hija del tema',
                     contenido='<p>Contenido hijo</p>', padre_tipo='pagina',
                     padre_id=str(padre['_id']), padre_clave=f"pagina:{padre['_id']}")
    respuesta = cliente.get('/tema/hija-tema')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert 'Pagina hija del tema' in cuerpo
    assert 'Contenido hijo' in cuerpo


def test_pagina_hija_bajo_docencia_200(cliente):
    _insertar_pagina(slug='programa-doc', titulo='Programa de docencia',
                     contenido='<p>Contenido programa</p>', padre_tipo='seccion',
                     padre_seccion='docencia', padre_clave='seccion:docencia')
    respuesta = cliente.get('/docencia/programa-doc')
    assert respuesta.status_code == 200
    assert 'Programa de docencia' in _texto(respuesta)


def test_pagina_hija_bajo_investigacion_200(cliente):
    _insertar_pagina(slug='linea-investigacion', titulo='Linea de investigacion',
                     padre_tipo='seccion', padre_seccion='investigacion',
                     padre_clave='seccion:investigacion')
    respuesta = cliente.get('/investigacion/linea-investigacion')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert 'Linea de investigacion' in cuerpo
    # El breadcrumb de la sección virtual lleva tilde.
    assert '>Investigación</a>' in cuerpo
    assert '>Investigacion</a>' not in cuerpo


def test_pagina_borrador_404_e_inexistente_404(cliente):
    _insertar_pagina(slug='pagina-borrador', estado='borrador')
    assert cliente.get('/pagina-borrador').status_code == 404
    assert cliente.get('/no-existe-xyz').status_code == 404
    # Sin la ruta estatica de app.py, /docencia exacto no es pagina del editor.
    assert cliente.get('/docencia').status_code == 404


def test_convocatorias_listado_gana_a_pagina_hija(cliente):
    # Precedencia estatica: /docencia/convocatorias es el listado, no la pagina.
    _insertar_pagina(slug='convocatorias', titulo='PAGINA QUE NO DEBE SALIR',
                     padre_tipo='seccion', padre_seccion='docencia',
                     padre_clave='seccion:docencia')
    _insertar_convocatoria(slug='conv-listado', titulo='Convocatoria del listado')
    respuesta = cliente.get('/docencia/convocatorias')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert 'Convocatoria del listado' in cuerpo
    assert 'PAGINA QUE NO DEBE SALIR' not in cuerpo


# --- Posts publicos ---

def test_post_publicado_200_con_categoria(cliente):
    categoria = _insertar_categoria(nombre='Docencia salud', slug='docencia-salud')
    _insertar_post(slug='hola-mundo', titulo='Hola mundo', resumen='Resumen hola',
                   contenido='<p>Cuerpo hola mundo</p>',
                   categoria_ids=[str(categoria['_id'])])
    respuesta = cliente.get('/prensa/hola-mundo')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert 'Hola mundo' in cuerpo
    assert 'Resumen hola' in cuerpo
    assert 'Cuerpo hola mundo' in cuerpo
    assert '/prensa/docencia-salud' in cuerpo


def test_post_eyebrow_categoria_y_titulo_en_el_cuerpo(cliente):
    categoria = _insertar_categoria(nombre='Docencia salud', slug='docencia-salud')
    _insertar_post(slug='con-eyebrow', titulo='Titulo visible',
                   contenido='<p>Cuerpo visible</p>',
                   categoria_ids=[str(categoria['_id'])])
    respuesta = cliente.get('/prensa/con-eyebrow')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    # El eyebrow es la categoría como enlace al archivo, y va con el
    # título dentro del cuerpo, antes del contenido. (Los indices se buscan
    # en el cuerpo: el titulo tambien aparece en los metadatos del <head>.)
    en_cuerpo = cuerpo.split('</head>', 1)[1]
    pos_eyebrow = en_cuerpo.index('/prensa/docencia-salud')
    pos_titulo = en_cuerpo.index('<h1')
    pos_cuerpo = en_cuerpo.index('Cuerpo visible')
    assert pos_eyebrow < pos_titulo < pos_cuerpo
    assert 'eyebrow-institucional' in en_cuerpo[pos_titulo - 500:pos_titulo]
    # El hero ya no contiene el título ni el eyebrow.
    hero = cuerpo[cuerpo.index('<!--====== HERO ======-->'):cuerpo.index('<!--====== CONTENIDO ======-->')]
    assert '<h1' not in hero
    assert 'eyebrow-institucional' not in hero


def test_post_legado_con_saltos_planos_se_muestra_como_parrafos(cliente):
    _insertar_post(slug='legado-saltos', titulo='Legado',
                   contenido='Texto uno.\n\nTexto dos.')
    respuesta = cliente.get('/prensa/legado-saltos')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    # El contenido legado sin etiquetas se normaliza al mostrarlo.
    assert '<p>Texto uno.</p>' in cuerpo
    assert '<p>Texto dos.</p>' in cuerpo
    assert 'whitespace-pre-wrap' not in cuerpo


def test_convocatoria_solo_examen_en_listado_y_detalle(cliente):
    hoy = pub_services.ahora_panama().date()
    examen = hoy + timedelta(days=30)
    _insertar_convocatoria(
        slug='examen-general', titulo='Examen de conocimientos generales',
        estado='publicada', fecha_apertura=None, fecha_cierre=None,
        fecha_examen=examen)
    listado = _texto(cliente.get('/docencia/convocatorias'))
    assert 'Examen de conocimientos generales' in listado
    assert 'Sin fecha de cierre' not in listado

    detalle = cliente.get('/docencia/convocatorias/examen-general')
    assert detalle.status_code == 200
    cuerpo = _texto(detalle)
    assert 'Examen de conocimientos generales' in cuerpo
    assert str(examen) in cuerpo
    assert 'Vigente' in cuerpo


def test_convocatoria_documentos_como_tarjetas(cliente):
    _insertar_convocatoria(
        slug='con-docs', titulo='Con documentos', estado='publicada',
        documentos=[
            {'url': 'https://example.com/bases.pdf', 'nombre': 'Bases del examen',
             'descripcion': 'Requisitos y fechas del proceso'},
            'https://example.com/aviso.pdf',
        ])
    respuesta = cliente.get('/docencia/convocatorias/con-docs')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert 'doc-tarjeta' in cuerpo
    assert 'Bases del examen' in cuerpo
    assert 'Requisitos y fechas del proceso' in cuerpo
    assert 'https://example.com/aviso.pdf' in cuerpo


def test_post_tarjeta_documento_refleja_metadatos_actuales(cliente):
    from test_publicaciones_posts import FakeCollection
    pub_services.multimedia = FakeCollection()
    destino = '/static/uploads/documentos/bases.pdf'
    pub_services.multimedia.insert_one({
        'url': destino, 'nombre': 'Título actualizado',
        'descripcion': 'Descripción actualizada'})
    _insertar_post(
        slug='con-tarjeta', titulo='Con tarjeta',
        contenido=(f'<p>Texto</p><a class="doc-tarjeta" href="{destino}" '
                   'target="_blank" rel="noopener noreferrer">'
                   '<span class="doc-tarjeta-titulo">Título viejo</span></a>'))
    respuesta = cliente.get('/prensa/con-tarjeta')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert 'Título actualizado' in cuerpo
    assert 'Descripción actualizada' in cuerpo
    assert 'Título viejo' not in cuerpo


def test_tarjeta_post_muestra_imagen_destacada_16_9(cliente):
    categoria = _insertar_categoria(nombre='Salud', slug='salud')
    _insertar_post(slug='con-foto', titulo='Con foto', resumen='Resumen',
                   contenido='<p>x</p>',
                   imagen_destacada='/static/uploads/imagenes/foto.jpg',
                   categoria_ids=[str(categoria['_id'])])
    respuesta = cliente.get('/prensa/salud')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert '/static/uploads/imagenes/foto.jpg' in cuerpo
    assert 'aspect-video' in cuerpo


def test_tarjeta_convocatoria_imagen_y_calendario_examen(cliente):
    hoy = pub_services.ahora_panama().date()
    examen = hoy + timedelta(days=60)
    _insertar_convocatoria(
        slug='conv-foto', titulo='Convocatoria con foto', estado='publicada',
        imagen_destacada='/static/uploads/imagenes/conv.jpg',
        fecha_apertura=None, fecha_cierre=None,
        fecha_examen=examen)
    respuesta = cliente.get('/docencia/convocatorias')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert '/static/uploads/imagenes/conv.jpg' in cuerpo
    assert 'aspect-video' in cuerpo
    # Calendario de pared a la izquierda del título: año en la franja
    # superior de color, día grande y mes abreviado debajo.
    assert f'>{examen.year}<' in cuerpo
    assert f'>{examen.day}<' in cuerpo
    assert f'>{MESES_ES[examen.month - 1][:3].lower()}<' in cuerpo
    en_cuerpo = cuerpo.split('</head>', 1)[1]
    # El titulo como texto del encabezado (en el cuerpo tambien esta el
    # alt de la tarjeta, que va antes del calendario).
    pos_titulo = en_cuerpo.index('>Convocatoria con foto<')
    assert en_cuerpo.index(f'>{examen.year}<') < pos_titulo
    assert en_cuerpo.index(f'>{examen.day}<') < pos_titulo
    # La tarjeta solo muestra título y fecha de examen, sin línea de cierre.
    assert 'Cierre:' not in cuerpo


def test_tarjetas_sin_destacada_usan_afiche_generico(cliente):
    categoria = _insertar_categoria(nombre='Salud', slug='salud')
    _insertar_post(slug='sin-foto', titulo='Sin foto', contenido='<p>x</p>',
                   categoria_ids=[str(categoria['_id'])])
    _insertar_convocatoria(slug='conv-sin-foto', titulo='Conv sin foto',
                           estado='publicada')
    cuerpo_cat = _texto(cliente.get('/prensa/salud'))
    assert 'afiche-generico.jpg' in cuerpo_cat
    cuerpo_conv = _texto(cliente.get('/docencia/convocatorias'))
    assert 'afiche-generico.jpg' in cuerpo_conv


def test_convocatorias_ancho_completo_3_por_fila_y_badge_como_eventos(cliente):
    _insertar_convocatoria(slug='conv-ancha', titulo='Convocatoria ancha',
                           estado='publicada')
    respuesta = cliente.get('/docencia/convocatorias')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    listado = cuerpo[cuerpo.index('<!--====== LISTADO ======-->'):]
    # Mismo ancho que el resto de las páginas públicas (85rem, como
    # navbar/footer), con su padding general; sin aside que lo estreche.
    assert 'max-w-[85rem]' in listado
    assert 'max-w-[100rem]' not in listado
    assert 'w-full px-4' not in listado
    # Tres tarjetas horizontales en pantallas anchas.
    assert 'lg:grid-cols-3' in cuerpo
    assert 'xl:grid-cols-4' not in cuerpo
    # Badge de estado como el de los eventos en la landing: píldora
    # oscura sobre la esquina de la imagen.
    assert 'rounded-se-xl rounded-es-xl' in cuerpo
    assert 'bg-gray-800 text-white' in cuerpo
    assert '>Vigente</span>' in cuerpo


def test_pagina_aside_con_indice_y_arbol(cliente):
    historia = _insertar_pagina(
        slug='historia', titulo='Historia',
        contenido='<h2>Antecedentes</h2><p>Texto</p><h3>Detalle</h3><p>Más</p>')
    _insertar_pagina(slug='mision', titulo='Misión')
    _insertar_pagina(slug='sub-historia', titulo='Sub historia',
                     padre_tipo='pagina', padre_id=str(historia['_id']),
                     padre_clave=f"pagina:{historia['_id']}")
    respuesta = cliente.get('/historia')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    # Índice con anclas inyectadas en el contenido.
    assert 'En esta página' in cuerpo
    assert 'Antecedentes' in cuerpo and 'href="#' in cuerpo
    assert 'id="' in cuerpo
    # Árbol: hermana e hija enlazadas.
    assert 'Sigue leyendo' in cuerpo
    assert '/mision' in cuerpo
    assert '/historia/sub-historia' in cuerpo
    # Sticky como en las estáticas.
    assert 'lg:sticky' in cuerpo
    # Sin hermanas, hijas ni encabezados, el aside no se pinta.
    padre = _insertar_pagina(slug='padre-solo', titulo='Padre solo')
    _insertar_pagina(slug='hija-sola', titulo='Hija sola', contenido='<p>solo</p>',
                     padre_tipo='pagina', padre_id=str(padre['_id']),
                     padre_clave=f"pagina:{padre['_id']}")
    cuerpo_suelta = _texto(cliente.get('/padre-solo/hija-sola'))
    assert 'Sigue leyendo' not in cuerpo_suelta
    assert 'En esta página' not in cuerpo_suelta


def test_post_hero_breadcrumb_y_fecha(cliente):
    categoria = _insertar_categoria(nombre='Docencia salud', slug='docencia-salud')
    _insertar_post(slug='con-hero', titulo='Post hero',
                   contenido='<p>Cuerpo</p>',
                   fecha_programada=datetime(2026, 9, 25, 10, 30),
                   categoria_ids=[str(categoria['_id'])])
    respuesta = cliente.get('/prensa/con-hero')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    hero = cuerpo[cuerpo.index('<!--====== HERO ======-->'):cuerpo.index('<!--====== CONTENIDO ======-->')]
    # Fondo fijo denadoi-4a.jpg (sin el fondo rotativo general).
    assert 'denadoi-4a.jpg' in hero
    assert 'auditorio-cidelas-dark.jpg' not in hero
    # Breadcrumb en el hero, con tamaño destacado.
    assert 'Inicio' in hero
    assert '/prensa/docencia-salud' in hero
    assert 'Docencia salud' in hero
    assert 'text-base' in hero and 'font-semibold' in hero
    assert 'items-center' in hero
    # Hero ampliado verticalmente y menos espacio hasta el eyebrow/h1.
    assert 'min-h-56' in hero
    contenido = cuerpo[cuerpo.index('<!--====== CONTENIDO ======-->'):]
    assert 'lg:pt-8' in contenido
    # La fecha va debajo del título, en el cuerpo (fuera del hero).
    assert '25 de septiembre de 2026' not in hero
    pos_titulo = contenido.index('<h1')
    pos_fecha = contenido.index('25 de septiembre de 2026')
    pos_cuerpo = contenido.index('Cuerpo')
    assert pos_titulo < pos_fecha < pos_cuerpo


def test_post_borrador_404(cliente):
    _insertar_post(slug='post-borrador', estado='borrador')
    assert cliente.get('/prensa/post-borrador').status_code == 404


def test_post_programado_futuro_404_y_pasado_200(cliente):
    ahora = pub_services.ahora_panama()
    _insertar_post(slug='post-futuro', titulo='Post futuro', estado='programado',
                   fecha_programada=ahora + timedelta(days=1))
    _insertar_post(slug='post-pasado', titulo='Post pasado', estado='programado',
                   contenido='<p>Cuerpo pasado</p>',
                   fecha_programada=ahora - timedelta(days=1))
    assert cliente.get('/prensa/post-futuro').status_code == 404
    respuesta = cliente.get('/prensa/post-pasado')
    assert respuesta.status_code == 200
    assert 'Post pasado' in _texto(respuesta)


def test_post_detalle_aside_contenido_relacionado_y_explorar_categorias(cliente):
    salud = _insertar_categoria(nombre='Salud', slug='salud')
    otra = _insertar_categoria(nombre='Otra área', slug='otra-area')
    _insertar_post(slug='nota-actual', titulo='Nota actual',
                   contenido='<p>Cuerpo actual</p>',
                   fecha_programada=datetime(2026, 3, 10, 9, 0),
                   categoria_ids=[str(salud['_id'])])
    _insertar_post(slug='nota-relacionada', titulo='Nota relacionada',
                   contenido='<p>x</p>',
                   fecha_programada=datetime(2026, 3, 9, 9, 0),
                   categoria_ids=[str(salud['_id'])])
    _insertar_post(slug='nota-otra', titulo='Nota otra categoría',
                   contenido='<p>x</p>',
                   fecha_programada=datetime(2026, 3, 11, 9, 0),
                   categoria_ids=[str(otra['_id'])])
    _insertar_post(slug='nota-borrador', titulo='Borrador no visible',
                   estado='borrador',
                   fecha_programada=datetime(2026, 3, 12, 9, 0),
                   categoria_ids=[str(salud['_id'])])
    respuesta = cliente.get('/prensa/nota-actual')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert '>Nota actual</h1>' in cuerpo
    assert 'Borrador no visible' not in cuerpo
    aside = cuerpo[cuerpo.index('Contenido relacionado'):]
    assert 'Nota relacionada' in aside
    assert aside.index('Nota relacionada') < aside.index('Nota otra categoría')
    assert '/prensa/nota-relacionada' in aside
    assert 'Explorar categorías' in cuerpo
    assert '(2)' in cuerpo
    assert '(1)' in cuerpo
    assert 'aria-current="true"' in cuerpo


def test_post_detalle_sin_relacionados_ni_categorias_no_muestra_aside(cliente):
    _insertar_post(slug='nota-sola', titulo='Nota sola',
                   contenido='<p>Cuerpo solo</p>')
    respuesta = cliente.get('/prensa/nota-sola')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert 'Cuerpo solo' in cuerpo
    assert 'Contenido relacionado' not in cuerpo
    assert 'Explorar categorías' not in cuerpo


def test_prensa_slug_resuelve_post_publicado_y_categoria(cliente):
    categoria = _insertar_categoria(nombre='Salud', slug='salud')
    _insertar_post(slug='nota-salud', titulo='Nota de salud',
                   contenido='<p>Cuerpo de la nota</p>',
                   categoria_ids=[str(categoria['_id'])])
    respuesta_post = cliente.get('/prensa/nota-salud')
    assert respuesta_post.status_code == 200
    cuerpo_post = _texto(respuesta_post)
    assert '>Nota de salud</h1>' in cuerpo_post
    assert 'Cuerpo de la nota' in cuerpo_post

    respuesta_categoria = cliente.get('/prensa/salud')
    assert respuesta_categoria.status_code == 200
    cuerpo_categoria = _texto(respuesta_categoria)
    assert 'Nota de salud' in cuerpo_categoria
    assert '>Nota de salud</h1>' not in cuerpo_categoria
    assert 'Leer más' in cuerpo_categoria
    assert '/prensa/nota-salud' in cuerpo_categoria


def test_prensa_slug_colision_legada_gana_la_categoria(cliente):
    # Dato anterior a la unicidad cruzada: el mismo slug existe como
    # categoría y como post publicado. Gana la categoría para no romper
    # las URLs /prensa/<slug> que ya eran canónicas de categoría.
    categoria = _insertar_categoria(nombre='Compartido', slug='compartido')
    _insertar_post(slug='compartido', titulo='Post compartido',
                   contenido='<p>Cuerpo compartido</p>',
                   categoria_ids=[str(categoria['_id'])])
    respuesta = cliente.get('/prensa/compartido')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert 'Post compartido' in cuerpo
    assert '>Post compartido</h1>' not in cuerpo
    assert 'Leer más' in cuerpo


def test_antigua_ruta_p_de_post_ya_no_resuelve(cliente):
    _insertar_post(slug='solo-en-prensa', titulo='Solo prensa',
                   contenido='<p>Cuerpo solo prensa</p>')
    assert cliente.get('/p/solo-en-prensa').status_code == 404
    respuesta = cliente.get('/prensa/solo-en-prensa')
    assert respuesta.status_code == 200
    assert 'Cuerpo solo prensa' in _texto(respuesta)


def test_categoria_inexistente_404(cliente):
    assert cliente.get('/prensa/no-existe').status_code == 404


def test_detalle_publico_no_muestra_enlace_edicion_sin_permiso(cliente):
    categoria = _insertar_categoria(nombre='Salud', slug='salud')
    _insertar_post(slug='sin-edicion', titulo='Sin edicion',
                   categoria_ids=[str(categoria['_id'])])
    _insertar_convocatoria(slug='conv-sin-edicion', titulo='Conv sin edicion')
    _insertar_pagina(slug='pag-sin-edicion', titulo='Pag sin edicion',
                     estado='publicada')
    for ruta in ('/prensa/sin-edicion', '/docencia/convocatorias/conv-sin-edicion',
                 '/pag-sin-edicion'):
        cuerpo = _texto(cliente.get(ruta))
        assert 'Editar post' not in cuerpo
        assert 'Editar convocatoria' not in cuerpo
        assert 'Editar página' not in cuerpo
        assert '/tablero/publicaciones/' not in cuerpo


def test_categoria_antigua_redirige_a_prensa_301(cliente):
    _insertar_categoria(nombre='Salud', slug='salud')
    respuesta = cliente.get('/p/categoria/salud?page=2')
    assert respuesta.status_code == 301
    assert respuesta.headers['Location'].endswith('/prensa/salud?page=2')


def test_categoria_listado_filtra_no_publicos_y_ordena(cliente):
    categoria = _insertar_categoria(nombre='Salud', slug='salud')
    otra = _insertar_categoria(nombre='Otra', slug='otra-cat')
    id_cat = str(categoria['_id'])
    ahora = pub_services.ahora_panama()
    _insertar_post(slug='visible-z', titulo='Zeta visible', resumen='Resumen zeta',
                   categoria_ids=[id_cat])
    _insertar_post(slug='visible-a', titulo='Alfa visible', resumen='Resumen alfa',
                   categoria_ids=[id_cat])
    _insertar_post(slug='post-borrador-cat', titulo='Borrador oculto',
                   estado='borrador', categoria_ids=[id_cat])
    _insertar_post(slug='post-futuro-cat', titulo='Futuro oculto',
                   estado='programado', fecha_programada=ahora + timedelta(days=2),
                   categoria_ids=[id_cat])
    _insertar_post(slug='post-otra-cat', titulo='De otra categoria',
                   categoria_ids=[str(otra['_id'])])
    respuesta = cliente.get('/prensa/salud')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert 'Salud' in cuerpo
    assert 'Alfa visible' in cuerpo
    assert 'Zeta visible' in cuerpo
    assert cuerpo.index('Alfa visible') < cuerpo.index('Zeta visible')
    assert 'Borrador oculto' not in cuerpo
    assert 'Futuro oculto' not in cuerpo
    assert 'De otra categoria' not in cuerpo
    assert '/prensa/visible-a' in cuerpo


def test_categoria_tarjetas_3_o_4_por_fila(cliente):
    categoria = _insertar_categoria(nombre='Salud', slug='salud')
    _insertar_post(slug='post-grid', titulo='Post grid',
                   categoria_ids=[str(categoria['_id'])])
    cuerpo = _texto(cliente.get('/prensa/salud'))
    listado = cuerpo[cuerpo.index('<!--====== LISTADO ======-->'):]
    assert 'lg:grid-cols-3' in listado
    assert 'xl:grid-cols-4' in listado
    assert 'md:grid-cols-2' not in listado


def test_categoria_listado_paginado(cliente):
    categoria = _insertar_categoria(nombre='Salud', slug='salud')
    id_cat = str(categoria['_id'])
    for i in range(1, 24):
        _insertar_post(slug=f'cat-post-{i:02d}', titulo=f'Post cat {i:02d}',
                       categoria_ids=[id_cat])
    pagina_1 = cliente.get('/prensa/salud')
    assert pagina_1.status_code == 200
    cuerpo_1 = _texto(pagina_1)
    assert 'Página 1 de 2' in cuerpo_1
    assert 'Siguiente' in cuerpo_1
    assert '/prensa/salud?page=2' in cuerpo_1
    assert 'Post cat 01' in cuerpo_1
    assert 'Post cat 21' not in cuerpo_1

    pagina_2 = cliente.get('/prensa/salud?page=2')
    assert pagina_2.status_code == 200
    cuerpo_2 = _texto(pagina_2)
    assert 'Página 2 de 2' in cuerpo_2
    assert 'Anterior' in cuerpo_2
    assert '/prensa/salud?page=1' in cuerpo_2
    assert 'Post cat 21' in cuerpo_2
    assert 'Post cat 01' not in cuerpo_2


# --- Prensa publica ---

def test_prensa_lista_posts_publicos_por_fecha_desc(cliente):
    categoria = _insertar_categoria(nombre='Noticias', slug='noticias')
    cat_id = str(categoria['_id'])
    _insertar_post(slug='prensa-vieja', titulo='Nota vieja', resumen='Resumen viejo',
                   fecha_programada=datetime(2026, 1, 5, 9, 0),
                   categoria_ids=[cat_id],
                   imagen_destacada='/static/uploads/imagenes/n1.jpg')
    _insertar_post(slug='prensa-nueva', titulo='Nota nueva', resumen='Resumen nuevo',
                   fecha_programada=datetime(2026, 3, 20, 9, 0),
                   categoria_ids=[cat_id])
    _insertar_post(slug='prensa-media', titulo='Nota media', resumen='Resumen medio',
                   fecha_programada=datetime(2026, 2, 10, 9, 0),
                   categoria_ids=[cat_id])
    _insertar_post(slug='prensa-borrador', titulo='Nota borrador', estado='borrador',
                   fecha_programada=datetime(2026, 4, 1, 9, 0),
                   categoria_ids=[cat_id])
    _insertar_post(slug='prensa-futura', titulo='Nota futura', estado='programado',
                   fecha_programada=pub_services.ahora_panama() + timedelta(days=5),
                   categoria_ids=[cat_id])
    respuesta = cliente.get('/prensa')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert 'Prensa' in cuerpo
    assert (cuerpo.index('Nota nueva') < cuerpo.index('Nota media')
            < cuerpo.index('Nota vieja'))
    assert 'Nota borrador' not in cuerpo
    assert 'Nota futura' not in cuerpo
    assert 'lg:grid-cols-3' in cuerpo
    assert '/prensa/noticias' in cuerpo
    assert '>Noticias</a>' in cuerpo
    assert '20 de marzo de 2026' in cuerpo
    assert '/static/uploads/imagenes/n1.jpg' in cuerpo
    assert 'afiche-generico.jpg' in cuerpo
    assert '/prensa/prensa-nueva' in cuerpo


def test_prensa_paginacion_9_por_pagina(cliente):
    categoria = _insertar_categoria(nombre='Noticias', slug='noticias')
    cat_id = str(categoria['_id'])
    for i in range(1, 13):
        _insertar_post(slug=f'nota-{i:02d}', titulo=f'Nota {i:02d}',
                       resumen='Resumen', categoria_ids=[cat_id],
                       fecha_programada=datetime(2026, 1, i, 9, 0))
    pagina_1 = cliente.get('/prensa')
    assert pagina_1.status_code == 200
    cuerpo_1 = _texto(pagina_1)
    assert 'Página 1 de 2' in cuerpo_1
    assert '/prensa?page=2' in cuerpo_1
    assert 'Siguiente' in cuerpo_1
    assert 'Nota 12' in cuerpo_1
    assert 'Nota 04' in cuerpo_1
    assert 'Nota 03' not in cuerpo_1
    assert 'Nota 01' not in cuerpo_1

    pagina_2 = cliente.get('/prensa?page=2')
    assert pagina_2.status_code == 200
    cuerpo_2 = _texto(pagina_2)
    assert 'Página 2 de 2' in cuerpo_2
    assert '/prensa?page=1' in cuerpo_2
    assert 'Anterior' in cuerpo_2
    assert 'Nota 03' in cuerpo_2
    assert 'Nota 01' in cuerpo_2
    assert 'Nota 12' not in cuerpo_2


def test_prensa_extrae_resumen_o_texto_truncado(cliente):
    categoria = _insertar_categoria(nombre='Noticias', slug='noticias')
    cat_id = str(categoria['_id'])
    _insertar_post(slug='con-resumen', titulo='Con resumen', resumen='R' * 200,
                   contenido='<p>No se usa</p>',
                   fecha_programada=datetime(2026, 2, 1, 9, 0),
                   categoria_ids=[cat_id])
    _insertar_post(slug='sin-resumen', titulo='Sin resumen', resumen='',
                   contenido='<p>' + ('Contenido largo ' * 10) + '</p>',
                   fecha_programada=datetime(2026, 1, 1, 9, 0),
                   categoria_ids=[cat_id])
    cuerpo = _texto(cliente.get('/prensa'))
    assert ('R' * 149 + '…') in cuerpo
    assert ('R' * 200) not in cuerpo
    assert 'Contenido largo Contenido largo' in cuerpo


def test_prensa_sin_posts_mensaje(cliente):
    respuesta = cliente.get('/prensa')
    assert respuesta.status_code == 200
    assert 'No hay publicaciones' in _texto(respuesta)


# --- Convocatorias publicas ---

def test_convocatoria_detalle_calendario_examenes_rango_y_marcadores(cliente):
    hoy = pub_services.ahora_panama().date()
    dia15 = hoy.replace(day=15)
    _insertar_convocatoria(
        slug='conv-hoy', titulo='Convocatoria de hoy', fecha_examen=hoy,
        fecha_apertura=None, fecha_cierre=None)
    _insertar_convocatoria(
        slug='conv-menos-3', titulo='Examen hace tres meses',
        fecha_examen=_sumar_meses(dia15, -3),
        fecha_apertura=None, fecha_cierre=None)
    _insertar_convocatoria(
        slug='conv-menos-4', titulo='Examen hace cuatro meses',
        fecha_examen=_sumar_meses(dia15, -4),
        fecha_apertura=None, fecha_cierre=None)
    _insertar_convocatoria(
        slug='conv-mas-6', titulo='Examen en seis meses',
        fecha_examen=_sumar_meses(dia15, 6),
        fecha_apertura=None, fecha_cierre=None)
    _insertar_convocatoria(
        slug='conv-mas-7', titulo='Examen en siete meses',
        fecha_examen=_sumar_meses(dia15, 7),
        fecha_apertura=None, fecha_cierre=None)
    _insertar_convocatoria(
        slug='conv-por-abrir', titulo='Convocatoria por abrir',
        fecha_examen=_sumar_meses(dia15, 1),
        fecha_apertura=_sumar_meses(dia15, 1), fecha_cierre=None)
    _insertar_convocatoria(
        slug='conv-sin-examen', titulo='SIN_EXAMEN_NO_VISIBLE')
    _insertar_convocatoria(
        slug='conv-borrador-cal', titulo='BORRADOR_NO_VISIBLE',
        estado='borrador', fecha_examen=hoy,
        fecha_apertura=None, fecha_cierre=None)

    respuesta = cliente.get('/docencia/convocatorias/conv-hoy')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert 'Calendario de exámenes' in cuerpo
    assert 'data-cal-anterior' in cuerpo
    assert 'data-cal-siguiente' in cuerpo
    # El encabezado de weekdays no debe depender de la clase Tailwind
    # `grid-cols-7`: no existe en el CSS compilado (solo xl:), así que el
    # encabezado se apilaba en una sola columna. Usa la rejilla propia.
    assert 'grid-cols-7' not in cuerpo
    assert cuerpo.count('calendario-dias') >= 2
    assert 'Sin exámenes en este mes' in cuerpo
    assert 'SIN_EXAMEN_NO_VISIBLE' not in cuerpo
    assert 'BORRADOR_NO_VISIBLE' not in cuerpo

    coincidencia = re.search(
        r'<script type="application/json" data-calendario-examenes>(.*?)</script>',
        cuerpo, re.S)
    assert coincidencia is not None
    datos = json.loads(coincidencia.group(1))
    assert datos['hoy'] == hoy.isoformat()
    assert datos['inicio'] == _sumar_meses(
        date(hoy.year, hoy.month, 1), -3).isoformat()
    assert datos['fin'] == (
        _sumar_meses(date(hoy.year, hoy.month, 1), 7) - timedelta(days=1)).isoformat()
    por_slug = {e['slug']: e for e in datos['examenes']}
    assert set(por_slug) == {
        'conv-hoy', 'conv-menos-3', 'conv-mas-6', 'conv-por-abrir'}
    assert por_slug['conv-hoy']['actual'] is True
    assert por_slug['conv-hoy']['estado_derivado'] == 'Vigente'
    assert por_slug['conv-por-abrir']['estado_derivado'] == 'Por abrir'
    assert por_slug['conv-menos-3']['estado_derivado'] == 'Archivado'
    assert por_slug['conv-mas-6']['url'].endswith('/docencia/convocatorias/conv-mas-6')

    ruta_js = os.path.join(
        os.path.dirname(__file__), '..', 'static', 'js', 'site-publico.js')
    with open(ruta_js, encoding='utf-8') as archivo:
        javascript = archivo.read()
    assert 'data-calendario-examenes' in javascript
    assert 'calendario-punto' in javascript


def test_convocatoria_borrador_detalle_e_ics_404(cliente):
    _insertar_convocatoria(slug='conv-borrador', estado='borrador')
    assert cliente.get('/docencia/convocatorias/conv-borrador').status_code == 404
    assert cliente.get('/docencia/convocatorias/conv-borrador/calendario.ics').status_code == 404


def test_convocatoria_detalle_publicada_200(cliente):
    hoy = pub_services.ahora_panama().date()
    cierre = hoy + timedelta(days=10)
    _insertar_convocatoria(slug='conv-detalle', titulo='Convocatoria detalle',
                           resumen='Resumen detalle', contenido='<p>Bases detalle</p>',
                           fecha_apertura=hoy - timedelta(days=5), fecha_cierre=cierre,
                           fecha_examen=hoy + timedelta(days=20),
                           documentos=['https://example.com/bases.pdf',
                                       '/static/uploads/documentos/x.pdf'])
    respuesta = cliente.get('/docencia/convocatorias/conv-detalle')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert 'Convocatoria detalle' in cuerpo
    assert 'Vigente' in cuerpo
    assert 'Resumen detalle' in cuerpo
    assert 'Bases detalle' in cuerpo
    assert cierre.isoformat() in cuerpo
    assert 'Añadir al calendario' in cuerpo
    assert '/docencia/convocatorias/conv-detalle/calendario.ics' in cuerpo
    # Badge de estado y botón del calendario en la misma fila: badge a la
    # izquierda y botón a la derecha.
    inicio_fila = cuerpo.index('mt-4 flex flex-wrap items-center justify-between gap-3')
    fila = cuerpo[inicio_fila:cuerpo.index('<dl', inicio_fila)]
    assert 'rounded-full bg-gray-800' in fila
    assert 'Añadir al calendario' in fila
    assert fila.index('rounded-full bg-gray-800') < fila.index('Añadir al calendario')
    assert 'https://example.com/bases.pdf' in cuerpo
    assert '/static/uploads/documentos/x.pdf' in cuerpo


def test_convocatoria_detalle_fecha_examen_calendario(cliente):
    hoy = pub_services.ahora_panama().date()
    examen = hoy.replace(month=11, day=25)
    _insertar_convocatoria(slug='conv-calendario', titulo='Convocatoria calendario',
                           fecha_examen=examen)
    respuesta = cliente.get('/docencia/convocatorias/conv-calendario')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    # Mismo diseño de calendario de pared que las tarjetas del listado
    assert ('flex w-16 shrink-0 flex-col overflow-hidden rounded-lg border '
            'border-gray-200 text-center leading-tight') in cuerpo
    assert f'>{examen.year}</span>' in cuerpo
    assert '>25</span>' in cuerpo
    assert '>nov</span>' in cuerpo
    # La fecha va al lado del título, como en las tarjetas del listado
    assert cuerpo.index('aria-label="Examen:') < cuerpo.index('<h1')
    assert 'flex items-start gap-4' in cuerpo
    # Badge y botón sin azul: no se confunden con el azul del calendario
    assert 'rounded-full bg-blue-900' not in cuerpo
    assert 'inline-block bg-blue-900' not in cuerpo
    assert 'rounded-full bg-gray-800' in cuerpo
    assert 'inline-block bg-gray-800' in cuerpo


def test_convocatorias_listado_orden_grupos_relativos_y_archivo(cliente):
    hoy = pub_services.ahora_panama().date()
    _insertar_convocatoria(slug='cierra-hoy', titulo='Convocatoria cierra hoy',
                           fecha_apertura=hoy - timedelta(days=10), fecha_cierre=hoy)
    _insertar_convocatoria(slug='cierre-medio', titulo='Convocatoria cierre medio',
                           fecha_apertura=hoy - timedelta(days=10),
                           fecha_cierre=hoy + timedelta(days=15))
    _insertar_convocatoria(slug='cierre-lejano', titulo='Convocatoria cierre lejano',
                           fecha_apertura=hoy - timedelta(days=10),
                           fecha_cierre=hoy + timedelta(days=45))
    _insertar_convocatoria(slug='cerrada-reciente', titulo='Convocatoria cerrada reciente',
                           fecha_apertura=hoy - timedelta(days=40),
                           fecha_cierre=hoy - timedelta(days=5))
    _insertar_convocatoria(slug='cerrada-antigua', titulo='Convocatoria cerrada antigua',
                           fecha_apertura=hoy - timedelta(days=80),
                           fecha_cierre=hoy - timedelta(days=30))
    _insertar_convocatoria(slug='conv-borrador-lista', titulo='Convocatoria borrador lista',
                           estado='borrador', fecha_cierre=hoy + timedelta(days=3))
    respuesta = cliente.get('/docencia/convocatorias')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    # Proxima a cerrar primero entre las activas. (Indices en el cuerpo:
    # los titulos tambien aparecen en el ItemList JSON-LD del <head>.)
    en_cuerpo = cuerpo.split('</head>', 1)[1]
    assert (en_cuerpo.index('Convocatoria cierra hoy')
            < en_cuerpo.index('Convocatoria cierre medio')
            < en_cuerpo.index('Convocatoria cierre lejano'))
    # Estados relativos: la que cierra hoy cae en «Este mes»; la lejana en
    # «Próximamente».
    assert 'Este mes' in en_cuerpo
    assert 'Próximamente' in en_cuerpo
    assert en_cuerpo.index('Este mes') < en_cuerpo.index('Convocatoria cierra hoy')
    assert (en_cuerpo.index('Próximamente')
            < en_cuerpo.index('Convocatoria cierre lejano'))
    # Las cerradas ya no se muestran en la vista principal: van al archivo.
    assert 'Convocatorias cerradas' not in cuerpo
    assert 'Convocatoria cerrada reciente' not in cuerpo
    assert 'Convocatoria cerrada antigua' not in cuerpo
    assert 'Archivo de convocatorias' in cuerpo
    assert '/docencia/convocatorias/archivo' in cuerpo
    # La tarjeta no repite apertura ni cierre: título y fecha de examen bastan.
    assert 'Cierre:' not in cuerpo
    # Borradores nunca aparecen.
    assert 'Convocatoria borrador lista' not in cuerpo

    archivo = cliente.get('/docencia/convocatorias/archivo')
    assert archivo.status_code == 200
    cuerpo_archivo = _texto(archivo)
    assert 'Archivo de convocatorias' in cuerpo_archivo
    # Histórico: reciente primero; las activas no aparecen.
    assert (cuerpo_archivo.index('Convocatoria cerrada reciente')
            < cuerpo_archivo.index('Convocatoria cerrada antigua'))
    assert 'Convocatoria cierra hoy' not in cuerpo_archivo
    assert 'Convocatoria borrador lista' not in cuerpo_archivo
    assert '>Cerrada</span>' in cuerpo_archivo


def test_convocatoria_con_examen_pasado_se_archiva(cliente):
    hoy = pub_services.ahora_panama().date()
    _insertar_convocatoria(slug='examen-pasado', titulo='Convocatoria examen pasado',
                           fecha_apertura=hoy - timedelta(days=40),
                           fecha_cierre=hoy - timedelta(days=20),
                           fecha_examen=hoy - timedelta(days=5))
    _insertar_convocatoria(slug='examen-futuro', titulo='Convocatoria examen futuro',
                           fecha_apertura=hoy - timedelta(days=10),
                           fecha_cierre=hoy - timedelta(days=1),
                           fecha_examen=hoy + timedelta(days=10))
    listado = cliente.get('/docencia/convocatorias')
    assert listado.status_code == 200
    cuerpo = _texto(listado)
    # El examen futuro sigue en la vista principal aunque la recepción cerró;
    # el examen pasado pasa al archivo con estado Archivado.
    assert 'Convocatoria examen futuro' in cuerpo
    assert 'Convocatoria examen pasado' not in cuerpo
    archivo = cliente.get('/docencia/convocatorias/archivo')
    assert archivo.status_code == 200
    cuerpo_archivo = _texto(archivo)
    assert 'Convocatoria examen pasado' in cuerpo_archivo
    assert '>Archivado</span>' in cuerpo_archivo
    assert 'Convocatoria examen futuro' not in cuerpo_archivo


def test_archivo_convocatorias_paginado(cliente):
    hoy = pub_services.ahora_panama().date()
    for i in range(1, 24):
        _insertar_convocatoria(
            slug=f'hist-{i:02d}', titulo=f'Convocatoria hist {i:02d}',
            fecha_apertura=hoy - timedelta(days=60 + i),
            fecha_cierre=hoy - timedelta(days=30 + i),
            fecha_examen=hoy - timedelta(days=i))
    pagina_1 = cliente.get('/docencia/convocatorias/archivo')
    assert pagina_1.status_code == 200
    cuerpo_1 = _texto(pagina_1)
    assert 'Página 1 de 2' in cuerpo_1
    assert 'Siguiente' in cuerpo_1
    assert 'Convocatoria hist 01' in cuerpo_1
    assert 'Convocatoria hist 23' not in cuerpo_1
    pagina_2 = cliente.get('/docencia/convocatorias/archivo?page=2')
    assert pagina_2.status_code == 200
    cuerpo_2 = _texto(pagina_2)
    assert 'Página 2 de 2' in cuerpo_2
    assert 'Anterior' in cuerpo_2
    assert 'Convocatoria hist 23' in cuerpo_2
    assert 'Convocatoria hist 01' not in cuerpo_2


def test_sin_archivo_no_se_muestra_enlace_archivo(cliente):
    hoy = pub_services.ahora_panama().date()
    _insertar_convocatoria(slug='solo-activa', titulo='Convocatoria solo activa',
                           fecha_apertura=hoy - timedelta(days=1),
                           fecha_cierre=hoy + timedelta(days=10))
    cuerpo = _texto(cliente.get('/docencia/convocatorias'))
    assert 'Convocatoria solo activa' in cuerpo
    assert 'Archivo de convocatorias' not in cuerpo


def test_convocatoria_ics(cliente):
    hoy = pub_services.ahora_panama().date()
    cierre = hoy + timedelta(days=7)
    _insertar_convocatoria(slug='conv-ics', titulo='Convocatoria ics',
                           fecha_cierre=cierre)
    respuesta = cliente.get('/docencia/convocatorias/conv-ics/calendario.ics')
    assert respuesta.status_code == 200
    assert respuesta.content_type.startswith('text/calendar')
    disposicion = respuesta.headers.get('Content-Disposition', '')
    assert 'attachment' in disposicion
    assert 'conv-ics.ics' in disposicion
    cuerpo = _texto(respuesta)
    assert 'BEGIN:VEVENT' in cuerpo
    assert 'UID:conv-ics@certicss' in cuerpo
    assert f"DTSTART;VALUE=DATE:{cierre.strftime('%Y%m%d')}" in cuerpo
    assert 'BEGIN:VALARM' in cuerpo


# --- Helper _fecha_date ---

def test_fecha_date_normaliza():
    from app.publicaciones.publico import _fecha_date
    assert _fecha_date(date(2026, 12, 15)) == date(2026, 12, 15)
    assert _fecha_date(datetime(2026, 12, 15, 10, 30)) == date(2026, 12, 15)
    assert _fecha_date('2026-12-15') == date(2026, 12, 15)
    assert _fecha_date('2026-12-15T10:30:00') == date(2026, 12, 15)
    assert _fecha_date(None) is None
    assert _fecha_date('no-es-fecha') is None
    assert _fecha_date('') is None


# --- Estilo fuente: chrome compartido y preservacion en app.py ---

def _leer(relativo):
    raiz = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    with open(os.path.join(raiz, relativo), encoding='utf-8') as archivo:
        return archivo.read()


def test_plantillas_publicas_incluyen_chrome():
    parciales = ['_navbar_publico.html', '_hero_fondo.html',
                 '_hero_curva_patria.html', '_footer_oscuro.html']
    for plantilla in ('publico_pagina.html', 'publico_post.html',
                      'publico_post_categoria.html', 'publico_convocatorias.html',
                      'publico_convocatoria.html'):
        contenido = _leer(f'templates/{plantilla}')
        for parcial in parciales:
            # El post usa su propio fondo fijo denadoi-4a (mismas clases
            # .hero-fondo) en lugar del parcial rotativo compartido.
            if plantilla == 'publico_post.html' and parcial == '_hero_fondo.html':
                assert 'denadoi-4a.jpg' in contenido
                continue
            assert parcial in contenido, f'{plantilla} no incluye {parcial}'
        assert 'rich_text' in contenido or 'convocatoria' in plantilla or 'categoria' in plantilla


def test_app_py_preserva_ruta_corta_y_docencia():
    fuente = _leer('app.py')
    inicio = fuente.index('def redirigir_ruta_corta')
    tramo = fuente[inicio:inicio + 1200]
    # La redireccion a registro de evento se conserva tal cual.
    assert "redirect(url_for('registrar_participante', codigo_evento=codigo_evento))" in tramo
    # El fallback a pagina publica vive dentro de la funcion (import perezoso).
    assert 'from app.publicaciones.publico import render_pagina_publica' in tramo
    assert 'render_pagina_publica([codigo_evento])' in tramo
    # La ruta estatica /docencia sigue definida en app.py.
    assert "@app.route('/docencia')" in fuente
    pos_docencia = fuente.index("@app.route('/docencia')")
    assert 'def docencia():' in fuente[pos_docencia:pos_docencia + 200]


# --- SEO tecnico de paginas publicas (S1-S9) ---

def _meta(cuerpo, propiedad):
    from html import unescape
    coincidencia = re.search(
        r'<meta (?:name|property)="' + re.escape(propiedad) + r'" content="([^"]*)"', cuerpo)
    assert coincidencia, f'falta meta {propiedad}'
    return unescape(coincidencia.group(1))


def _canonical(cuerpo):
    from html import unescape
    coincidencia = re.search(r'<link rel="canonical" href="([^"]*)"', cuerpo)
    assert coincidencia, 'falta canonical'
    return unescape(coincidencia.group(1))


def _jsonld(cuerpo):
    coincidencia = re.search(
        r'<script type="application/ld\+json">(.*?)</script>', cuerpo, re.S)
    assert coincidencia, 'falta JSON-LD'
    return json.loads(coincidencia.group(1))


def _titulo_pagina(cuerpo):
    coincidencia = re.search(r'<title>(.*?)</title>', cuerpo, re.S)
    assert coincidencia
    return coincidencia.group(1)


def test_pagina_publica_tiene_metadatos_seo(cliente):
    _insertar_pagina(slug='historia-seo', titulo='Historia DENADOI',
                     contenido='<p>' + 'Texto de relleno sobre docencia. ' * 12 + '</p>')
    pub_services.paginas.docs[0]['actualizado_en'] = datetime(2026, 1, 15, 10, 30)
    respuesta = cliente.get('/historia-seo')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    descripcion = _meta(cuerpo, 'description')
    assert '<' not in descripcion and len(descripcion) <= 160
    assert _canonical(cuerpo) == 'http://test/historia-seo'
    assert 'Historia DENADOI' in _meta(cuerpo, 'og:title')
    assert _meta(cuerpo, 'og:image').endswith('/static/assets/og-certicss.jpg')
    assert _meta(cuerpo, 'og:locale') == 'es_PA'
    assert 'Actualizado el' in cuerpo
    assert '<time datetime="2026-01-15"' in cuerpo
    datos = _jsonld(cuerpo)
    assert 'BreadcrumbList' in json.dumps(datos)
    assert datos.get('@type') == 'WebPage'


def test_post_publico_usa_resumen_e_imagen_destacada_en_og(cliente):
    _insertar_post(slug='nota-seo', titulo='Nota SEO', resumen='Resumen unico del post',
                   contenido='<p>Contenido</p>',
                   imagen_destacada='/static/uploads/imagenes/destacada.jpg',
                   fecha_programada=datetime(2026, 3, 4, 9, 30))
    pub_services.posts.docs[0]['actualizado_en'] = datetime(2026, 3, 10, 8, 0)
    respuesta = cliente.get('/prensa/nota-seo')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert _meta(cuerpo, 'description') == 'Resumen unico del post'
    assert _meta(cuerpo, 'og:image') == 'http://test/static/uploads/imagenes/destacada.jpg'
    assert _meta(cuerpo, 'og:type') == 'article'
    assert _meta(cuerpo, 'article:published_time') == '2026-03-04T09:30:00-05:00'
    assert '<time datetime="2026-03-04"' in cuerpo
    datos = _jsonld(cuerpo)
    assert datos.get('@type') == 'Article'
    assert datos.get('headline') == 'Nota SEO'
    assert datos.get('datePublished') == '2026-03-04T09:30:00-05:00'


def test_post_sin_resumen_usa_extracto_del_contenido(cliente):
    _insertar_post(slug='nota-fallback', titulo='Nota fallback', resumen='',
                   contenido='<p>' + 'Palabra ' * 60 + '</p>')
    respuesta = cliente.get('/prensa/nota-fallback')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    descripcion = _meta(cuerpo, 'description')
    assert descripcion.startswith('Palabra')
    assert '<' not in descripcion and len(descripcion) <= 160
    assert _meta(cuerpo, 'og:image').endswith('/static/assets/og-certicss.jpg')


def test_convocatoria_publica_tiene_metadatos_seo(cliente):
    _insertar_convocatoria(slug='conv-seo', titulo='Convocatoria SEO',
                           resumen='Resumen de la convocatoria',
                           imagen_destacada='/static/uploads/imagenes/conv.jpg')
    respuesta = cliente.get('/docencia/convocatorias/conv-seo')
    assert respuesta.status_code == 200
    cuerpo = _texto(respuesta)
    assert _meta(cuerpo, 'description') == 'Resumen de la convocatoria'
    assert _meta(cuerpo, 'og:image') == 'http://test/static/uploads/imagenes/conv.jpg'
    assert 'BreadcrumbList' in json.dumps(_jsonld(cuerpo))


def test_prensa_pagina_dos_titulo_y_canonical(cliente):
    for i in range(1, 11):
        _insertar_post(slug=f'nota-{i:02d}', titulo=f'Nota {i}',
                       fecha_programada=datetime(2026, 1, i, 9, 0))
    cuerpo1 = _texto(cliente.get('/prensa'))
    assert '(página' not in _titulo_pagina(cuerpo1)
    assert 'alt="Nota 1"' in cuerpo1 or 'alt="Nota 10"' in cuerpo1
    respuesta = cliente.get('/prensa?page=2')
    assert respuesta.status_code == 200
    cuerpo2 = _texto(respuesta)
    assert '(página 2)' in _titulo_pagina(cuerpo2)
    assert _canonical(cuerpo2) == 'http://test/prensa?page=2'


def test_sitemap_incluye_solo_publicado_con_lastmod(cliente):
    _insertar_pagina(slug='historia-sitemap', titulo='Historia')
    pub_services.paginas.docs[0]['actualizado_en'] = datetime(2026, 2, 3, 12, 0)
    _insertar_pagina(slug='borrador-sitemap', titulo='Borrador', estado='borrador')
    categoria = _insertar_categoria(nombre='Docencia', slug='docencia-sitemap')
    _insertar_categoria(nombre='Vacia', slug='vacia-sitemap')
    _insertar_post(slug='nota-sitemap', titulo='Nota',
                   categoria_ids=[categoria['_id']],
                   fecha_programada=datetime(2026, 2, 1, 9, 0))
    _insertar_post(slug='borrador-nota', titulo='Borrador', estado='borrador')
    _insertar_convocatoria(slug='conv-sitemap', titulo='Convocatoria')
    _insertar_convocatoria(slug='conv-borrador', titulo='Borrador', estado='borrador')
    respuesta = cliente.get('/sitemap.xml')
    assert respuesta.status_code == 200
    assert 'application/xml' in respuesta.content_type
    cuerpo = _texto(respuesta)
    assert '<loc>http://test/historia-sitemap</loc>' in cuerpo
    assert '<loc>http://test/prensa/nota-sitemap</loc>' in cuerpo
    assert '<loc>http://test/prensa/docencia-sitemap</loc>' in cuerpo
    assert '<loc>http://test/docencia/convocatorias/conv-sitemap</loc>' in cuerpo
    assert '<loc>http://test/nosotros</loc>' in cuerpo
    assert '<lastmod>2026-02-03</lastmod>' in cuerpo
    assert 'borrador-sitemap' not in cuerpo
    assert 'borrador-nota' not in cuerpo
    assert 'vacia-sitemap' not in cuerpo
    assert 'conv-borrador' not in cuerpo
    assert '?page=' not in cuerpo and '/tablero' not in cuerpo


def test_pagina_redirigida_responde_301(cliente):
    pub_services.redirecciones = FakeCollection()
    _insertar_pagina(slug='nueva-seo', titulo='Nueva')
    pub_services.redirecciones.insert_one({'origen': '/vieja-seo', 'destino': '/nueva-seo'})
    respuesta = cliente.get('/vieja-seo')
    assert respuesta.status_code == 301
    assert respuesta.headers['Location'].endswith('/nueva-seo')


def test_post_redirigido_responde_301(cliente):
    pub_services.redirecciones = FakeCollection()
    _insertar_post(slug='nueva-nota', titulo='Nueva nota')
    pub_services.redirecciones.insert_one(
        {'origen': '/prensa/vieja-nota', 'destino': '/prensa/nueva-nota'})
    respuesta = cliente.get('/prensa/vieja-nota')
    assert respuesta.status_code == 301
    assert respuesta.headers['Location'].endswith('/prensa/nueva-nota')


def test_render_publico_primera_imagen_fetchpriority(cliente):
    # Regresion B1: el pipeline real sanitiza dos veces (vista + filtro);
    # fetchpriority debe sobrevivir a la segunda pasada.
    _insertar_post(slug='nota-lcp', titulo='Nota LCP',
                   contenido='<p><img src="/static/uploads/imagenes/uno.jpg">'
                             ' <img src="/static/uploads/imagenes/dos.jpg"></p>',
                   fecha_programada=datetime(2026, 3, 4, 9, 30))
    cuerpo = _texto(cliente.get('/prensa/nota-lcp'))
    assert 'loading="eager" fetchpriority="high"' in cuerpo
    assert cuerpo.count('loading="lazy"') == 1


def test_convocatoria_fechas_visibles_con_time(cliente):
    # Regresion B2 (S5): apertura/cierre/examen visibles llevan <time>.
    _insertar_convocatoria(slug='conv-fechas', titulo='Conv Fechas')
    cuerpo = _texto(cliente.get('/docencia/convocatorias/conv-fechas'))
    assert '<time datetime="' in cuerpo


def test_convocatoria_redirigida_responde_301(cliente):
    pub_services.redirecciones = FakeCollection()
    _insertar_convocatoria(slug='nueva-conv', titulo='Nueva convocatoria')
    pub_services.redirecciones.insert_one(
        {'origen': '/docencia/convocatorias/vieja-conv',
         'destino': '/docencia/convocatorias/nueva-conv'})
    respuesta = cliente.get('/docencia/convocatorias/vieja-conv')
    assert respuesta.status_code == 301
    assert respuesta.headers['Location'].endswith('/docencia/convocatorias/nueva-conv')
