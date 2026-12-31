"""Tarjetas de unidad ejecutora en páginas, posts y convocatorias.

Cubren el saneado/refresco del bloque `div.unidad-tarjeta`, el listado
JSON de unidades para el editor, el endpoint protegido y la integración
en el editor rico y los formularios de publicaciones.
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import app.rich_text as rich_text
from app.publicaciones import services as pub_services
from test_publicaciones_posts import (  # noqa: F401
    FakeCollection, _crear_app, _entrar,
)

RAIZ = Path(__file__).resolve().parent.parent


class _UnidadesFalsas:
    def __init__(self, docs):
        self.docs = docs

    def find(self, filtro=None):
        slugs = None
        if filtro and isinstance(filtro.get('slug'), dict):
            slugs = filtro['slug'].get('$in')
        return [
            d for d in self.docs
            if slugs is None or d.get('slug') in slugs
        ]


def _con_proveedor(monkeypatch, unidades_docs):
    anterior_proveedor = rich_text._proveedor_unidad
    anterior_unidades = pub_services.unidades
    pub_services.unidades = _UnidadesFalsas(unidades_docs)
    rich_text.establecer_proveedor_unidad(pub_services.procesar_tarjetas_unidad)
    monkeypatch.setattr(rich_text, '_proveedor_unidad', rich_text._proveedor_unidad)

    def restaurar():
        rich_text._proveedor_unidad = anterior_proveedor
        pub_services.unidades = anterior_unidades

    return restaurar


CARD = (
    '<div class="unidad-tarjeta" data-unidad-slug="hsfr">'
    '<a class="unidad-tarjeta-imagen" href="/catalogo/unidades/hsfr">'
    '<img src="/static/assets/unidades/default.jpg" alt="Unidad ejecutora: Hospital"></a>'
    '<span class="unidad-tarjeta-contenido">'
    '<a class="unidad-tarjeta-unidad" href="/catalogo/unidades/hsfr">Hospital</a>'
    '<span class="unidad-tarjeta-tipo">Hospital General · Física</span>'
    '<span class="unidad-tarjeta-titulo">Título del autor</span>'
    '<span class="unidad-tarjeta-texto">Texto a añadir</span>'
    '</span></div>'
)


def test_sanitizer_conserva_tarjeta_unidad_y_su_estructura():
    limpio = rich_text.sanitizar_html(CARD, 2, 3)
    assert '<div class="unidad-tarjeta" data-unidad-slug="hsfr">' in limpio
    assert 'unidad-tarjeta-imagen' in limpio
    assert 'unidad-tarjeta-contenido' in limpio
    assert 'unidad-tarjeta-unidad' in limpio
    assert 'unidad-tarjeta-titulo' in limpio
    assert 'unidad-tarjeta-texto' in limpio
    assert 'Título del autor' in limpio and 'Texto a añadir' in limpio


def test_sanitizer_descarta_scripts_en_tarjeta_unidad():
    html = CARD.replace('</span></div>', '<script>alert(1)</script></span></div>')
    limpio = rich_text.sanitizar_html(html, 2, 3)
    assert 'script' not in limpio.lower()
    assert 'alert' not in limpio


def test_sanitizer_ignora_slug_invalido_en_tarjeta_unidad():
    html = CARD.replace('data-unidad-slug="hsfr"', 'data-unidad-slug="x&amp;y"')
    limpio = rich_text.sanitizar_html(html, 2, 3)
    assert 'data-unidad-slug' not in limpio
    assert '<div class="unidad-tarjeta">' in limpio


def test_tarjeta_unidad_sobrevive_a_doble_saneado():
    limpio = rich_text.sanitizar_html(CARD, 2, 3)
    assert rich_text.sanitizar_html(limpio, 2, 3) == limpio


def test_normalizar_parrafos_preserva_tarjeta_unidad():
    salida = pub_services.normalizar_parrafos(
        '<p>Antes</p>' + CARD + '<p>Después</p>')
    assert '<div class="unidad-tarjeta"' in salida
    assert 'Título del autor' in salida
    assert '<p>Antes</p>' in salida and '<p>Después</p>' in salida


def test_normalizar_parrafos_no_parte_tarjeta_unidad_con_salto_doble():
    import re as _re
    card = CARD.replace('Texto a añadir', 'Parrafo uno\n\nParrafo dos')
    salida = pub_services.normalizar_parrafos(
        '<p>Antes</p>' + card + '<p>Despues</p>')
    assert salida.count('<div class="unidad-tarjeta"') == 1
    bloque = _re.search(r'<div class="unidad-tarjeta".*?</div>', salida, _re.S)
    assert bloque is not None
    assert 'Parrafo uno' in bloque.group(0)
    assert 'Parrafo dos' in bloque.group(0)
    assert '<p>Parrafo dos' not in salida


def test_normalizar_parrafos_no_parte_tarjeta_unidad_con_br_doble():
    card = CARD.replace('>Texto a añadir<', '>Parrafo uno<br><br>Parrafo dos<')
    salida = pub_services.normalizar_parrafos(
        '<p>Antes</p>' + card + '<p>Despues</p>')
    assert salida.count('<div class="unidad-tarjeta"') == 1
    bloque = salida.split('</div>')[0]
    assert 'Parrafo uno' in bloque and 'Parrafo dos' in bloque
    assert 'Parrafo dos' in salida.split('<p>Despues</p>')[0]


def test_proveedor_refresca_unidad_y_conserva_titulo_texto(monkeypatch):
    restaurar = _con_proveedor(monkeypatch, [{
        'slug': 'hsfr',
        'nombre': 'Hospital Nuevo',
        'tipo': 'Hospital Regional',
        'categoria': 'fisica',
        'foto': 'nuevo.jpg',
    }])
    try:
        salida = rich_text.sanitizar_html(CARD, 2, 3)
        assert 'Hospital Nuevo' in salida
        assert '/static/uploads/unidades/nuevo.jpg' in salida
        assert 'Hospital Regional · Física' in salida
        assert 'Título del autor' in salida
        assert 'Texto a añadir' in salida
        assert '/catalogo/unidades/hsfr' in salida
    finally:
        restaurar()


def test_proveedor_usa_fallback_y_ruta_administrativa(monkeypatch):
    restaurar = _con_proveedor(monkeypatch, [{
        'slug': 'direccion',
        'nombre': 'Dirección Nacional',
        'tipo': 'Oficina',
        'categoria': 'administrativa',
        'foto': '',
    }])
    try:
        html = CARD.replace('hsfr', 'direccion')
        salida = rich_text.sanitizar_html(html, 2, 3)
        assert '/static/assets/unidades/default.jpg' in salida
        assert '/catalogo/unidades-administrativas/direccion' in salida
        assert 'Oficina · Administrativa' in salida
    finally:
        restaurar()


def test_proveedor_deja_intacta_tarjeta_si_unidad_no_existe(monkeypatch):
    restaurar = _con_proveedor(monkeypatch, [])
    try:
        assert rich_text.sanitizar_html(CARD, 2, 3) == rich_text.sanitizar_html(CARD, 2, 3)
        assert 'Hospital' in rich_text.sanitizar_html(CARD, 2, 3)
    finally:
        restaurar()


def test_render_tarjeta_unidad_escapa_contenido():
    html = pub_services.render_tarjeta_unidad(
        {'slug': 'x', 'nombre': 'A & B <script>', 'tipo': 'Tipo',
         'categoria': 'fisica', 'foto': None},
        'Título', 'Texto')
    assert '<script>' not in html
    assert 'A &amp; B &lt;script&gt;' in html
    assert 'default.jpg' in html


# --- Endpoint del selector de unidades ---

def test_endpoint_unidades_requiere_roles_de_publicaciones(monkeypatch):
    pub_services.unidades = _UnidadesFalsas([])
    try:
        app = _crear_app()
        with app.test_client() as cliente:
            assert cliente.get('/tablero/publicaciones/unidades').status_code == 401
            _entrar(cliente, 'participante')
            assert cliente.get('/tablero/publicaciones/unidades').status_code == 403
    finally:
        pub_services.unidades = None


def test_endpoint_unidades_lista_fisicas_y_administrativas(monkeypatch):
    pub_services.unidades = _UnidadesFalsas([
        {'slug': 'hsfr', 'nombre': 'Hospital', 'tipo': 'Hospital General',
         'categoria': 'fisica', 'foto': 'hsfr.jpg', 'activo': True},
        {'slug': 'direccion', 'nombre': 'Dirección', 'tipo': 'Oficina',
         'categoria': 'administrativa', 'foto': '', 'activo': True},
        {'slug': 'oculta', 'nombre': 'Inactiva', 'tipo': 'Hospital',
         'categoria': 'fisica', 'activo': False},
        {'slug': 'sin-activo', 'nombre': 'Legado', 'tipo': 'Hospital',
         'categoria': 'fisica'},
    ])
    try:
        app = _crear_app()
        with app.test_client() as cliente:
            _entrar(cliente, 'denadoi')
            r = cliente.get('/tablero/publicaciones/unidades')
            assert r.status_code == 200
            datos = r.get_json()['unidades']
            assert [u['slug'] for u in datos] == ['hsfr', 'direccion']
            assert datos[0]['foto_url'] == '/static/uploads/unidades/hsfr.jpg'
            assert datos[0]['url'] == '/catalogo/unidades/hsfr'
            assert datos[1]['foto_url'] == '/static/assets/unidades/default.jpg'
            assert datos[1]['url'] == '/catalogo/unidades-administrativas/direccion'
            assert datos[1]['categoria'] == 'administrativa'
    finally:
        pub_services.unidades = None


# --- Editor y formularios ---

def test_editor_y_formularios_incluyen_tarjeta_unidad():
    editor = (RAIZ / 'templates' / '_editor_rico.html').read_text(encoding='utf-8')
    assert 'data-comando="unidad"' in editor
    assert '_unidad_modal' in editor
    assert 'unidad-tarjeta' in editor
    assert 'unidad-picker-item' in editor
    for nombre in ('publicaciones_pagina_form.html', 'publicaciones_post_form.html',
                   'publicaciones_convocatoria_form.html'):
        texto = (RAIZ / 'templates' / nombre).read_text(encoding='utf-8')
        assert 'unidades_url' in texto, nombre
    css = (RAIZ / 'static' / 'css' / 'custom.css').read_text(encoding='utf-8')
    assert '.unidad-tarjeta' in css
    assert '.unidad-picker-item' in css


def test_guardar_post_con_tarjeta_unidad_conserva_bloque(monkeypatch):
    restaurar = _con_proveedor(monkeypatch, [{
        'slug': 'hsfr', 'nombre': 'Hospital', 'tipo': 'Hospital General',
        'categoria': 'fisica', 'foto': 'hsfr.jpg',
    }])
    pub_services.paginas = FakeCollection()
    pub_services.posts = FakeCollection()
    pub_services.categorias = FakeCollection()
    pub_services.convocatorias = FakeCollection()
    try:
        app = _crear_app()
        with app.test_client() as cliente:
            _entrar(cliente, 'administrador')
            r = cliente.post('/tablero/publicaciones/posts/nuevo', data={
                'titulo': 'Post con unidad',
                'slug': '',
                'resumen': '',
                'estado': 'borrador',
                'fecha_programada': '',
                'imagen_destacada': '',
                'cuerpo_html': CARD,
            })
            assert r.status_code == 302
            contenido = pub_services.posts.docs[0]['contenido']
            assert 'unidad-tarjeta' in contenido
            assert '/static/uploads/unidades/hsfr.jpg' in contenido
            assert 'Título del autor' in contenido
    finally:
        restaurar()
        pub_services.paginas = pub_services.posts = None
        pub_services.categorias = pub_services.convocatorias = None
