"""Listas admin de publicaciones: enlace a la vista pública cuando el
contenido es visible, columna «Fecha» en posts y pie con paginación y
resumen como en la lista de eventos (20 por página)."""
import os
import sys
from datetime import date, datetime

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest

from app.publicaciones import services as pub_services
from test_publicaciones_posts import FakeCollection, _crear_app, _entrar


@pytest.fixture()
def cliente(monkeypatch):
    pub_services.paginas = FakeCollection()
    pub_services.posts = FakeCollection()
    pub_services.categorias = FakeCollection()
    pub_services.convocatorias = FakeCollection()
    for modulo in ('admin_posts', 'admin', 'admin_convocatorias'):
        try:
            import importlib
            mod = importlib.import_module(f'app.publicaciones.{modulo}')
            monkeypatch.setattr(mod, 'log_event', lambda mensaje: None)
        except Exception:
            pass
    app = _crear_app()
    with app.test_client() as client:
        _entrar(client, 'administrador')
        yield client
    pub_services.paginas = pub_services.posts = None
    pub_services.categorias = pub_services.convocatorias = None


def _texto(respuesta):
    return respuesta.get_data(as_text=True)


def _sembrar_posts(cantidad, estado='publicado', prefijo='Post'):
    for i in range(1, cantidad + 1):
        pub_services.posts.insert_one({
            'titulo': f'{prefijo} {i:02d}', 'slug': f'post-{i:02d}',
            'resumen': '', 'contenido': '<p>x</p>', 'estado': estado,
            'fecha_programada': None, 'categoria_ids': [],
        })


# --- Posts: enlace público, Fecha y paginación ---

def test_posts_slug_enlazado_solo_si_es_publico(cliente):
    _sembrar_posts(1)
    pub_services.posts.insert_one({
        'titulo': 'Borrador X', 'slug': 'borrador-x', 'resumen': '',
        'contenido': '<p>x</p>', 'estado': 'borrador',
        'fecha_programada': None, 'categoria_ids': [],
    })
    cuerpo = _texto(cliente.get('/tablero/publicaciones/posts'))
    assert 'href="/prensa/post-01"' in cuerpo
    assert 'target="_blank"' in cuerpo
    assert '/prensa/borrador-x' in cuerpo
    assert 'href="/prensa/borrador-x"' not in cuerpo


def test_posts_columna_fecha_y_paginacion_con_resumen(cliente):
    _sembrar_posts(25)
    cuerpo1 = _texto(cliente.get('/tablero/publicaciones/posts'))
    assert 'Post 01' in cuerpo1 and 'Post 21' not in cuerpo1
    assert 'Fecha programada' not in cuerpo1
    assert '>Fecha</th>' in cuerpo1
    assert 'posts en total' in cuerpo1 and '25' in cuerpo1
    assert 'Página 1 de 2' in cuerpo1
    assert 'page=2' in cuerpo1 and 'Siguiente' in cuerpo1

    cuerpo2 = _texto(cliente.get('/tablero/publicaciones/posts?page=2'))
    assert 'Post 21' in cuerpo2 and 'Post 01' not in cuerpo2
    assert 'Página 2 de 2' in cuerpo2
    assert 'page=1' in cuerpo2 and 'Anterior' in cuerpo2


def test_posts_paginacion_conserva_filtros(cliente):
    _sembrar_posts(25)
    _sembrar_posts(3, estado='borrador', prefijo='Oculto')
    cuerpo = _texto(cliente.get('/tablero/publicaciones/posts?estado=publicado&page=2'))
    assert 'Página 2 de 2' in cuerpo
    assert 'estado=publicado' in cuerpo


def test_posts_ordenados_por_fecha_descendente(cliente):
    for titulo, slug, fecha in [
        ('Alfa antiguo', 'alfa-antiguo', datetime(2026, 1, 5, 9, 0)),
        ('Zeta reciente', 'zeta-reciente', datetime(2026, 3, 20, 9, 0)),
        ('Medio actual', 'medio-actual', datetime(2026, 2, 10, 9, 0)),
        ('Sin fecha', 'sin-fecha', None),
    ]:
        pub_services.posts.insert_one({
            'titulo': titulo, 'slug': slug, 'resumen': '',
            'contenido': '<p>x</p>', 'estado': 'publicado',
            'fecha_programada': fecha, 'categoria_ids': [],
        })
    cuerpo = _texto(cliente.get('/tablero/publicaciones/posts'))
    assert (cuerpo.index('Zeta reciente')
            < cuerpo.index('Medio actual')
            < cuerpo.index('Alfa antiguo')
            < cuerpo.index('Sin fecha'))


# --- Páginas ---

def test_paginas_url_enlazada_solo_si_publicada_y_pie(cliente):
    for slug, titulo, estado in [('mi-pagina', 'Mi pagina', 'publicada'),
                                 ('borrador-pag', 'Borrador pag', 'borrador')]:
        pub_services.paginas.insert_one({
            'titulo': titulo, 'slug': slug, 'contenido': '<p>x</p>',
            'estado': estado, 'padre_tipo': '', 'padre_id': '',
            'padre_seccion': '', 'padre_clave': '', 'orden': 0,
        })
    cuerpo = _texto(cliente.get('/tablero/publicaciones/paginas'))
    assert 'href="/mi-pagina"' in cuerpo
    assert 'href="/borrador-pag"' not in cuerpo
    assert 'páginas en total' in cuerpo
    assert 'Página 1 de 1' in cuerpo


# --- Convocatorias ---

def test_convocatorias_slug_enlazado_y_paginacion(cliente):
    for i in range(1, 22):
        pub_services.convocatorias.insert_one({
            'titulo': f'Conv {i:02d}', 'slug': f'conv-{i:02d}', 'resumen': '',
            'contenido': '<p>x</p>', 'estado': 'publicada',
            'fecha_apertura': date(2026, 1, 1), 'fecha_cierre': date(2026, 2, 1),
            'fecha_examen': None, 'documentos': [],
        })
    cuerpo1 = _texto(cliente.get('/tablero/publicaciones/convocatorias'))
    assert 'href="/docencia/convocatorias/conv-01"' in cuerpo1
    assert 'Conv 01' in cuerpo1 and 'Conv 21' not in cuerpo1
    assert 'convocatorias en total' in cuerpo1
    assert 'Página 1 de 2' in cuerpo1

    cuerpo2 = _texto(cliente.get('/tablero/publicaciones/convocatorias?page=2'))
    assert 'Conv 21' in cuerpo2 and 'Página 2 de 2' in cuerpo2
