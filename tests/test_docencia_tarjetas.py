"""
Tests de las tarjetas condicionales de la sección pública /docencia.

Verifica:
- La tarjeta Normativa enlaza a la página publicada «normativa» y solo
  aparece si esa página está publicada (borrador o ausente: sin tarjeta).
- La tarjeta Convocatorias enlaza al listado público /docencia/convocatorias
  y solo aparece si existe al menos una convocatoria publicada.
- Sin colecciones inicializadas (paginas/convocatorias en None) ninguna
  tarjeta se muestra y la página no falla.

Sin MongoDB real: colecciones falsas en memoria, igual que
tests/test_publicaciones_publico.py.
Ejecutar:  python tests/test_docencia_tarjetas.py
"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.publicaciones import services as pub_services
from app.publicaciones.services import tarjetas_docencia

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


class FakeCursor(list):
    def sort(self, *args, **kwargs):
        return self


class FakeCollection:
    def __init__(self):
        self.docs = []

    def find_one(self, query=None, *args, **kwargs):
        for doc in self.docs:
            if all(doc.get(k) == v for k, v in (query or {}).items()):
                return doc
        return None

    def find(self, query=None, *args, **kwargs):
        return FakeCursor(
            d for d in self.docs
            if all(d.get(k) == v for k, v in (query or {}).items()))


def _con_colecciones(paginas_docs, convocatorias_docs):
    pub_services.paginas = FakeCollection()
    pub_services.paginas.docs = list(paginas_docs)
    pub_services.convocatorias = FakeCollection()
    pub_services.convocatorias.docs = list(convocatorias_docs)


def _pagina_normativa(estado):
    return {
        '_id': 'pag-normativa',
        'titulo': 'Normativa',
        'slug': 'normativa',
        'estado': estado,
        'padre_clave': 'seccion:docencia',
        'padre_tipo': 'seccion',
        'padre_id': '',
        'padre_seccion': 'docencia',
    }


def _convocatoria(estado):
    return {'slug': 'conv-01', 'titulo': 'Convocatoria 2026', 'estado': estado}


def test_sin_contenido_no_hay_tarjetas():
    _con_colecciones([], [])
    assert tarjetas_docencia() == {'normativa_url': None, 'convocatorias_url': None}


def test_colecciones_sin_inicializar_no_hay_tarjetas():
    pub_services.paginas = None
    pub_services.convocatorias = None
    assert tarjetas_docencia() == {'normativa_url': None, 'convocatorias_url': None}


def test_normativa_solo_si_esta_publicada():
    _con_colecciones([_pagina_normativa('borrador')], [])
    assert tarjetas_docencia()['normativa_url'] is None

    _con_colecciones([_pagina_normativa('publicada')], [])
    assert tarjetas_docencia()['normativa_url'] == '/docencia/normativa'


def test_convocatorias_solo_si_hay_publicadas():
    _con_colecciones([], [_convocatoria('borrador')])
    assert tarjetas_docencia()['convocatorias_url'] is None

    _con_colecciones([], [_convocatoria('publicada')])
    assert tarjetas_docencia()['convocatorias_url'] == '/docencia/convocatorias'


def test_plantilla_y_ruta_enlazan_las_tarjetas():
    fuente_tpl = open(os.path.join(RAIZ, 'templates', 'docencia.html'),
                      encoding='utf-8').read()
    fuente_app = open(os.path.join(RAIZ, 'app.py'), encoding='utf-8').read()
    assert 'tarjetas.normativa_url' in fuente_tpl
    assert 'tarjetas.convocatorias_url' in fuente_tpl
    assert 'href="#"' not in fuente_tpl
    assert 'tarjetas_docencia()' in fuente_app


def test_navbar_docencia_desplegable_condicional():
    navbar = open(os.path.join(RAIZ, 'templates', '_navbar_publico.html'),
                  encoding='utf-8').read()
    fuente_app = open(os.path.join(RAIZ, 'app.py'), encoding='utf-8').read()
    # Mismo estilo de dropdown que «Nosotros» y entradas condicionales
    assert 'css-navbar__item--desplegable' in navbar
    assert 'id="submenu-docencia"' in navbar
    assert 'paginas_docencia' in navbar
    assert 'tarjetas.convocatorias_url' in navbar
    # El navbar se usa en todo el sitio: menú y tarjetas llegan por context processor
    assert '@app.context_processor' in fuente_app


def _main():
    pruebas = [(n, f) for n, f in sorted(globals().items())
               if n.startswith('test_') and callable(f)]
    for nombre, fn in pruebas:
        fn()
        print(f'OK {nombre}')
    print(f'{len(pruebas)} pruebas superadas')


if __name__ == '__main__':
    _main()
