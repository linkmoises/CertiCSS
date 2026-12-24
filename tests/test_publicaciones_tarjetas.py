"""Las vistas admin de publicaciones usan una única tarjeta contenedora
integrada como en /tablero/eventos: header, filtros y tabla (listas) o
título, mensajes y formulario (formularios) dentro de la misma Card."""
import unittest
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parent.parent / 'templates'

LISTAS = [
    'publicaciones_paginas.html',
    'publicaciones_posts.html',
    'publicaciones_convocatorias.html',
    'publicaciones_categorias.html',
]

FORMULARIOS = [
    ('publicaciones_pagina_form.html', 'form-pagina'),
    ('publicaciones_post_form.html', 'form-post'),
    ('publicaciones_convocatoria_form.html', 'form-convocatoria'),
    ('publicaciones_categoria_form.html', 'form-categoria'),
]

CARD_LISTA = 'bg-white border border-gray-200 rounded-xl shadow-sm overflow-hidden'
WRAPPER_EVENTOS = '-m-1.5 overflow-x-auto'
HEADER_EVENTOS = 'px-6 py-4 grid gap-3 md:flex md:justify-between md:items-center border-b border-gray-200'
CARD_FORM = 'bg-white border border-gray-200 rounded-xl p-4 sm:p-7'
TARJETA_INTERNA_VIEJA = 'bg-white border shadow-sm rounded-xl dark:bg-neutral-900 dark:border-neutral-800 p-6'


def leer(nombre):
    return (TEMPLATES / nombre).read_text(encoding='utf-8')


class TestTarjetasListas(unittest.TestCase):
    def test_lista_usa_tarjeta_contenedora_de_eventos(self):
        for nombre in LISTAS:
            with self.subTest(plantilla=nombre):
                texto = leer(nombre)
                self.assertIn(CARD_LISTA, texto)
                self.assertIn(WRAPPER_EVENTOS, texto)
                self.assertIn(HEADER_EVENTOS, texto)
                # Título y tabla viven dentro de la tarjeta.
                self.assertLess(texto.index(CARD_LISTA), texto.index('<h2'))
                self.assertLess(texto.index('<h2'), texto.index('<table'))
                self.assertIn('<table', texto)

    def test_posts_filtros_dentro_de_la_tarjeta(self):
        texto = leer('publicaciones_posts.html')
        filtros = 'px-6 py-4 border-b border-gray-200 bg-gray-50'
        self.assertIn(filtros, texto)
        # La franja de filtros va tras el header y antes de la tabla,
        # y ya no es una tarjeta separada.
        self.assertLess(texto.index(CARD_LISTA), texto.index(filtros))
        self.assertLess(texto.index(filtros), texto.index('<table'))
        self.assertNotIn(
            'mb-5 bg-white border shadow-sm rounded-xl', texto)


class TestTarjetasFormularios(unittest.TestCase):
    def test_formulario_usa_tarjeta_contenedora_de_evento(self):
        for nombre, form_id in FORMULARIOS:
            with self.subTest(plantilla=nombre):
                texto = leer(nombre)
                self.assertIn(CARD_FORM, texto)
                # Título y formulario dentro de la misma tarjeta.
                self.assertLess(texto.index(CARD_FORM), texto.index('<h2'))
                self.assertLess(texto.index('<h2'), texto.index(f'id="{form_id}"'))
                # La antigua tarjeta interna del form desaparece.
                self.assertNotIn(TARJETA_INTERNA_VIEJA, texto)


class TestListadoPaginasConsistente(unittest.TestCase):
    def test_url_de_la_pagina_dentro_de_la_columna_titulo(self):
        texto = leer('publicaciones_paginas.html')
        # La URL ya no tiene columna aparte ni se duplica el slug debajo
        # del título: vive en la misma celda que el título, como posts y
        # convocatorias.
        self.assertNotIn('URL pública', texto)
        self.assertNotIn('>/{{ p.slug }}<', texto)
        self.assertIn('href="{{ p.url_publica }}"', texto)
        self.assertIn('{{ p.url_publica }}</a>', texto)
        self.assertIn("{% if p.estado == 'publicada' %}<a href=\"{{ p.url_publica }}\"", texto)


class TestFooterDelContenido(unittest.TestCase):
    def test_footer_dentro_del_contenedor_con_offset(self):
        # Como en eventos.html: el include del footer va dentro del
        # contenedor con lg:ps-64 (tras la tarjeta), no a todo ancho
        # después de cerrarlo; si va fuera, el © y la versión se
        # desalanean respecto a la tarjeta.
        import re
        nombres = LISTAS + [n for n, _ in FORMULARIOS]
        patron = re.compile(
            r"tablero-footer\.html' %\}\s*\n\s*</div>\s*\n\s*</div>")
        for nombre in nombres:
            with self.subTest(plantilla=nombre):
                self.assertRegex(leer(nombre), patron)


if __name__ == '__main__':
    unittest.main()
