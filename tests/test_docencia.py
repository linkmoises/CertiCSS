"""
Sección /docencia: página pública con el patrón editorial (eyebrow, rayita,
h1 con su texto de contexto) y su ítem en el menú principal, entre Nosotros
y Revista.
"""
import os
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


class TestDocencia(unittest.TestCase):

    def test_ruta_docencia(self):
        src = read(os.path.join(ROOT, 'app.py'))
        self.assertIn("@app.route('/docencia')", src)
        self.assertIn("def docencia():", src)
        self.assertIn("render_template('docencia.html')", src)

    def test_pagina_con_titulo_outline_y_contenido(self):
        html = read(os.path.join(ROOT, 'templates', 'docencia.html'))
        # Mismo chrome público que las demás páginas editoriales.
        self.assertIn("{% include '_navbar_publico.html' %}", html)
        self.assertIn("{% include '_hero_fondo.html' %}", html)
        self.assertIn("{% include '_footer_oscuro.html' %}", html)
        self.assertIn('eyebrow-institucional', html)
        self.assertIn('class="rayita-institucional"', html)
        self.assertIn('>Docencia</h1>', html)
        # Sin subtítulo bajo el h1: el cuerpo corto ya introduce la sección.
        self.assertNotIn('mt-2 text-lg text-gray-500 dark:text-neutral-400', html)
        texto = ' '.join(html.split())
        # Contenido provisto, fragmentos representativos de cada párrafo.
        self.assertIn(
            'coordina y supervisa los procesos de formación, capacitación y '
            'desarrollo académico del personal de salud', texto)
        self.assertIn(
            'promueve la planificación académica, el fortalecimiento de las '
            'competencias profesionales', texto)
        self.assertIn(
            'información sobre la normativa institucional, los programas de '
            'formación, las convocatorias', texto)

    def test_aside_corto_para_que_el_sticky_tenga_recorrido(self):
        """El aside debe poder pegarse: la cita vive en el artículo y la
        tarjeta del aside queda más baja que el artículo (si la tarjeta es
        más alta, el sticky no tiene recorrido y se va con la página)."""
        html = read(os.path.join(ROOT, 'templates', 'docencia.html'))
        aside = html[html.index('<aside'):]
        self.assertIn('lg:sticky lg:top-24', aside)
        self.assertNotIn('<blockquote', aside)
        # La cita destacada sigue presente, dentro del artículo.
        self.assertLess(html.index('<blockquote'), html.index('</article>'))

    def test_tarjetas_normativa_y_convocatorias(self):
        html = read(os.path.join(ROOT, 'templates', 'docencia.html'))
        texto = ' '.join(html.split())
        # Dos tarjetas completas clicables, ambas placeholder por ahora.
        self.assertEqual(html.count('href="#"'), 2)
        self.assertEqual(html.count('tarjeta-institucional group'), 2)
        self.assertIn('grid-cols-1 md:grid-cols-2', html)
        # Normativa primero, Convocatorias después, con icono y descripción.
        self.assertLess(texto.index('Normativa'), texto.index('Convocatorias'))
        self.assertIn(
            'Consulta los reglamentos, resoluciones, disposiciones y documentos '
            'oficiales que regulan los procesos de docencia y formación médica '
            'en la Caja de Seguro Social.', texto)
        self.assertIn(
            'Consulta las convocatorias oficiales de plazas para programas de '
            'internado y residencias médicas, así como sus requisitos, '
            'cronogramas y resultados.', texto)
        self.assertIn('M12 3v18', html)  # icono scale
        self.assertIn('<rect width="8" height="4" x="8" y="2"', html)  # clipboard-list
        self.assertEqual(html.count('tarjeta-flecha'), 2)
        # Hover y focus visibles definidos en el CSS del sitio.
        css = read(os.path.join(ROOT, 'static', 'css', 'custom.css'))
        self.assertIn('.tarjeta-institucional:hover', css)
        self.assertIn('.tarjeta-institucional:focus-visible', css)

    def test_item_en_el_menu_principal(self):
        navbar = read(os.path.join(ROOT, 'templates', '_navbar_publico.html'))
        self.assertIn("url_for('docencia')", navbar)
        self.assertIn('>Docencia</a>', navbar)
        # Entre Nosotros y Revista; el submenú de Nosotros se mantiene.
        self.assertLess(navbar.index("url_for('nosotros')"),
                        navbar.index("url_for('docencia')"))
        self.assertLess(navbar.index("url_for('docencia')"),
                        navbar.index('revistamedicacss.edu.pa'))
        self.assertIn('id="submenu-nosotros"', navbar)


if __name__ == '__main__':
    unittest.main()
