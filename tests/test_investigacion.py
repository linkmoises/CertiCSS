"""
Sección /investigacion: misma estructura editorial que /docencia
(eyebrow, rayita, h1 con outline, artículo con cita y aside sticky),
todavía sin tarjetas de acceso, enlazada desde el menú principal
entre Docencia y Revista.
"""
import os
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


class TestInvestigacion(unittest.TestCase):

    def test_ruta_investigacion(self):
        src = read(os.path.join(ROOT, 'app.py'))
        self.assertIn("@app.route('/investigacion')", src)
        self.assertIn("def investigacion():", src)
        self.assertIn("render_template('investigacion.html')", src)

    def test_pagina_con_titulo_outline_y_contenido(self):
        html = read(os.path.join(ROOT, 'templates', 'investigacion.html'))
        self.assertIn("{% include '_navbar_publico.html' %}", html)
        self.assertIn("{% include '_hero_fondo.html' %}", html)
        self.assertIn("{% include '_footer_oscuro.html' %}", html)
        self.assertIn('eyebrow-institucional', html)
        self.assertIn('class="rayita-institucional"', html)
        self.assertIn('>Investigación</h1>', html)
        # Sin subtítulo bajo el h1: el cuerpo corto ya introduce la sección.
        self.assertNotIn('mt-2 text-lg text-gray-500 dark:text-neutral-400', html)
        texto = ' '.join(html.split())
        self.assertIn(
            'La investigación científica constituye un componente fundamental '
            'para el fortalecimiento de los servicios de salud', texto)
        self.assertIn(
            'promueve y coordina el desarrollo de la investigación en la '
            'Caja de Seguro Social', texto)
        self.assertIn(
            'articulación de las instancias responsables de la evaluación '
            'ética y científica de los proyectos', texto)
        self.assertIn(
            'información sobre las normativas, estructuras de apoyo, comités '
            'y programas destinados al fortalecimiento de la investigación '
            'institucional', texto)

    def test_tarjeta_normativa_condicional(self):
        html = read(os.path.join(ROOT, 'templates', 'investigacion.html'))
        # Solo la tarjeta Normativa, condicional a la pagina publicada; sin
        # placeholder en el segundo espacio.
        self.assertIn('tarjetas_investigacion.normativa_url', html)
        self.assertEqual(html.count('tarjeta-institucional group'), 1)
        self.assertEqual(html.count('href="#"'), 0)

    def test_aside_corto_para_que_el_sticky_tenga_recorrido(self):
        html = read(os.path.join(ROOT, 'templates', 'investigacion.html'))
        aside = html[html.index('<aside'):]
        self.assertIn('lg:sticky lg:top-24', aside)
        self.assertNotIn('<blockquote', aside)
        self.assertLess(html.index('<blockquote'), html.index('</article>'))

    def test_item_en_el_menu_principal(self):
        navbar = read(os.path.join(ROOT, 'templates', '_navbar_publico.html'))
        self.assertIn("url_for('investigacion')", navbar)
        self.assertIn('>Investigación</a>', navbar)
        self.assertLess(navbar.index("url_for('docencia')"),
                        navbar.index("url_for('investigacion')"))
        self.assertLess(navbar.index("url_for('investigacion')"),
                        navbar.index('revistamedicacss.edu.pa'))
        self.assertIn('id="submenu-nosotros"', navbar)


if __name__ == '__main__':
    unittest.main()
