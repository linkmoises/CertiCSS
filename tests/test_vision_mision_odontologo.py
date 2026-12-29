"""
Página estática «Visión y misión del odontólogo» bajo /nosotros, con el
mismo patrón editorial de «La imagen del médico» y su ítem en el submenú
de Nosotros, debajo de esa página.
"""
import os
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


class TestVisionMisionOdontologo(unittest.TestCase):

    def test_ruta_bajo_nosotros(self):
        src = read(os.path.join(ROOT, 'app.py'))
        self.assertIn("@app.route('/nosotros/vision-mision-odontologo', methods=['GET'])", src)
        self.assertIn("def vision_mision_odontologo():", src)
        self.assertIn("render_template('vision_mision_odontologo.html')", src)

    def test_pagina_con_chrome_y_contenido(self):
        html = read(os.path.join(ROOT, 'templates', 'vision_mision_odontologo.html'))
        # Mismo chrome público que La imagen del médico.
        self.assertIn("{% include '_navbar_publico.html' %}", html)
        self.assertIn("{% include '_hero_fondo.html' %}", html)
        self.assertIn("{% include '_footer_oscuro.html' %}", html)
        self.assertIn('eyebrow-institucional', html)
        self.assertIn('class="rayita-institucional"', html)
        self.assertIn('>Visión y misión del odontólogo</h1>', html)
        # Ambas secciones, en orden, con ancla propia.
        self.assertIn('id="vision"', html)
        self.assertIn('id="mision"', html)
        self.assertLess(html.index('id="vision"'), html.index('id="mision"'))
        # Contenido provisto, fragmentos representativos de cada párrafo
        # (sobre el texto con los saltos de línea colapsados, como lo ve el navegador).
        texto = ' '.join(html.split())
        self.assertIn('futuro líder en salud bucodental', texto)
        self.assertIn('pensamiento crítico, el trabajo interdisciplinario y la mejora continua', texto)
        self.assertIn('educación médica continuada', texto)
        self.assertIn('atención odontológica integral, ética y basada en evidencia científica', texto)
        self.assertIn('contextos vulnerables', texto)
        self.assertIn('equipos multidisciplinarios', texto)

    def test_submenu_debajo_de_la_imagen_del_medico(self):
        navbar = read(os.path.join(ROOT, 'templates', '_navbar_publico.html'))
        self.assertIn("url_for('vision_mision_odontologo')", navbar)
        self.assertIn('Visión y misión del odontólogo', navbar)
        # Debajo de La imagen del médico; Coordinadores Docentes abre el submenú.
        self.assertLess(navbar.index("url_for('docentes')"),
                        navbar.index("url_for('imagen_del_medico')"))
        self.assertLess(navbar.index("url_for('imagen_del_medico')"),
                        navbar.index("url_for('vision_mision_odontologo')"))


if __name__ == '__main__':
    unittest.main()
