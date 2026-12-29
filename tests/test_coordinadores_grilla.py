"""
La grilla de coordinadores separa a los regionales del resto: en desktop
los regionales van de 3 en fila y los demás de 4; en móvil ambos de 2.
"""
import os
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


class TestCoordinadoresGrilla(unittest.TestCase):

    def test_backend_separa_regionales_del_resto(self):
        src = read(os.path.join(ROOT, 'app.py'))
        self.assertIn(
            "coordinadores_regionales = [c for c in coordinadores "
            "if c.get('rol') == 'coordinador-regional']",
            src,
        )
        self.assertIn(
            "coordinadores_resto = [c for c in coordinadores "
            "if c.get('rol') != 'coordinador-regional']",
            src,
        )
        self.assertIn('coordinadores_regionales=coordinadores_regionales', src)
        self.assertIn('coordinadores_resto=coordinadores_resto', src)

    def test_grillas_regionales_de_3_y_resto_de_4_en_desktop(self):
        html = read(os.path.join(ROOT, 'templates', 'coordinadores.html'))
        self.assertIn('grid-cols-2 md:grid-cols-3', html)
        self.assertIn('grid-cols-2 md:grid-cols-4', html)
        # Los regionales van primero, aparte del resto.
        self.assertLess(
            html.index('grid-cols-2 md:grid-cols-3'),
            html.index('grid-cols-2 md:grid-cols-4'),
        )
        self.assertIn('Coordinadores Regionales', html)
        self.assertIn('Subdirectores y Coordinadores Locales', html)
        # Cada grilla itera su propia lista ya separada en el backend.
        self.assertIn('{% for coordinador in coordinadores_regionales %}', html)
        self.assertIn('{% for coordinador in coordinadores_resto %}', html)

    def test_toc_incluye_las_dos_subsecciones(self):
        html = read(os.path.join(ROOT, 'templates', 'coordinadores.html'))
        # La TOC baja un nivel: regionales y resto, con ancla en cada subtítulo.
        self.assertIn('href="#coordinadores-regionales"', html)
        self.assertIn('href="#subdirectores-y-coordinadores-locales"', html)
        self.assertIn('id="coordinadores-regionales"', html)
        self.assertIn('id="subdirectores-y-coordinadores-locales"', html)
        self.assertLess(html.index('href="#coordinadores"'),
                        html.index('href="#coordinadores-regionales"'))
        self.assertLess(html.index('href="#coordinadores-regionales"'),
                        html.index('href="#subdirectores-y-coordinadores-locales"'))

    def test_subtitulos_con_lead_y_titulo_sin_huerfano(self):
        html = read(os.path.join(ROOT, 'templates', 'coordinadores.html'))
        # El título de sección ya no queda huérfano: slogan fuera, lead dentro.
        self.assertNotIn('Fortaleciendo la Educación Continua en el Territorio Nacional', html)
        self.assertIn('reunidos por nivel de coordinación', html)
        # Cada subtítulo lleva su texto de contexto antes de la grilla.
        self.assertIn(
            'responsables de la coordinación académica en cada región', html)
        self.assertIn(
            'de cada unidad ejecutora', html)
        self.assertLess(
            html.index('Coordinadores Regionales</h3>'),
            html.index('responsables de la coordinación académica en cada región'))
        self.assertLess(
            html.index('responsables de la coordinación académica en cada región'),
            html.index('grid-cols-2 md:grid-cols-3'))
        self.assertLess(
            html.index('Subdirectores y Coordinadores Locales</h3>'),
            html.index('grid-cols-2 md:grid-cols-4'))

    def test_tarjeta_conserva_foto_nombre_rol_y_unidad(self):
        """Comportamiento previo intacto: la tarjeta muestra lo mismo."""
        html = read(os.path.join(ROOT, 'templates', 'coordinadores.html'))
        self.assertIn('coordinador.foto_url', html)
        self.assertIn('coordinador.nombres', html)
        self.assertIn('coordinador.apellidos', html)
        self.assertIn('coordinador.rol_legible', html)
        self.assertIn("coordinador.unidad_ejecutora if coordinador.unidad_ejecutora else 'Unidad no asignada'", html)
        # El ancla del índice («Coordinadores Docentes») sigue existiendo.
        self.assertIn('id="coordinadores"', html)


if __name__ == '__main__':
    unittest.main()
