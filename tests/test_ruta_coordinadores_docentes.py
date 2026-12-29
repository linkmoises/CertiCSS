"""
La página de coordinadores docentes vive bajo /nosotros, como la imagen
del médico: su URL pública es /nosotros/coordinadores-docentes. Todos los
enlaces del sitio se generan con url_for('docentes'), así que cambian solos
al mover la ruta; la URL antigua redirige (301) a la nueva para no romper
enlaces ya compartidos.
"""
import os
import re
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


class TestRutaCoordinadoresDocentes(unittest.TestCase):

    def test_docentes_queda_bajo_nosotros(self):
        src = read(os.path.join(ROOT, 'app.py'))
        self.assertRegex(
            src,
            r"@app\.route\('/nosotros/coordinadores-docentes'\)\s*\ndef docentes\(\)",
        )

    def test_url_antigua_redirige_a_la_nueva(self):
        src = read(os.path.join(ROOT, 'app.py'))
        self.assertRegex(
            src,
            r"@app\.route\('/coordinadores-docentes'\)\s*\ndef docentes_redirect\(\)",
        )
        self.assertIn("redirect(url_for('docentes'), code=301)", src)

    def test_enlaces_siguen_usando_el_endpoint_docentes(self):
        """Comportamiento previo intacto: las plantillas no cambian; url_for
        genera la nueva URL automáticamente."""
        for name in ('_navbar_publico.html', 'nosotros.html', 'home.html'):
            with self.subTest(template=name):
                html = read(os.path.join(ROOT, 'templates', name))
                self.assertIn("url_for('docentes')", html)


if __name__ == '__main__':
    unittest.main()
