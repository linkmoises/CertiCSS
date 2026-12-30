"""
Las páginas públicas llevan la rayita institucional amarilla (#efb93f, el
amarillo del Edificio de Docencia) antes del eyebrow azul, y el subtítulo
bajo el h1 en gris-500 para no confundirlo con el contenido (gris-700).
"""
import os
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
TEMPLATES = os.path.join(ROOT, 'templates')

# Páginas públicas con el patrón editorial eyebrow azul + h1.
PUBLIC_TEMPLATES = [
    'catalogo.html',
    'catalogo_abiertos.html',
    'catalogo_region.html',
    'catalogo_mapa.html',
    'catalogo_unidad.html',
    'catalogo_unidades.html',
    'catalogo_unidades_administrativas.html',
    'coordinadores.html',
    'nosotros.html',
    'politica_privacidad.html',
    'imagen_del_medico.html',
    'vision_mision_odontologo.html',
    'hospitales_formadores.html',
    'docencia.html',
    'investigacion.html',
]

# De ellas, las que además tienen subtítulo bajo el h1.
CON_SUBTITULO = [n for n in PUBLIC_TEMPLATES
                 if n not in ('imagen_del_medico.html', 'vision_mision_odontologo.html',
                              'docencia.html', 'investigacion.html')]

EYEBROW_TEXT = {
    'catalogo.html': 'Catálogo',
    'catalogo_abiertos.html': 'Catálogo',
    'catalogo_region.html': 'Catálogo regional',
    'catalogo_mapa.html': 'Catálogo regional',
    'catalogo_unidad.html': 'Unidad ejecutora',
    'catalogo_unidades.html': 'Unidades ejecutoras',
    'catalogo_unidades_administrativas.html': 'Unidades administrativas',
    'coordinadores.html': 'Directorio',
    'nosotros.html': 'Institucional',
    'politica_privacidad.html': 'Legal',
    'imagen_del_medico.html': 'Nosotros',
    'vision_mision_odontologo.html': 'Nosotros',
    'hospitales_formadores.html': 'Nosotros',
    'docencia.html': 'DENADOI',
    'investigacion.html': 'DENADOI',
}


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


class TestRayitaInstitucional(unittest.TestCase):

    def test_clases_definidas_en_custom_css(self):
        css = read(os.path.join(ROOT, 'static', 'css', 'custom.css'))
        self.assertIn('.rayita-institucional', css)
        self.assertIn('#efb93f', css)
        # El azul del eyebrow es el azul de la barra del navbar (#002e63).
        self.assertIn('.css-navbar {', css)
        self.assertIn('background-color: #002e63', css)
        self.assertRegex(css, r'\.eyebrow-institucional\s*\{[^}]*color:\s*#002e63')

    def test_rayita_entre_eyebrow_y_titulo_en_todas_las_publicas(self):
        for name, text in EYEBROW_TEXT.items():
            with self.subTest(template=name):
                html = read(os.path.join(TEMPLATES, name))
                # Eyebrow en el azul institucional, con su texto intacto.
                eyebrow = f'tracking-wide eyebrow-institucional">{text}</p>'
                self.assertIn(eyebrow, html)
                # La rayita ya no va antes del texto: va entre eyebrow y h1.
                self.assertNotIn(
                    'text-blue-600"><span class="rayita-institucional"', html)
                i_span = html.index('<span class="rayita-institucional"',
                                    html.index(eyebrow))
                self.assertLess(html.index(eyebrow), i_span)
                self.assertLess(i_span, html.index('<h1', i_span))

    def test_secciones_del_landing_con_eyebrow_rayita_y_h2(self):
        html = read(os.path.join(TEMPLATES, 'home.html'))
        esperados = [
            ('Agenda', 'Próximos eventos'),
            ('Agenda', 'Eventos recientes'),
            ('Formación', 'Educación continua en salud'),
            ('Unidades ejecutoras', 'Docencias'),
            ('Unidades administrativas', 'Actividades docentes'),
        ]
        for eyebrow_text, titulo in esperados:
            with self.subTest(titulo=titulo):
                eyebrow = (
                    'tracking-wide eyebrow-institucional">'
                    f'{eyebrow_text}</p>')
                self.assertIn(eyebrow, html)
                i_eyebrow = html.index(eyebrow)
                i_span = html.index(
                    '<span class="rayita-institucional"', i_eyebrow)
                titulo_html = (
                    'leading-tight text-gray-900">'
                    f'{titulo}</h2>')
                self.assertIn(titulo_html, html)
                i_titulo = html.index(titulo_html, i_span)
                self.assertLess(i_eyebrow, i_span)
                self.assertLess(i_span, i_titulo)

    def test_subtitulo_del_h1_en_gris_500(self):
        for name in CON_SUBTITULO:
            with self.subTest(template=name):
                html = read(os.path.join(TEMPLATES, name))
                self.assertIn('mt-2 text-lg text-gray-500 dark:text-neutral-400', html)
                self.assertNotIn('mt-2 text-lg text-gray-600 dark:text-neutral-400', html)


if __name__ == '__main__':
    unittest.main()
