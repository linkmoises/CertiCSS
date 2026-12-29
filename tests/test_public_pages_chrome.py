"""
Public pages (same hero design as the landing) must share the institutional
chrome: css.gob.pa-style navbar, rotating hero background with dark overlay
and the dark footer below their existing footer.
"""
import os
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
TEMPLATES = os.path.join(ROOT, 'templates')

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
]


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


class TestPublicPagesChrome(unittest.TestCase):

    def test_plantillas_publicas_comparten_navbar_hero_y_footer(self):
        for name in PUBLIC_TEMPLATES:
            with self.subTest(template=name):
                html = read(os.path.join(TEMPLATES, name))
                self.assertIn("{% include '_navbar_publico.html' %}", html)
                self.assertIn("{% include '_hero_fondo.html' %}", html)
                self.assertIn("{% include '_footer_oscuro.html' %}", html)
                # Navbar antes del hero; footer oscuro debajo del footer actual.
                self.assertLess(
                    html.index('_navbar_publico.html'),
                    html.index('_hero_fondo.html'),
                )
                self.assertGreater(
                    html.index('_footer_oscuro.html'),
                    html.index('</footer>'),
                )
                # Sin el antiguo fondo de una sola capa.
                self.assertNotIn('bg-cover bg-center" style="background-image', html)
                self.assertNotIn('bg-cover bg-center"\n            style="background-image', html)
                # Hero alineado al ancho del landing (85rem).
                self.assertIn(
                    'hero-contenido max-w-[85rem] mx-auto px-4 sm:px-6 lg:px-8 py-24 md:py-24 relative z-10',
                    html,
                )
                self.assertNotIn('container mx-auto px-4 py-24 md:py-24', html)
                # CSS versionado y fuente Roboto para el navbar.
                self.assertIn("css/tailwind.css') }}?v={{ version }}", html)
                self.assertIn("css/custom.css') }}?v={{ version }}", html)
                self.assertIn('fonts.googleapis.com/css2?family=Roboto', html)
                # Script compartido del navbar/hero.
                self.assertIn("js/site-publico.js') }}?v={{ version }}", html)

    def test_landing_usa_los_mismos_parciales(self):
        html = read(os.path.join(TEMPLATES, 'home.html'))
        self.assertIn("{% include '_navbar_publico.html' %}", html)
        self.assertIn("{% include '_hero_fondo.html' %}", html)
        self.assertIn("{% include '_footer_oscuro.html' %}", html)
        self.assertIn("js/site-publico.js') }}?v={{ version }}", html)
        # El markup ya no está duplicado en la plantilla.
        self.assertNotIn('<header id="navbar-principal"', html)
        self.assertNotIn('<footer id="footer-oscuro-css"', html)

    def test_parciales_contienen_el_chrome_institucional(self):
        navbar = read(os.path.join(TEMPLATES, '_navbar_publico.html'))
        self.assertIn('id="navbar-principal"', navbar)
        self.assertIn('class="css-navbar__brand" href="{{ url_for(\'home\') }}"', navbar)
        self.assertIn('Departamento Nacional de Docencia e Investigación', navbar)
        self.assertIn('Caja de Seguro Social', navbar)
        # Enlaces reales disponibles en producción.
        self.assertIn("url_for('home')", navbar)
        self.assertIn("url_for('nosotros')", navbar)
        self.assertIn("url_for('docentes')", navbar)
        self.assertIn('Coordinadores Docentes', navbar)
        self.assertIn("url_for('imagen_del_medico')", navbar)
        # Coordinadores Docentes va primero en el submenú de Nosotros.
        self.assertLess(
            navbar.index("url_for('docentes')"),
            navbar.index("url_for('imagen_del_medico')"),
        )
        self.assertIn('https://revistamedicacss.edu.pa', navbar)
        self.assertIn('id="submenu-nosotros"', navbar)
        # Lo que aún no tiene enlace queda oculto dentro de un comentario.
        self.assertIn('{#', navbar)
        comentario = navbar[navbar.index('{#') : navbar.index('#}')]
        for oculto in ('Docencia', 'Investigación', 'Prensa', 'Contacto'):
            self.assertIn(oculto, comentario)

        hero = read(os.path.join(TEMPLATES, '_hero_fondo.html'))
        self.assertIn('auditorio-cidelas-dark.jpg', hero)
        self.assertIn('denadoi-4a.jpg', hero)
        self.assertLess(
            hero.index('auditorio-cidelas-dark.jpg'),
            hero.index('denadoi-4a.jpg'),
        )
        self.assertIn('hero-fondo__capa', hero)

        footer = read(os.path.join(TEMPLATES, '_footer_oscuro.html'))
        self.assertIn('id="footer-oscuro-css"', footer)
        self.assertIn('Departamento Nacional de Docencia e Investigación', footer)
        self.assertIn('+507-513-9746', footer)
        self.assertIn('href="tel:+5075139746"', footer)

    def test_hero_con_aire_inferior_compensado_por_la_curva(self):
        """Hero container has .hero-contenido with extra bottom padding for the curve."""
        for name in ['home.html'] + PUBLIC_TEMPLATES:
            with self.subTest(template=name):
                html = read(os.path.join(TEMPLATES, name))
                self.assertIn('hero-contenido max-w-[85rem]', html)
        css = read(os.path.join(ROOT, 'static', 'css', 'custom.css'))
        regla = css.split('.hero-contenido {', 1)[1].split('}', 1)[0]
        self.assertIn('padding-bottom: calc(6rem + 2vw)', regla)

    def test_ancho_ampliado_en_pantallas_grandes_solo_en_publicas(self):
        """Public pages widen to 96rem from 1600px; admin views stay untouched."""
        for name in ['home.html'] + PUBLIC_TEMPLATES:
            with self.subTest(template=name):
                html = read(os.path.join(TEMPLATES, name))
                self.assertIn('<body class="sitio-publico">', html)
        css = read(os.path.join(ROOT, 'static', 'css', 'custom.css'))
        self.assertIn('@media (min-width: 1600px) {', css)
        seg = css[css.index('@media (min-width: 1600px) {'):]
        self.assertIn('.sitio-publico .max-w-\\[85rem\\]', seg)
        self.assertIn('max-width: 96rem', seg)
        self.assertIn('.css-navbar__inner', seg)
        self.assertIn('.css-footer-oscuro__inner', seg)

    def test_paginas_de_texto_con_layout_editorial(self):
        """Nosotros y privacidad usan grid 8/4, max-w-prose y aside sticky."""
        for name in ('nosotros.html', 'politica_privacidad.html'):
            with self.subTest(template=name):
                html = read(os.path.join(TEMPLATES, name))
                self.assertIn('max-w-prose', html)
                self.assertIn('lg:grid-cols-12', html)
                self.assertIn('lg:col-span-8', html)
                self.assertIn('lg:col-span-4', html)
                self.assertIn('lg:sticky', html)
                self.assertIn('lg:top-24', html)
                self.assertIn('leading-relaxed', html)
        politica = read(os.path.join(TEMPLATES, 'politica_privacidad.html'))
        self.assertIn('En esta página', politica)
        for ancla in ('informacion', 'finalidad', 'consentimiento', 'seguridad',
                      'terceros', 'derechos', 'conservacion', 'cambios', 'contacto'):
            self.assertIn(f'id="{ancla}"', politica)
            self.assertIn(f'href="#{ancla}"', politica)

    def test_catalogos_publicos_con_encabezado_editorial(self):
        """Catalog pages share the editorial header (eyebrow + left title)."""
        catalogos = ('catalogo.html', 'catalogo_abiertos.html', 'catalogo_region.html',
                     'catalogo_mapa.html', 'catalogo_unidad.html', 'catalogo_unidades.html',
                     'catalogo_unidades_administrativas.html')
        for name in catalogos:
            with self.subTest(template=name):
                html = read(os.path.join(TEMPLATES, name))
                self.assertIn('max-w-prose', html)
                self.assertIn('uppercase tracking-wide eyebrow-institucional', html)
                self.assertIn('text-lg text-gray-500', html)

    def test_coordinadores_con_layout_editorial_y_toc(self):
        html = read(os.path.join(TEMPLATES, 'coordinadores.html'))
        self.assertIn('max-w-prose', html)
        self.assertIn('lg:grid-cols-12', html)
        self.assertIn('lg:col-span-8', html)
        self.assertIn('lg:sticky', html)
        self.assertIn('En esta página', html)
        self.assertIn('id="directorio"', html)
        self.assertIn('href="#coordinadores"', html)

    def test_pagina_la_imagen_del_medico(self):
        """Nueva página de solo texto, con el chrome público y la firma."""
        html = read(os.path.join(TEMPLATES, 'imagen_del_medico.html'))
        self.assertIn("{% include '_navbar_publico.html' %}", html)
        self.assertIn("{% include '_hero_fondo.html' %}", html)
        self.assertIn("{% include '_footer_oscuro.html' %}", html)
        self.assertIn('La imagen del médico', html)
        self.assertIn('max-w-prose', html)
        self.assertIn('text-[1.0625rem]', html)
        self.assertIn('Silvio Vega. MD. MSc.', html)
        self.assertIn('Subjefe de DENADOI', html)
        # Aside sticky con cita destacada y enlaces de continuación.
        self.assertIn('lg:grid-cols-12', html)
        self.assertIn('lg:col-span-8', html)
        self.assertIn('lg:col-span-4', html)
        self.assertIn('lg:sticky', html)
        self.assertIn('<blockquote', html)
        self.assertIn('La nueva imagen del médico es la de un profesional competente, accesible, y', html)
        self.assertNotIn('>SV</span>', html)
        self.assertIn('Sigue leyendo', html)
        self.assertIn("url_for('docentes')", html)
        self.assertIn("url_for('nosotros')", html)
        self.assertIn('https://revistamedicacss.edu.pa', html)
        # El pie institucional incluye la sección compartida de proceso.
        self.assertIn('Nuestro Proceso', html)
        self.assertIn('Como funciona CertiCSS', html)

    def test_nosotros_complementa_detalle_de_denadoi(self):
        """El intro de nosotros incluye residentes y sedes de Educación Médica Continua."""
        html = read(os.path.join(TEMPLATES, 'nosotros.html'))
        self.assertIn('internos y médicos residentes', html)
        self.assertIn('policlínicas, centros de atención primaria y cuartos de urgencias', html)
        self.assertIn('vigilancia y actualización permanente del nivel educativo', html)

    def test_js_compartido_rota_hero_y_controla_menu(self):
        js = read(os.path.join(ROOT, 'static', 'js', 'site-publico.js'))
        self.assertIn('.hero-fondo__capa', js)
        self.assertIn('setInterval', js)
        self.assertIn('INTERVALO_HERO_MS', js)
        self.assertIn('.css-navbar__toggle', js)
        self.assertIn('css-navbar-nav', js)
        self.assertIn('min-width: 1100px', js)
        self.assertIn('prefers-reduced-motion', js)

    def test_hero_encabezado_en_parcial_compartido(self):
        """Logo, titular y párrafo viven en _hero_encabezado.html, sin duplicar."""
        parcial = read(os.path.join(TEMPLATES, '_hero_encabezado.html'))
        self.assertIn('assets/css-logo.png', parcial)
        self.assertIn('Conocimiento.<br>Aprendizaje.<br>Integración.', parcial)
        self.assertIn('Empoderando la educación continua', parcial)
        nombres = (['home.html', 'vision_mision_odontologo.html', 'docencia.html',
                    'investigacion.html', 'imagen_del_medico.html',
                    'hospitales_formadores.html'] + PUBLIC_TEMPLATES)
        for name in nombres:
            with self.subTest(template=name):
                html = read(os.path.join(TEMPLATES, name))
                self.assertIn("{% include '_hero_encabezado.html' %}", html)
                self.assertNotIn('Conocimiento.<br>Aprendizaje.<br>Integración.', html)


if __name__ == '__main__':
    unittest.main()
