"""
Tests for the public landing (home.html) institutional chrome:
navbar-style header and dark footer below the existing footer,
mirroring https://css.gob.pa. Navbar links are empty placeholders
(href="#") while they are configured and tested on the beta server.
"""
import os
import sys
import unittest
from types import SimpleNamespace

# Add parent directory to path to import app
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import Flask, render_template


def _dummy():
    return ''


class TestHomeNavbarFooter(unittest.TestCase):
    """Render home.html with stub endpoints and assert the new chrome."""

    def setUp(self):
        self.app = Flask(__name__, template_folder='../templates')
        self.app.config['TESTING'] = True
        for endpoint in (
            'home',
            'buscar_certificados',
            'catalogo.catalogo_region',
            'docencia',
            'investigacion',
            'docentes',
            'imagen_del_medico',
            'vision_mision_odontologo',
            'nosotros',
            'politica_privacidad',
            'resumen_evento',
            'tablero_coordinadores',
            'unidades.hospitales_formadores_internos',
            'unidades.hospitales_formadores_residentes',
            'unidades.catalogo_unidades',
            'unidades.catalogo_unidades_administrativas',
            'usuarios.login',
        ):
            ruta = {
                'home': '/',
                'docencia': '/docencia',
                'investigacion': '/investigacion',
                'docentes': '/coordinadores-docentes',
                'imagen_del_medico': '/nosotros/imagen-del-medico',
                'vision_mision_odontologo': '/nosotros/vision-mision-odontologo',
                'unidades.hospitales_formadores_internos': '/nosotros/hospitales-formadores-de-internos',
                'unidades.hospitales_formadores_residentes': '/nosotros/hospitales-formadores-de-residentes',
            }.get(endpoint, f'/{endpoint.replace(".", "/")}')
            self.app.add_url_rule(
                ruta,
                endpoint=endpoint,
                view_func=_dummy,
            )
        self.app.template_filter('rango_fechas_largo')(lambda evento: '')

        with self.app.test_request_context('/'):
            self.html = render_template(
                'home.html',
                eventos=[],
                mostrar_recientes=False,
                current_user=SimpleNamespace(is_authenticated=False),
                BASE_URL='http://localhost',
                UMAMI_URL=None,
            )

    def test_navbar_estilo_css_gob_pa_con_enlaces_vacios(self):
        """Navbar visible: Inicio, Nosotros (+submenu) y Revista con sus rutas."""
        self.assertIn('id="navbar-principal"', self.html)

        # Solo se renderizan los items listos para producción.
        visibles = ('>Inicio</a>', '>Nosotros</a>', '>Docencia</a>',
                    '>Investigación</a>', '>Coordinadores Docentes</a>',
                    '>Revista</a>')
        for label in visibles:
            self.assertIn(label, self.html)
        for oculto in ('>Prensa</a>', '>Contacto</a>', 'Elemento 1'):
            self.assertNotIn(oculto, self.html)

        # Enlaces con las rutas reales del código; Revista es externa.
        self.assertIn('href="/"', self.html)
        self.assertIn('href="/nosotros"', self.html)
        self.assertIn('href="/coordinadores-docentes"', self.html)
        self.assertIn('href="https://revistamedicacss.edu.pa"', self.html)
        self.assertIn('target="_blank"', self.html)

        # Los antiguos items de css.gob.pa ya no deben aparecer.
        for obsoleto in ('>Servicios</a>', '>Trámites</a>', '>Descargas</a>',
                         '>Transparencia</a>'):
            self.assertNotIn(obsoleto, self.html)
        # Marca en dos líneas: arriba el departamento, debajo la CSS.
        marca = self.html[self.html.index('css-navbar__brand'):]
        marca = marca[:marca.index('</a>')]
        self.assertIn('css-navbar__brand-top', marca)
        self.assertIn('css-navbar__brand-bottom', marca)
        self.assertLess(
            marca.index('Departamento Nacional de Docencia e Investigación'),
            marca.index('Caja de Seguro Social'),
        )
        # Navbar sits above the hero heading.
        self.assertLess(
            self.html.index('id="navbar-principal"'),
            self.html.index('Conocimiento.'),
        )

    def test_submenu_de_nosotros_contiene_coordinadores_docentes(self):
        """Nosotros enlaza a /nosotros y su submenú lleva Coordinadores Docentes."""
        self.assertEqual(self.html.count('css-navbar__submenu"'), 1)
        self.assertIn('id="submenu-nosotros"', self.html)
        self.assertIn('aria-controls="submenu-nosotros"', self.html)
        self.assertLess(
            self.html.index('href="/coordinadores-docentes"'),
            self.html.index('</ul>', self.html.index('id="submenu-nosotros"')),
        )

    def test_footer_oscuro_debajo_del_footer_actual(self):
        """Dark institutional footer renders after the existing footer."""
        self.assertIn('id="footer-oscuro-css"', self.html)
        oscuro = self.html[self.html.index('id="footer-oscuro-css"'):]
        self.assertIn('css-logo-negativo.png', oscuro)
        self.assertIn('Departamento Nacional de Docencia e Investigación', oscuro)
        self.assertIn('Caja de Seguro Social', oscuro)
        self.assertIn('Ciudad de la Salud, Edificio 4-A', oscuro)
        self.assertIn('Ancón, Panamá', oscuro)
        # Teléfono de recepción con código de país y enlace tel:
        self.assertIn('+507-513-9746', oscuro)
        self.assertIn('href="tel:+5075139746"', oscuro)
        # Bloque logo+texto centrado, pero el texto alineado a la
        # izquierda hacia el logo (no centrado línea por línea).
        ruta_css = os.path.abspath(os.path.join(
            os.path.dirname(__file__), '..', 'static', 'css', 'custom.css'))
        with open(ruta_css) as f:
            css = f.read()
        regla_inner = css.split('.css-footer-oscuro__inner {', 1)[1].split('}', 1)[0]
        self.assertIn('justify-content: center', regla_inner)
        self.assertIn('text-align: left', regla_inner)
        self.assertNotIn('text-align: center', regla_inner)
        # Below the current footer (first </footer> in the page).
        self.assertGreater(
            self.html.index('id="footer-oscuro-css"'),
            self.html.index('</footer>'),
        )

    def test_navbar_ancho_alineado_al_landing(self):
        """Navbar shares the landing width/padding standard (85rem, px-4/6/8)."""
        ruta_css = os.path.abspath(os.path.join(
            os.path.dirname(__file__), '..', 'static', 'css', 'custom.css'))
        with open(ruta_css) as f:
            css = f.read()
        regla_inner = css.split('.css-navbar__inner {', 1)[1].split('}', 1)[0]
        self.assertIn('max-width: 85rem', regla_inner)
        self.assertIn('padding: 0.75rem 1rem', regla_inner)
        self.assertIn('@media (min-width: 640px)', css)
        self.assertIn('padding-left: 1.5rem', css)
        self.assertIn('@media (min-width: 1024px)', css)
        self.assertIn('padding-left: 2rem', css)

    def test_navbar_movil_hamburguesa_pegada_al_borde(self):
        """Mobile: nav wrapper leaves the flow so the toggle hugs the right edge."""
        ruta_css = os.path.abspath(os.path.join(
            os.path.dirname(__file__), '..', 'static', 'css', 'custom.css'))
        with open(ruta_css) as f:
            css = f.read()
        bloque_movil = css.split('@media (max-width: 1099px) {', 1)[1].split(
            '\n}', 1)[0]
        self.assertIn('.css-navbar__nav {', bloque_movil)
        regla_nav = bloque_movil.split('.css-navbar__nav {', 1)[1].split('}', 1)[0]
        self.assertIn('position: absolute', regla_nav)
        self.assertIn('display: none', regla_nav)
        regla_menu = bloque_movil.split('.css-navbar__menu {', 1)[1].split('}', 1)[0]
        self.assertNotIn('position: absolute', regla_menu)
        regla_toggle = bloque_movil.split('.css-navbar__toggle {', 1)[1].split('}', 1)[0]
        self.assertIn('margin-left: auto', regla_toggle)
        # El menú se pliega bajo 1100px: con la marca en dos líneas y 7
        # items, por debajo el texto se partiría en dos filas.
        self.assertIn('@media (min-width: 1100px) {', css)
        self.assertIn('white-space: nowrap;', css)

    def test_hero_alineado_al_ancho_del_landing(self):
        """Hero shares the landing width so navbar, hero and sections align."""
        ruta = os.path.abspath(os.path.join(
            os.path.dirname(__file__), '..', 'templates', 'home.html'))
        with open(ruta) as f:
            html = f.read()
        self.assertNotIn('container mx-auto px-4 py-24', html)
        self.assertIn(
            'max-w-[85rem] mx-auto px-4 sm:px-6 lg:px-8 py-24', html)

    def test_css_versionado_para_no_servir_cache_viejo(self):
        """CSS links carry ?v=version so a stale custom.css can't break layout/JS."""
        ruta = os.path.abspath(os.path.join(
            os.path.dirname(__file__), '..', 'templates', 'home.html'))
        with open(ruta) as f:
            html = f.read()
        self.assertIn("css/custom.css') }}?v={{ version }}", html)
        self.assertIn("css/tailwind.css') }}?v={{ version }}", html)

    def test_hero_rota_fondos_actual_y_denadoi(self):
        """Hero background rotates: current auditorio first, then denadoi-4a.jpg."""
        inicio = self.html.index('<!--====== HERO ======-->')
        hero = self.html[inicio:self.html.index('<!--====== CARDS ======-->')]
        self.assertIn('auditorio-cidelas-dark.jpg', hero)
        self.assertIn('denadoi-4a.jpg', hero)
        # La imagen actual va primero; denadoi-4a.jpg después.
        self.assertLess(
            hero.index('auditorio-cidelas-dark.jpg'),
            hero.index('denadoi-4a.jpg'),
        )
        self.assertIn('hero-fondo__capa', hero)
        # Script compartido de rotación presente y cargado en la página.
        self.assertIn('site-publico.js', self.html)
        ruta_js = os.path.abspath(os.path.join(
            os.path.dirname(__file__), '..', 'static', 'js', 'site-publico.js'))
        with open(ruta_js) as f:
            js = f.read()
        self.assertIn('.hero-fondo__capa', js)
        self.assertIn('setInterval', js)

    def test_hero_fondo_con_capa_oscura_para_legibilidad(self):
        """Hero background has a subtle dark overlay so white text stays legible."""
        ruta_css = os.path.abspath(os.path.join(
            os.path.dirname(__file__), '..', 'static', 'css', 'custom.css'))
        with open(ruta_css) as f:
            css = f.read()
        regla = css.split('.hero-fondo::after {', 1)[1].split('}', 1)[0]
        self.assertIn('position: absolute', regla)
        self.assertIn('inset: 0', regla)
        self.assertIn('rgba(0, 0, 0', regla)

    def test_contenido_existente_sigue_presente(self):
        """Previous landing behaviour is preserved: hero search + footer."""
        self.assertIn('id="buscadorForm"', self.html)
        self.assertIn('Validar o buscar un certificado', self.html)
        self.assertIn('Privacidad', self.html)


if __name__ == '__main__':
    unittest.main()
