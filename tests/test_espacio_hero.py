"""Espacio entre el hero y el eyebrow/h1 en páginas públicas con texto.

Las páginas de contenido traen el eyebrow/título en el cuerpo, justo tras
el hero: el padding superior del contenedor debe ser corto (pt-6 lg:pt-8),
no el py-10/lg:py-14 genérico. Las vistas públicas de publicaciones con el
título dentro del hero usan un hero slim (py-10 md:py-12). La landing
(home.html) queda fuera de este ajuste.
"""
import unittest
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parent.parent / 'templates'

# Eyebrow/título en el cuerpo, contenedor estándar.
CUERPO_ESTANDAR = [
    'catalogo_abiertos.html', 'catalogo.html', 'catalogo_mapa.html',
    'catalogo_region.html', 'catalogo_unidad.html', 'coordinadores.html',
    'contacto.html', 'docencia.html', 'imagen_del_medico.html',
    'investigacion.html', 'nosotros.html', 'politica_privacidad.html',
    'vision_mision_odontologo.html',
]
CONTENEDOR_ESTANDAR_NUEVO = (
    'max-w-[85rem] px-4 pt-6 pb-10 sm:px-6 lg:px-8 lg:pt-8 lg:pb-14 mx-auto')

# Eyebrow/título en el cuerpo, variante de contenedor sin lg:py-14.
CUERPO_VARIANTE = [
    'catalogo_unidades_administrativas.html',
    'catalogo_unidades.html',
    'hospitales_formadores.html',
]
CONTENEDOR_VARIANTE_NUEVO = (
    'max-w-[85rem] mx-auto px-4 pt-6 pb-10 sm:px-6 lg:px-8 lg:pt-8')

# Publicaciones: hero corto solo con breadcrumb; eyebrow/h1 en el cuerpo.
HERO_BREADCRUMB = [
    'publico_convocatoria.html',
    'publico_convocatorias.html',
    'publico_pagina.html',
    'publico_post_categoria.html',
]


def leer(nombre):
    return (TEMPLATES / nombre).read_text(encoding='utf-8')


class TestEspacioHero(unittest.TestCase):
    def test_cuerpo_con_poco_espacio_tras_el_hero(self):
        for nombre in CUERPO_ESTANDAR:
            with self.subTest(plantilla=nombre):
                self.assertIn(CONTENEDOR_ESTANDAR_NUEVO, leer(nombre))
        for nombre in CUERPO_VARIANTE:
            with self.subTest(plantilla=nombre):
                self.assertIn(CONTENEDOR_VARIANTE_NUEVO, leer(nombre))

    def test_publicaciones_hero_solo_breadcrumb_y_titulo_en_el_cuerpo(self):
        for nombre in HERO_BREADCRUMB:
            with self.subTest(plantilla=nombre):
                texto = leer(nombre)
                fin_hero = texto.index('</section>')
                hero, cuerpo = texto[:fin_hero], texto[fin_hero:]
                # El hero solo muestra el breadcrumb (sin título ni eyebrow).
                self.assertIn('Ruta de navegación', hero)
                self.assertNotIn('<h1', hero)
                self.assertNotIn('eyebrow-institucional', hero)
                # Eyebrow y título viven en el cuerpo, con poco aire arriba.
                self.assertIn('eyebrow-institucional', cuerpo)
                self.assertLess(cuerpo.index('eyebrow-institucional'),
                                cuerpo.index('<h1'))
                self.assertIn('lg:pt-8', cuerpo)

    def test_landing_no_se_toca(self):
        # home.html conserva su hero tal cual (py-24 md:py-24).
        self.assertIn('py-24', leer('home.html'))


class TestNavbarMovilJs(unittest.TestCase):
    def test_todas_las_vistas_con_navbar_cargan_site_publico(self):
        faltan = []
        for ruta in sorted(TEMPLATES.glob('*.html')):
            html = ruta.read_text(encoding='utf-8')
            if "{% include '_navbar_publico.html' %}" not in html:
                continue
            if 'js/site-publico.js' not in html:
                faltan.append(ruta.name)
        self.assertEqual(faltan, [])

    def test_todas_las_vistas_publicas_cargan_umami(self):
        faltan = []
        for ruta in sorted(TEMPLATES.glob('*.html')):
            html = ruta.read_text(encoding='utf-8')
            if "{% include '_navbar_publico.html' %}" not in html:
                continue
            if 'UMAMI_URL' not in html:
                faltan.append(ruta.name)
        self.assertEqual(faltan, [])


PAGINAS_CON_FOOTER_EDITORIAL = [
    'catalogo.html', 'catalogo_abiertos.html', 'catalogo_mapa.html',
    'catalogo_region.html', 'catalogo_unidad.html', 'catalogo_unidades.html',
    'catalogo_unidades_administrativas.html', 'coordinadores.html',
    'contacto.html', 'docencia.html', 'home.html', 'hospitales_formadores.html',
    'imagen_del_medico.html', 'investigacion.html', 'nosotros.html',
    'politica_privacidad.html', 'vision_mision_odontologo.html',
]


class TestFooterPublico(unittest.TestCase):
    def test_footer_publico_parcial(self):
        parcial = leer('_footer_publico.html')
        self.assertIn('>CertiCSS</a>', parcial)
        self.assertNotIn('DENADOI-CertiCSS', parcial)
        # Mismo footer en todos: enlaces de páginas del pie + Política (sin CSS).
        self.assertIn("url_for('politica_privacidad')", parcial)
        self.assertIn('Política de Privacidad', parcial)
        self.assertIn('enlaces_pie', parcial)
        self.assertIn('href="{{ enlace.url }}"', parcial)
        self.assertIn('{{ enlace.titulo }}', parcial)
        self.assertNotIn('https://css.gob.pa/', parcial)
        self.assertNotIn('https://denadoi.css.gob.pa/', parcial)
        self.assertNotIn("url_for('nosotros')", parcial)
        self.assertNotIn("url_for('docentes')", parcial)
        # Íconos mantenidos.
        self.assertIn('github.com/linkmoises/CertiCSS', parcial)
        self.assertIn("url_for('tablero_coordinadores')", parcial)
        self.assertIn("url_for('usuarios.login')", parcial)

    def test_footer_y_proceso_compartidos_en_paginas_editoriales(self):
        for nombre in PAGINAS_CON_FOOTER_EDITORIAL:
            html = leer(nombre)
            with self.subTest(plantilla=nombre):
                self.assertIn("{% include '_footer_publico.html' %}", html)
                self.assertIn("{% include '_seccion_proceso.html' %}", html)
                self.assertNotIn('<footer class="mt-auto w-full max-w-[85rem]', html)
        proceso = leer('_seccion_proceso.html')
        self.assertIn('Nuestro Proceso', proceso)
        self.assertIn('Como funciona CertiCSS', proceso)
        self.assertIn('Regístrate', proceso)


class TestContacto(unittest.TestCase):
    def test_endpoint_contacto_y_navbar(self):
        fuente = (TEMPLATES.parent / 'app.py').read_text(encoding='utf-8')
        self.assertIn("@app.route('/contacto'", fuente)
        self.assertIn("render_template('contacto.html')", fuente)
        navbar = leer('_navbar_publico.html')
        self.assertIn("url_for('contacto')", navbar)
        self.assertIn('>Contacto</a>', navbar)
        self.assertLess(
            navbar.index("url_for('publicaciones.prensa_publica')"),
            navbar.index("url_for('contacto')"),
        )

    def test_contacto_estilo_post_y_datos_de_politica(self):
        import html as html_lib
        html = leer('contacto.html')
        # Mismo hero que el post individual: solo breadcrumb y sin h1.
        self.assertIn('hero-fondo', html)
        self.assertIn('Ruta de navegación', html)
        hero = html[:html.index('</section>')]
        self.assertNotIn('<h1', hero)
        # Eyebrow y título en el cuerpo, con la rejilla de contacto.
        cuerpo = html[html.index('</section>'):]
        self.assertIn('eyebrow-institucional', cuerpo)
        self.assertIn('<h1', cuerpo)
        self.assertIn('grid-cols-1 lg:grid-cols-2', cuerpo)
        self.assertIn('css.denadoi@gmail.com', cuerpo)
        self.assertIn('mailto:css.denadoi@gmail.com', cuerpo)
        self.assertIn('Sección de Investigación', cuerpo)
        self.assertIn('investigacionescss@gmail.com', cuerpo)
        self.assertIn('mailto:investigacionescss@gmail.com', cuerpo)
        self.assertNotIn('docenciacss@css.gob.pa', cuerpo)
        # La página de términos usa el mismo correo (allí va ofuscado).
        politica = html_lib.unescape(leer('politica_privacidad.html'))
        self.assertIn('css.denadoi@gmail.com', politica)
        self.assertNotIn('docenciacss@css.gob.pa', politica)
        # Datos sincronizados con la página de términos (política de privacidad).
        for dato in ('513-9736 (VoIP: 19736)',
                     'Planta Baja. Edificio 4A (Instituto de Investigación',
                     'Ciudad de la Salud, Panamá'):
            self.assertIn(dato, cuerpo)
        self.assertIn('tel:+5075139736', cuerpo)


if __name__ == '__main__':
    unittest.main()
