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
    'docencia.html', 'imagen_del_medico.html', 'investigacion.html',
    'nosotros.html', 'politica_privacidad.html', 'vision_mision_odontologo.html',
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


if __name__ == '__main__':
    unittest.main()
