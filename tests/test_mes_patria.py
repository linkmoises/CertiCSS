"""
Pruebas de la curva inferior del hero: la cinta tricolor solo se pinta
durante noviembre (mes de la patria en Panamá), pero la curva blanca que
separa el hero del contenido debe verse todo el año.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import jinja2

from app.helpers import es_mes_de_la_patria


PANAMA = timezone(timedelta(hours=-5))
TEMPLATES = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'templates'))


class TestMesDeLaPatria(unittest.TestCase):
    """Regla: la cinta se muestra durante noviembre en hora de Panamá."""

    def test_noviembre_activa_la_cinta(self):
        self.assertTrue(es_mes_de_la_patria(datetime(2026, 11, 15, 12, 0, tzinfo=PANAMA)))
        self.assertTrue(es_mes_de_la_patria(datetime(2026, 11, 30, 23, 59, tzinfo=PANAMA)))

    def test_otros_meses_no_activan_la_cinta(self):
        self.assertFalse(es_mes_de_la_patria(datetime(2026, 10, 31, 23, 59, tzinfo=PANAMA)))
        self.assertFalse(es_mes_de_la_patria(datetime(2026, 12, 1, 0, 0, tzinfo=PANAMA)))
        self.assertFalse(es_mes_de_la_patria(datetime(2026, 6, 15, 12, 0, tzinfo=PANAMA)))

    def test_usa_hora_de_panama_no_utc(self):
        # 2026-12-01 02:00 UTC son las 21:00 del 30 de noviembre en Panamá.
        self.assertTrue(es_mes_de_la_patria(datetime(2026, 12, 1, 2, 0, tzinfo=timezone.utc)))


class TestPlantillaCinta(unittest.TestCase):
    """Regla: la curva se pinta siempre; la cinta tricolor solo en noviembre."""

    OLA_BLANCA = 'M0 46Q720 90 1440 46'

    def setUp(self):
        self.env = jinja2.Environment(loader=jinja2.FileSystemLoader(TEMPLATES))
        self.plantilla = self.env.get_template('_hero_curva_patria.html')

    def test_pinta_la_cinta_en_noviembre(self):
        html = self.plantilla.render(mes_de_la_patria=True)
        self.assertIn('#005293', html)
        self.assertIn('#da121a', html)
        self.assertIn(self.OLA_BLANCA, html)
        self.assertIn('viewBox="0 -50 1440 170"', html)

    def test_curva_discreta_convexidad_hacia_abajo(self):
        """La curva base es un arco continuo y redondeado, sin tramos planos."""
        html = self.plantilla.render(mes_de_la_patria=False)
        # Un solo arco cuadrático: y=46 en bordes, y=68 en el centro.
        self.assertIn(self.OLA_BLANCA, html)
        self.assertNotIn('C240 46', html)

    def test_fuera_de_noviembre_mantiene_la_curva_sin_cinta(self):
        html = self.plantilla.render(mes_de_la_patria=False)
        self.assertNotIn('#005293', html)
        self.assertNotIn('#da121a', html)
        self.assertIn('custom-bottom-y', html)
        self.assertIn(self.OLA_BLANCA, html)
        self.assertIn('viewBox="0 0 1440 120"', html)


if __name__ == '__main__':
    unittest.main()
