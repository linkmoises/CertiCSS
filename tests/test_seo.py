"""Tests de los builders puros de SEO: sitemap.xml y robots.txt (S1)."""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.seo import construir_sitemap_xml, contenido_robots


def test_contenido_robots_declara_sitemap_y_permite_og_por_defecto():
    texto = contenido_robots('https://docenciamedica.org/')
    assert 'Sitemap: https://docenciamedica.org/sitemap.xml' in texto
    assert 'Allow: /static/assets/og-certicss.jpg' in texto
    assert 'Disallow: /tablero' in texto
    assert 'Disallow: /buscar_certificados' in texto


def test_sitemap_xml_estructura_y_escape():
    xml = construir_sitemap_xml([
        {'loc': 'https://docenciamedica.org/nosotros', 'lastmod': '2026-01-15'},
        {'loc': 'https://docenciamedica.org/prensa?a=1&b=2'},
    ])
    assert xml.startswith('<?xml version="1.0" encoding="UTF-8"?>')
    assert '<loc>https://docenciamedica.org/nosotros</loc>' in xml
    assert '<lastmod>2026-01-15</lastmod>' in xml
    assert 'a=1&amp;b=2' in xml
    assert xml.rstrip().endswith('</urlset>')


def test_sitemap_xml_sin_entradas_es_valido():
    xml = construir_sitemap_xml([])
    assert '<urlset' in xml and '</urlset>' in xml


def test_robots_estatico_ya_no_es_la_fuente():
    # La ruta /robots.txt renderiza contenido_robots(); el estatico viejo
    # (que permitia una OG inexistente) no debe quedar como referencia.
    raiz = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    with open(os.path.join(raiz, 'app.py'), encoding='utf-8') as fh:
        fuente = fh.read()
    assert 'contenido_robots' in fuente
