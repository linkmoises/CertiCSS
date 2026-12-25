"""Builders puros de artefactos SEO: contenido de robots.txt y sitemap.xml.

Sin Flask ni base de datos: reciben la URL base (configurada en producción)
y devuelven texto listo para servir. Las rutas que los exponen viven en
app.py (/robots.txt) y en app/publicaciones/publico.py (/sitemap.xml).
"""

from xml.sax.saxutils import escape as _escape_xml


def _base(base_url):
    return (base_url or '').rstrip('/')


def contenido_robots(base_url):
    """Contenido de /robots.txt con el Sitemap absoluto declarado.

    La imagen OG por defecto vive bajo /static/assets/, así que se permite
    esa ruta concreta antes del bloqueo general de la carpeta; las imágenes
    de publicaciones (/static/uploads/) quedan permitidas para que el
    buscador pueda descargar la OG de cada post o convocatoria.
    """
    base = _base(base_url)
    lineas = [
        'User-agent: *',
        'Disallow: /tablero',
        'Disallow: /buscar_certificados',
        'Disallow: /iniciar_sesion',
        'Disallow: /static/certificados',
        'Disallow: /static/resources',
        'Allow: /static/assets/og-certicss.jpg',
        'Disallow: /static/assets',
        'Allow: /static/uploads',
    ]
    if base:
        lineas.append(f'Sitemap: {base}/sitemap.xml')
    return '\n'.join(lineas) + '\n'


def construir_sitemap_xml(entradas):
    """Serializa entradas {'loc': url absoluta, 'lastmod': 'AAAA-MM-DD'} a XML."""
    partes = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ]
    for entrada in entradas or []:
        loc = _escape_xml(str(entrada.get('loc') or '').strip())
        if not loc:
            continue
        partes.append('  <url>')
        partes.append(f'    <loc>{loc}</loc>')
        lastmod = str(entrada.get('lastmod') or '').strip()
        if lastmod:
            partes.append(f'    <lastmod>{_escape_xml(lastmod)}</lastmod>')
        partes.append('  </url>')
    partes.append('</urlset>')
    return '\n'.join(partes) + '\n'
