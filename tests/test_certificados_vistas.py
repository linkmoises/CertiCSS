"""Vistas de certificados: navbar azul del landing y ancho completo.

Sin Mongo ni app importada: lectura directa de las plantillas que sirven
/buscar_certificados (formulario y resultados) y /validar_certificado
(formulario, válido e inválido). El header debe ser el navbar azul
(`.css-navbar`, ancho completo con contenido a 85rem) reutilizado solo
con la marca institucional, sin enlaces ni menú — no el hero.
"""

import os

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


def leer(nombre):
    with open(os.path.join(RAIZ, 'templates', nombre), encoding='utf-8') as fh:
        return fh.read()


PLANTILLAS = [
    'buscar.html',
    'validar.html',
    'lista_certificados.html',
    'certificado_valido.html',
    'certificado_invalido.html',
]


def test_todas_las_vistas_tienen_el_navbar_azul_sin_enlaces():
    titulos = {
        'buscar.html': 'Búsqueda de certificados',
        'lista_certificados.html': 'Búsqueda de certificados',
        'validar.html': 'Validación de certificados',
        'certificado_valido.html': 'Validación de certificados',
        'certificado_invalido.html': 'Validación de certificados',
    }
    for nombre in PLANTILLAS:
        html = leer(nombre)
        # Navbar azul reutilizado: barra completa, marca institucional.
        assert 'class="css-navbar"' in html or 'class="css-navbar"' in html.replace("'", '"'), nombre
        assert 'css-navbar__inner' in html, nombre
        assert 'css-logo-negativo.png' in html, nombre
        assert 'css-navbar__brand-top' in html, nombre
        # No es el hero del landing.
        assert '_hero_fondo.html' not in html, nombre
        assert '_hero_curva_patria.html' not in html, nombre
        assert 'bg-gradient-to-br from-blue-900' not in html, nombre
        assert 'max-w-[85rem]' in html, nombre
        # Sin sitio-publico, el tope de 96rem a >=1600px del landing no aplica.
        assert 'class="sitio-publico' in html, nombre
        # El header va sin enlaces ni menú por ahora.
        header = html[html.index('<header'):html.index('</header>')]
        assert '<a ' not in header, nombre
        assert 'css-navbar__nav' not in header, nombre
        assert 'css-navbar__toggle' not in header, nombre
        # El título de la página sigue presente como h1 en el contenido.
        assert '<h1' in html and titulos[nombre] in html, nombre
        # Patrón institucional: eyebrow DENADOI -> rayita amarilla -> h1.
        eyebrow = 'tracking-wide eyebrow-institucional">DENADOI</p>'
        assert eyebrow in html, nombre
        i_rayita = html.index('<span class="rayita-institucional"', html.index(eyebrow))
        assert i_rayita < html.index('<h1', i_rayita), nombre
        assert 'mt-2 text-lg text-gray-500 dark:text-neutral-400' in html, nombre


def test_subtitulo_de_validar_y_resultados():
    for nombre in ('validar.html', 'certificado_valido.html', 'certificado_invalido.html'):
        html = leer(nombre)
        assert 'Verificación de autenticidad de certificados emitidos por DENADOI-CertiCSS' in html, nombre
        assert 'Sistema de verificación de autenticidad de certificados emitidos por DENADOI.' not in html, nombre


def test_subtitulo_de_buscar_y_sus_resultados():
    for nombre in ('buscar.html', 'lista_certificados.html'):
        html = leer(nombre)
        assert 'Sus certificados y constancias DENADOI-CertiCSS' in html, nombre
        assert 'Sistema de verificación de autenticidad de certificados emitidos por DENADOI.' not in html, nombre


def test_correo_de_soporte_uniforme():
    for nombre in ('certificado_invalido.html', 'lista_certificados.html'):
        html = leer(nombre)
        assert 'css.denadoi@gmail.com' in html, nombre
        assert 'mailto:css.denadoi@gmail.com' in html, nombre
        assert 'soporte@' not in html, nombre


def test_los_formularios_usar_ancho_completo_y_tienen_boton_enviar():
    buscar = leer('buscar.html')
    assert 'max-w-lg' not in buscar
    assert 'type="submit"' in buscar
    assert '>Buscar</button>' in buscar

    validar = leer('validar.html')
    assert 'max-w-lg' not in validar
    assert 'type="submit"' in validar
    assert '>Validar</button>' in validar


def test_las_vistas_de_resultado_ya_no_usar_columna_angosta():
    for nombre in ('certificado_valido.html', 'certificado_invalido.html'):
        assert 'max-w-lg' not in leer(nombre), nombre
