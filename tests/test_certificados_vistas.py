"""Vistas de certificados: hero azul del landing y ancho completo.

Sin Mongo ni app importada: lectura directa de las plantillas que sirven
/buscar_certificados (formulario y resultados) y /validar_certificado
(formulario, válido e inválido). El header debe ser la banda azul del
landing (`_hero_fondo.html` + `_hero_curva_patria.html`), sin enlaces.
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


def test_todas_las_vistas_tienen_el_hero_azul_del_landing():
    for nombre in PLANTILLAS:
        html = leer(nombre)
        assert 'bg-gradient-to-br from-blue-900 to-indigo-800' in html, nombre
        assert "_hero_fondo.html" in html, nombre
        assert "_hero_curva_patria.html" in html, nombre
        assert 'max-w-[85rem]' in html, nombre
        # El header va sin enlaces por ahora.
        inicio = html.index('<section class="relative bg-gradient-to-br')
        hero = html[inicio:html.index('</section>', inicio)]
        assert '<a ' not in hero, nombre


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
