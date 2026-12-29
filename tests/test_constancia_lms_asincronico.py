"""
Actividades con LMS y asincrónicas: sin enlace a constancia.

Regla (usuario): «Solo debe salir enlace del certificado en la lista de
certificados y los mensajes cuando hacen las actividades tipo examen
dentro del LMS. No debe haber enlace a constancias».

- El predicado `es_evento_lms_asincronico` solo es True para modalidad
  'Virtual asincrónica' con LMS activo (con fallback legacy sin campo
  `lms_activo`); sincrónica, presencial, híbrida o sin LMS: False.
- `lista_certificados.html`: el botón Constancia y el aviso «Contacte al
  organizador» se suprimen para ese evento; el bloque Certificado queda.
- `examen.html` (mensaje post-examen dentro del LMS): el enlace
  «Descargar Constancia» se suprime para ese evento; «Descargar
  Certificado» queda. La ruta /constancia/<nanoid> no cambia.

Sin MongoDB real: el predicado es puro sobre el dict del evento.
Ejecutar desde la raíz:
python tests/test_constancia_lms_asincronico.py
"""
import copy
import os
import sys

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, RAIZ)

from app.pdf_utils import es_evento_lms_asincronico


def test_predicado_lms_asincronico():
    casos_true = [
        {'modalidad': 'Virtual asincrónica', 'lms_activo': True},
        {'modalidad': 'Virtual asincrónica'},  # legacy: sin campo lms_activo
    ]
    for ev in casos_true:
        antes = copy.deepcopy(ev)
        assert es_evento_lms_asincronico(ev) is True, ev
        assert ev == antes  # puro: no muta la entrada
    casos_false = [
        {'modalidad': 'Virtual asincrónica', 'lms_activo': False},
        {'modalidad': 'Virtual sincrónica', 'lms_activo': True},
        {'modalidad': 'Híbrida', 'lms_activo': True},
        {'modalidad': 'Presencial', 'lms_activo': True},
        {'modalidad': 'Presencial'},
        {'modalidad': ''},
        {},
        None,
    ]
    for ev in casos_false:
        assert es_evento_lms_asincronico(ev) is False, ev


def test_lista_certificados_suprime_constancia():
    tpl = open(os.path.join(RAIZ, 'templates', 'lista_certificados.html'),
               encoding='utf-8').read()
    # El enlace a constancia y el aviso al organizador quedan guardados
    # por no ser LMS asincrónico.
    assert "not resultado.get('es_lms_asincronico', False)" in tpl
    i_guard = tpl.index("not resultado.get('es_lms_asincronico', False)")
    i_constancia = tpl.index("url_for('descargar_constancia'")
    assert i_guard < i_constancia
    # El bloque de certificado sigue presente tras la constancia.
    assert tpl.index("url_for('generar_pdf'") > i_constancia


def test_examen_suprime_constancia():
    tpl = open(os.path.join(RAIZ, 'templates', 'examen.html'),
               encoding='utf-8').read()
    # El enlace «Descargar Constancia» queda guardado por el flag que
    # pasa la vista del LMS; «Descargar Certificado» sigue visible.
    seg = tpl.split("url_for('descargar_constancia'")[0]
    assert 'not es_lms_asincronico' in seg.rsplit('<a ', 1)[-1] or \
        'not es_lms_asincronico' in seg[-2000:]
    assert "url_for('generar_pdf'" in tpl


def test_vista_examen_pasa_el_flag():
    src = open(os.path.join(RAIZ, 'app', 'plataforma.py'),
               encoding='utf-8').read()
    assert 'es_lms_asincronico' in src
    assert 'es_evento_lms_asincronico(evento)' in src


if __name__ == '__main__':
    pruebas = [(n, f) for n, f in sorted(globals().items())
               if n.startswith('test_') and callable(f)]
    for nombre, fn in pruebas:
        fn()
        print(f'OK {nombre}')
    print(f'{len(pruebas)} pruebas superadas')
