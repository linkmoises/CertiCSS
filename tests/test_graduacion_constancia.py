"""
Tests del tipo de evento Graduación: gate por rol y texto de constancia.

Verifica:
- Solo 'administrador' y 'denadoi' asignan/cambian el tipo Graduación (server-side).
- Un usuario no privilegiado conserva Graduación al editar, pero no la cambia.
- Los párrafos de la constancia de graduación reproducen el texto dictado y no
  mencionan "horas académicas".
- La plantilla base adjunta al evento (campo 'constancia') sigue teniendo
  prioridad en la selección, igual que en las demás constancias.

No requiere MongoDB. Ejecutar:  python tests/test_graduacion_constancia.py
"""

import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.events.services import (error_tipo_graduacion, es_evento_solo_constancia,
                                 es_tipo_graduacion)
from app.pdf_utils import construir_parrafos_constancia_graduacion
from app.template_selection import determine_template_path

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


def _participante(**cambios):
    datos = {
        'nombres': 'ZULEMA',
        'apellidos': 'ANDERSON',
        'cedula': '8-888-8888',
        'cargo': 'COORDINADORA PROVINCIAL DE DOCENCIA E INVESTIGACIÓN-COLÓN',
        'nanoid': 'abc123nanoid',
    }
    datos.update(cambios)
    return datos


def _evento(**cambios):
    evento = {
        'nombre': 'ACTO DE GRADUACIÓN DE MÉDICOS ESPECIALISTAS Y SUBESPECIALISTAS',
        'lugar': 'Domo de la Universidad de Panamá',
        'tipo': 'Graduación',
        'fecha_inicio': datetime(2026, 11, 25, 7, 0),
        'fecha_fin': datetime(2026, 11, 25, 15, 0),
    }
    evento.update(cambios)
    return evento


def _texto_unido(parrafos):
    return ' '.join(texto for texto, _ in parrafos)


def test_gate_crear_solo_denadoi_y_admin():
    for rol in ('administrador', 'denadoi'):
        assert error_tipo_graduacion('Graduación', rol=rol) is None, rol
        assert error_tipo_graduacion('graduacion', rol=rol) is None, rol
    for rol in ('coordinador-departamental', 'simulacion', None):
        assert error_tipo_graduacion('Graduación', rol=rol) is not None, rol
        assert error_tipo_graduacion('GRADUACIÓN', rol=rol) is not None, rol
    # comportamiento previo intacto: otros tipos, cualquier rol
    assert error_tipo_graduacion('Curso', rol='coordinador-departamental') is None
    assert error_tipo_graduacion('Congreso', rol=None) is None


def test_gate_editar_no_cambia_tipo_reestringido():
    rol = 'coordinador-departamental'
    # conservar Graduación al editar otros campos: permitido
    assert error_tipo_graduacion('Graduación', tipo_actual='Graduación', rol=rol) is None
    # cambiar hacia o desde Graduación sin privilegio: rechazado
    assert error_tipo_graduacion('Graduación', tipo_actual='Curso', rol=rol) is not None
    assert error_tipo_graduacion('Curso', tipo_actual='Graduación', rol=rol) is not None
    # privilegiado puede cambiar en cualquier dirección
    assert error_tipo_graduacion('Curso', tipo_actual='Graduación', rol='denadoi') is None
    assert error_tipo_graduacion('Graduación', tipo_actual='Curso', rol='administrador') is None


def test_es_tipo_graduacion_normaliza():
    assert es_tipo_graduacion('Graduación')
    assert es_tipo_graduacion(' graduacion ')
    assert es_tipo_graduacion('GRADUACIÓN')
    assert not es_tipo_graduacion('Curso')
    assert not es_tipo_graduacion('')
    assert not es_tipo_graduacion(None)


def test_parrafos_graduacion_texto_dictado():
    parrafos = construir_parrafos_constancia_graduacion(
        _participante(), _evento(), '25 de noviembre de 2026')
    unido = _texto_unido(parrafos)

    assert len(parrafos) == 1 and parrafos[0][1] is False  # un solo párrafo en prosa
    assert 'Se otorga la presente a:' in unido
    assert 'ZULEMA ANDERSON' in unido
    # El cargo no es necesario en la constancia de graduación
    assert 'COORDINADORA PROVINCIAL DE DOCENCIA E INVESTIGACIÓN-COLÓN' not in unido
    assert 'cédula <b>8-888-8888</b>' in unido
    # Graduación no es estrictamente una actividad académica
    assert 'por su asistencia a la actividad:' in unido
    assert 'académica' not in unido
    assert 'ACTO DE GRADUACIÓN DE MÉDICOS ESPECIALISTAS Y SUBESPECIALISTAS' in unido
    assert ('realizada en Domo de la Universidad de Panamá el '
            '<b>25 de noviembre de 2026, en horario de 7:00am a 3:00pm</b>.') in unido
    # En negritas: nombre y apellidos, título de la actividad, fecha y horario
    assert '<b>ZULEMA ANDERSON</b>' in unido
    assert '<b>ACTO DE GRADUACIÓN DE MÉDICOS ESPECIALISTAS Y SUBESPECIALISTAS</b>' in unido
    # El cierre académico no aplica a graduaciones
    assert 'Se expide la presente como constancia' not in unido
    # la rama académica (horas/modalidad/prorrateo) no aplica a graduación
    assert 'horas académicas' not in unido
    assert 'Se certifica la asistencia' not in unido


def test_parrafos_graduacion_sin_cargo_ni_lugar():
    participante = _participante(cargo='', cedula='')
    evento = _evento(lugar='')
    unido = _texto_unido(construir_parrafos_constancia_graduacion(
        participante, evento, '25 de noviembre de 2026'))

    assert 'ZULEMA ANDERSON' in unido
    assert 'cédula' not in unido
    assert 'realizada el <b>25 de noviembre de 2026, en horario de 7:00am a 3:00pm</b>.' in unido
    assert '  ' not in unido


def test_plantilla_adjunta_sigue_prioritaria_en_graduacion():
    plantilla = os.path.join(RAIZ, 'tests', 'plantilla_test.pdf')
    evento = _evento(constancia=plantilla)
    assert determine_template_path(evento) == plantilla


def test_gate_variants_and_rol_tricks():
    # Aportado por la verificación independiente (sondas en scratch, sin bloqueos)
    for v in ['GRADUACIÓN', 'graduacion', ' Graduación ']:
        assert error_tipo_graduacion(v, rol='coordinador-local')
    for rol in ['Administrador', 'administrador ', 'denadoi\n']:
        assert error_tipo_graduacion('Graduación', rol=rol)  # fail-closed
    assert error_tipo_graduacion('Curso', tipo_actual='Graduación', rol='autor')
    assert error_tipo_graduacion('', tipo_actual='Graduación', rol='autor')
    assert error_tipo_graduacion('GRADUACIÓN', tipo_actual='Graduación', rol='autor') is None
    assert error_tipo_graduacion('Taller', tipo_actual='Curso', rol='autor') is None


def test_builder_hours_escape_and_purity():
    import copy
    part = {'nombres': '<b>A</b>', 'apellidos': 'B', 'cedula': '1'}
    ev = {'nombre': 'Acto', 'lugar': 'Sede & <x>',
          'fecha_inicio': '2026-11-25 00:00:00', 'fecha_fin': '2026-11-25 12:00:00'}
    p0, e0 = copy.deepcopy(part), copy.deepcopy(ev)
    ps = construir_parrafos_constancia_graduacion(part, ev, '25 de noviembre de 2026')
    assert '12:00am a 12:00pm' in ps[0][0] and '&lt;b&gt;' in ps[0][0] and 'Sede &amp;' in ps[0][0]
    assert 'horas académicas' not in ps[0][0]
    assert part == p0 and ev == e0  # pure: inputs unmutated


def test_evento_solo_constancia_sin_certificado():
    # Graduación: no lleva certificado ni encuesta. Su constancia conserva
    # el bloqueo por horario de los eventos regulares (al finalizar el evento).
    assert es_evento_solo_constancia({'tipo': 'Graduación'}) is True
    assert es_evento_solo_constancia({'tipo': 'graduacion'}) is True
    assert es_evento_solo_constancia({'tipo': 'Curso'}) is False
    assert es_evento_solo_constancia({'tipo': 'Sesión Docente'}) is False
    assert es_evento_solo_constancia({}) is False
    assert es_evento_solo_constancia(None) is False


def _main():
    pruebas = [(nombre, fn) for nombre, fn in sorted(globals().items())
               if nombre.startswith('test_') and callable(fn)]
    for nombre, fn in pruebas:
        fn()
        print(f'OK {nombre}')
    print(f'{len(pruebas)} pruebas superadas')


if __name__ == '__main__':
    _main()
