"""
Tests de los días programados de actividad de un evento.

Regla acordada: los días esperados de asistencia son los días programados
del evento, no los días calendario entre fecha_inicio y fecha_fin.

- Sin campo `dias_programados` (eventos legados): se deriva lunes a viernes;
  si el rango no tiene ningún día hábil, todos los días del rango.
- Con campo explícito: manda la lista del organizador (incluye un sábado
  laborable, excluye un feriado entre semana), acotada al rango del evento.
- Asistencia completa: el participante asistió a todos los días programados
  (un registro en un día no programado no suma ni resta).

Ejecutar:  python tests/test_dias_programados.py
"""

import os
import sys
from datetime import date, datetime

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.dias_evento import (
    obtener_dias_programados,
    dias_programados_por_defecto,
    dias_asistidos_programados,
    dias_efectivos_asistencia,
    asistencia_completa,
    validar_dias_programados,
    formatear_rango_programado,
)


def _ev(inicio, fin, **kwargs):
    evento = {'fecha_inicio': inicio, 'fecha_fin': fin}
    evento.update(kwargs)
    return evento


class TestDiasProgramados:
    def __init__(self):
        self.fallos = []
        self.total = 0

    def _check(self, nombre, condicion, detalle=''):
        self.total += 1
        if condicion:
            print(f"  OK   {nombre}")
        else:
            print(f"  FALLA {nombre} {detalle}")
            self.fallos.append(nombre)

    def test_fallback_lunes_a_viernes(self):
        """Evento lun 02 a dom 08 nov 2026 sin campo: solo lun-vie."""
        dias = obtener_dias_programados(_ev(datetime(2026, 11, 2, 8, 0), datetime(2026, 11, 8, 17, 0)))
        self._check('fallback excluye sábado y domingo',
                    dias == [date(2026, 11, d) for d in (2, 3, 4, 5, 6)], f'obtenido: {dias}')

    def test_fallback_solo_fin_de_semana(self):
        """Rango sáb-dom sin días hábiles: manda el calendario completo."""
        dias = obtener_dias_programados(_ev(datetime(2026, 11, 7, 8, 0), datetime(2026, 11, 8, 17, 0)))
        self._check('fallback sin días hábiles usa todo el rango',
                    dias == [date(2026, 11, 7), date(2026, 11, 8)], f'obtenido: {dias}')
        self._check('defecto directo sáb-dom',
                    dias_programados_por_defecto(date(2026, 11, 7), date(2026, 11, 8))
                    == [date(2026, 11, 7), date(2026, 11, 8)])

    def test_explicito_excluye_feriado(self):
        """Lista explícita sin el miércoles feriado (04 nov 2026)."""
        dias = obtener_dias_programados(_ev(
            datetime(2026, 11, 2, 8, 0), datetime(2026, 11, 6, 17, 0),
            dias_programados=['2026-11-02', '2026-11-03', '2026-11-05', '2026-11-06']))
        self._check('explícito excluye el feriado del miércoles',
                    dias == [date(2026, 11, d) for d in (2, 3, 5, 6)], f'obtenido: {dias}')

    def test_explicito_incluye_sabado(self):
        """Lista explícita con sábado laborable (07 nov 2026), sin domingo."""
        dias = obtener_dias_programados(_ev(
            datetime(2026, 11, 6, 8, 0), datetime(2026, 11, 9, 17, 0),
            dias_programados=['2026-11-06', '2026-11-07', '2026-11-09']))
        self._check('explícito incluye el sábado laborable',
                    dias == [date(2026, 11, 6), date(2026, 11, 7), date(2026, 11, 9)],
                    f'obtenido: {dias}')

    def test_explicito_acota_y_deduplica(self):
        """Fechas fuera del rango se descartan; duplicados y desorden se normalizan."""
        dias = obtener_dias_programados(_ev(
            datetime(2026, 11, 2, 8, 0), datetime(2026, 11, 6, 17, 0),
            dias_programados=['2026-11-06', '2026-11-01', '2026-11-02',
                              '2026-11-02', 'basura', '2026-11-09']))
        self._check('explícito acotado al rango y deduplicado',
                    dias == [date(2026, 11, 2), date(2026, 11, 6)], f'obtenido: {dias}')

    def test_explicito_invalido_cae_a_defecto(self):
        """Lista explícita sin ninguna fecha válida: defecto lunes-viernes."""
        dias = obtener_dias_programados(_ev(
            datetime(2026, 11, 2, 8, 0), datetime(2026, 11, 4, 17, 0),
            dias_programados=['basura']))
        self._check('explícito inválido usa el defecto',
                    dias == [date(2026, 11, d) for d in (2, 3, 4)], f'obtenido: {dias}')

    def test_asistidos_programados_distintos(self):
        """Intersección distinta: ignora duplicados y días no programados."""
        programados = [date(2026, 11, d) for d in (2, 3, 5, 6)]
        asistidos = dias_asistidos_programados(
            [date(2026, 11, 2), date(2026, 11, 2), date(2026, 11, 4), date(2026, 11, 6)],
            programados)
        self._check('asistidos programados distintos e intersectados',
                    asistidos == [date(2026, 11, 2), date(2026, 11, 6)], f'obtenido: {asistidos}')

    def test_dias_efectivos_sin_programados(self):
        """Registros solo en días no programados cuentan como asistidos reales;
        sin registros no cuentan nada (no es el mismo caso)."""
        programados = [date(2026, 11, d) for d in (2, 3, 5, 6)]
        self._check('efectivos: solo día no programado cuenta el real',
                    dias_efectivos_asistencia([date(2026, 11, 7)], programados)
                    == [date(2026, 11, 7)])
        self._check('efectivos: con programados manda la intersección',
                    dias_efectivos_asistencia(
                        [date(2026, 11, 2), date(2026, 11, 7)], programados)
                    == [date(2026, 11, 2)])
        self._check('efectivos: sin registros no hay efectivos',
                    dias_efectivos_asistencia([], programados) == [])

    def test_asistencia_completa(self):
        programados = [date(2026, 11, d) for d in (2, 3, 5, 6)]
        self._check('completa si asistió todos los programados',
                    asistencia_completa(programados, [date(2026, 11, d) for d in (2, 3, 5, 6)]) is True)
        self._check('un día extra no programado no quita lo completo',
                    asistencia_completa(programados,
                                        [date(2026, 11, d) for d in (2, 3, 4, 5, 6)]) is True)
        self._check('falta un programado: no completa',
                    asistencia_completa(programados, [date(2026, 11, d) for d in (2, 3, 6)]) is False)
        self._check('sin programados no hay completo',
                    asistencia_completa([], [date(2026, 11, 2)]) is False)

    def test_validar_desde_formulario(self):
        """Texto del formulario: separadores variados, errores fuera de rango."""
        canonicos, errores = validar_dias_programados(
            '2026-11-03, 2026-11-02\n2026-11-02; 04/11/2026',
            date(2026, 11, 2), date(2026, 11, 6))
        self._check('formulario normaliza válidas y deduplica',
                    canonicos == ['2026-11-02', '2026-11-03'], f'obtenido: {canonicos}')
        self._check('formulario reporta la fecha ilegible', len(errores) == 1, f'obtenido: {errores}')

        canonicos, errores = validar_dias_programados(
            '2026-11-09', date(2026, 11, 2), date(2026, 11, 6))
        self._check('formulario rechaza fuera de rango',
                    canonicos == [] and len(errores) == 1, f'obtenido: {canonicos} {errores}')

        canonicos, errores = validar_dias_programados(
            '', date(2026, 11, 2), date(2026, 11, 6))
        self._check('formulario vacío no es error (aplica defecto)',
                    canonicos == [] and errores == [], f'obtenido: {canonicos} {errores}')

    def test_formatear_rango_programado(self):
        mismo_mes = formatear_rango_programado([date(2026, 11, 9), date(2026, 11, 20)])
        self._check('rango mismo mes', mismo_mes.startswith('09 al 20 de ') and mismo_mes.endswith('de 2026'),
                    f'obtenido: {mismo_mes}')
        dos_meses = formatear_rango_programado([date(2026, 11, 30), date(2026, 12, 2)])
        self._check('rango dos meses',
                    dos_meses.startswith('30 de noviembre') or dos_meses.startswith('30 de November'),
                    f'obtenido: {dos_meses}')
        un_dia = formatear_rango_programado([date(2026, 11, 11)])
        self._check('rango un día', un_dia.startswith('11 de ') and un_dia.endswith('de 2026'),
                    f'obtenido: {un_dia}')
        self._check('rango vacío', formatear_rango_programado([]) == '')

    def run(self):
        print("\n=== Días programados de actividad ===")
        for nombre in dir(self):
            if nombre.startswith('test_'):
                print(f"\n{nombre}")
                getattr(self, nombre)()
        print(f"\n{'=' * 60}")
        if self.fallos:
            print(f"FALLARON {len(self.fallos)}/{self.total} pruebas:")
            for fallo in self.fallos:
                print(f"  - {fallo}")
            return 1
        print(f"OK: {self.total} pruebas pasaron")
        return 0


if __name__ == '__main__':
    sys.exit(TestDiasProgramados().run())
