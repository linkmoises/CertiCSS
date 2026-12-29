"""
Tests del cálculo de horas en certificados y constancias.

Verifica la regla acordada:
- Eventos con LMS activo: el certificado refleja la carga horaria TOTAL de la
  actividad (la acreditación es por evaluación, no por asistencia diaria).
  Antes estos eventos imprimían "0 horas" cuando el prorrateo por días
  redondeaba a 0 (p.ej. 1 h repartida en 2 días).
- Eventos sin LMS: se mantiene el prorrateo por días de asistencia, con un
  piso de 1 hora (nunca "0 horas").
- Eventos padre: si el participante no tiene registros 'participante' en los
  hijos, se usa la carga horaria total de la actividad (suma de los hijos).

Requiere MongoDB corriendo (mongodb://localhost:27017) — igual que el resto de
los scripts de tests/.

Ejecutar:  python tests/test_horas_certificado.py
"""

import sys
import os
import glob
import subprocess
import importlib.util
from datetime import datetime

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter, landscape

from app import (collection_eventos, collection_participantes, collection_eva,
                 collection_exam_results)
from app.pdf_utils import (generar_pdf_participante, calcular_horas_certificado,
                            es_evento_lms)

# Cargar app.py (módulo raíz) igual que wsgi.py
_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'app.py'))
_spec = importlib.util.spec_from_file_location("main_app", _SRC)
main_app = importlib.util.module_from_spec(_spec)
sys.modules["main_app"] = main_app
_spec.loader.exec_module(main_app)

PREFIJO = 'TEST_HORAS_'
TPL = os.path.join(os.path.dirname(__file__), 'plantilla_test.pdf')


def _plantilla():
    if not os.path.exists(TPL):
        c = canvas.Canvas(TPL, pagesize=landscape(letter))
        c.setFont("Helvetica", 40)
        c.drawString(100, 400, "PLANTILLA")
        c.save()
    return TPL


def _limpiar():
    collection_eventos.delete_many({'codigo': {'$regex': '^' + PREFIJO}})
    collection_participantes.delete_many({'codigo_evento': {'$regex': '^' + PREFIJO}})
    collection_eva.delete_many({'codigo_evento': {'$regex': '^' + PREFIJO}})
    collection_exam_results.delete_many({'codigo_evento': {'$regex': '^' + PREFIJO}})
    # PDF generados por las pruebas
    for pdf in glob.glob(os.path.join('static', 'certificados',
                                     f'nanoid_{PREFIJO}*.pdf')):
        try:
            os.remove(pdf)
        except OSError:
            pass


def _evento(codigo, **kwargs):
    evento = {
        'codigo': codigo, 'nombre': f'Evento {codigo}',
        'unidad_ejecutora': 'CSS', 'region': 'panama',
        'modalidad': 'Presencial', 'lms_activo': False,
        'registro_abierto': False, 'instrumento': 'encuesta_v2',
        'certificado': _plantilla(), 'carga_horaria': 4, 'tipo': 'General',
        'fecha_inicio': datetime(2026, 9, 1, 8, 0),
        'fecha_fin': datetime(2026, 9, 1, 17, 0),
    }
    evento.update(kwargs)
    return evento


def _participante(codigo, indice=None, rol='participante', cedula='9-999-9999'):
    participante = {
        'nombres': 'Ana', 'apellidos': 'Prueba', 'cedula': cedula,
        'rol': rol, 'codigo_evento': codigo,
        'nanoid': f'nanoid_{codigo}_{indice}_{rol}',
        'timestamp': datetime.now(),
    }
    if indice:
        participante['indice_registro'] = indice
    return participante


def _horas_del_certificado(participante):
    """Genera el certificado y devuelve las horas impresas en el PDF."""
    pdf = generar_pdf_participante(participante, _plantilla())
    salida = subprocess.run(['pdftotext', '-layout', pdf, '-'],
                             capture_output=True, text=True).stdout
    for linea in salida.splitlines():
        if 'duraci' in linea:
            for palabra in linea.replace('duración', ' ').split():
                if palabra.isdigit():
                    return int(palabra)
    return None


def _texto_del_certificado(participante):
    pdf = generar_pdf_participante(participante, _plantilla())
    salida = subprocess.run(['pdftotext', '-layout', pdf, '-'],
                             capture_output=True, text=True).stdout
    for linea in salida.splitlines():
        if 'duraci' in linea:
            return linea.strip()
    return ''


class TestHorasCertificado:
    """Casos de la regla de cálculo de horas."""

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

    # ------------------------------------------------------------------
    # Eventos con LMS: carga horaria total de la actividad
    # ------------------------------------------------------------------
    def test_lms_multidia_muestra_total(self):
        """LMS de 8 días / 8 h: el certificado debe decir 8 horas (no 1)."""
        _limpiar()
        codigo = PREFIJO + 'LMS01'
        collection_eventos.insert_one(_evento(
            codigo, modalidad='Virtual sincrónica', lms_activo=True, carga_horaria=8,
            fecha_inicio=datetime(2026, 9, 1, 8, 0),
            fecha_fin=datetime(2026, 9, 8, 17, 0)))
        collection_participantes.insert_one(_participante(codigo, '20260901'))
        horas = _horas_del_certificado(_participante(codigo, '20260901'))
        self._check('LMS 8 días / 8 h -> 8 horas', horas == 8, f'obtenido: {horas}')

    def test_lms_prorrateo_redondeaba_a_cero(self):
        """LMS de 2 días / 1 h: antes imprimía '0 horas', ahora 1 hora."""
        _limpiar()
        codigo = PREFIJO + 'LMS02'
        collection_eventos.insert_one(_evento(
            codigo, modalidad='Virtual asincrónica', lms_activo=True, carga_horaria=1,
            fecha_inicio=datetime(2026, 9, 1, 8, 0),
            fecha_fin=datetime(2026, 9, 2, 17, 0)))
        collection_participantes.insert_one(_participante(codigo, '20260901'))
        texto = _texto_del_certificado(_participante(codigo, '20260901'))
        horas = _horas_del_certificado(_participante(codigo, '20260901'))
        self._check('LMS 2 días / 1 h -> 1 hora', horas == 1, f'obtenido: {horas}')
        self._check('LMS 2 días / 1 h -> sin "0 horas"',
                    '0 horas' not in texto, f'obtenido: {texto}')

    def test_lms_un_dia_sin_cambios(self):
        """LMS de un solo día: sigue mostrando la carga horaria total."""
        _limpiar()
        codigo = PREFIJO + 'LMS03'
        collection_eventos.insert_one(_evento(
            codigo, modalidad='Virtual sincrónica', lms_activo=True, carga_horaria=4,
            fecha_inicio=datetime(2026, 9, 1, 8, 0),
            fecha_fin=datetime(2026, 9, 1, 17, 0)))
        collection_participantes.insert_one(_participante(codigo, '20260901'))
        horas = _horas_del_certificado(_participante(codigo, '20260901'))
        self._check('LMS 1 día / 4 h -> 4 horas', horas == 4, f'obtenido: {horas}')

    # ------------------------------------------------------------------
    # Eventos sin LMS: se mantiene el prorrateo por asistencia
    # ------------------------------------------------------------------
    def test_presencial_asistencia_parcial(self):
        """Presencial 3 días / 6 h con 1 día de asistencia -> 2 horas."""
        _limpiar()
        codigo = PREFIJO + 'PRE01'
        collection_eventos.insert_one(_evento(
            codigo, carga_horaria=6,
            fecha_inicio=datetime(2026, 9, 1, 8, 0),
            fecha_fin=datetime(2026, 9, 3, 17, 0)))
        collection_participantes.insert_one(_participante(codigo, '20260901'))
        horas = _horas_del_certificado(_participante(codigo, '20260901'))
        self._check('Presencial 3 días / 6 h, asiste 1 -> 2 horas',
                    horas == 2, f'obtenido: {horas}')

    def test_presencial_asistencia_completa(self):
        """Presencial 3 días / 6 h con 3 días de asistencia -> 6 horas."""
        _limpiar()
        codigo = PREFIJO + 'PRE02'
        collection_eventos.insert_one(_evento(
            codigo, carga_horaria=6,
            fecha_inicio=datetime(2026, 9, 1, 8, 0),
            fecha_fin=datetime(2026, 9, 3, 17, 0)))
        collection_participantes.insert_one(_participante(codigo, '20260901'))
        collection_participantes.insert_one(_participante(codigo, '20260902'))
        collection_participantes.insert_one(_participante(codigo, '20260903'))
        horas = _horas_del_certificado(_participante(codigo, '20260901'))
        self._check('Presencial 3 días / 6 h, asiste 3 -> 6 horas',
                    horas == 6, f'obtenido: {horas}')

    # ------------------------------------------------------------------
    # Días programados: fin de semana y feriados dentro del rango
    # ------------------------------------------------------------------
    def _texto_completo(self, participante, generador=generar_pdf_participante):
        import tempfile
        resultado = generador(participante, _plantilla())
        if hasattr(resultado, 'read'):
            fd, ruta = tempfile.mkstemp(suffix='.pdf')
            with os.fdopen(fd, 'wb') as fh:
                fh.write(resultado.getvalue())
            resultado = ruta
        salida = subprocess.run(['pdftotext', '-layout', resultado, '-'],
                                capture_output=True, text=True).stdout
        return ' '.join(salida.split())

    def _registrar_dias(self, codigo, dias):
        for d in dias:
            collection_participantes.insert_one(_participante(codigo, d.strftime('%Y%m%d')))

    def test_presencial_cruza_fin_de_semana_completo(self):
        """Lun 09 a vie 20 nov 2026 (10 hábiles): asistir a los 10 es completo."""
        _limpiar()
        codigo = PREFIJO + 'FIN01'
        habiles = [9, 10, 11, 12, 13, 16, 17, 18, 19, 20]
        collection_eventos.insert_one(_evento(
            codigo, carga_horaria=40,
            fecha_inicio=datetime(2026, 11, 9, 8, 0),
            fecha_fin=datetime(2026, 11, 20, 17, 0)))
        self._registrar_dias(codigo, [datetime(2026, 11, d) for d in habiles])
        texto = self._texto_completo(_participante(codigo, '20261109'))
        self._check('Cruza finde completo: 40 horas', '40 horas' in texto, f'obtenido: {texto[:200]}')
        self._check('Cruza finde completo: Asistencia muestra el rango',
                    'Asistencia: 09 al 20' in texto, f'obtenido: {texto[:200]}')
        self._check('Cruza finde completo: sin enumeración día por día',
                    '09, 10, 11' not in texto, f'obtenido: {texto[:200]}')

    def test_presencial_feriado_explicito_completo(self):
        """Miércoles feriado excluido de los programados: asistir a los demás es completo."""
        _limpiar()
        codigo = PREFIJO + 'FER01'
        habiles = [9, 10, 12, 13, 16, 17, 18, 19, 20]
        collection_eventos.insert_one(_evento(
            codigo, carga_horaria=36,
            fecha_inicio=datetime(2026, 11, 9, 8, 0),
            fecha_fin=datetime(2026, 11, 20, 17, 0),
            dias_programados=[f'2026-11-{d:02d}' for d in habiles]))
        self._registrar_dias(codigo, [datetime(2026, 11, d) for d in habiles])
        texto = self._texto_completo(_participante(codigo, '20261109'))
        self._check('Feriado excluido completo: 36 horas', '36 horas' in texto, f'obtenido: {texto[:200]}')
        self._check('Feriado excluido completo: Asistencia muestra el rango',
                    'Asistencia: 09 al 20' in texto, f'obtenido: {texto[:200]}')

    def test_presencial_sabado_programado_ausente_es_parcial(self):
        """Sábado laborable programado: no asistir ese sábado es parcial (36 de 40 h)."""
        _limpiar()
        codigo = PREFIJO + 'SAB01'
        habiles = [9, 10, 11, 12, 13, 16, 17, 18, 19, 20]
        collection_eventos.insert_one(_evento(
            codigo, carga_horaria=40,
            fecha_inicio=datetime(2026, 11, 9, 8, 0),
            fecha_fin=datetime(2026, 11, 20, 17, 0),
            dias_programados=[f'2026-11-{d:02d}' for d in habiles] + ['2026-11-14']))
        self._registrar_dias(codigo, [datetime(2026, 11, d) for d in habiles])
        texto = self._texto_completo(_participante(codigo, '20261109'))
        self._check('Sábado programado ausente: 36 horas (10/11)',
                    '36 horas' in texto, f'obtenido: {texto[:200]}')
        self._check('Sábado programado ausente: enumera solo los asistidos',
                    'Asistencia: 09, 10, 11, 12, 13, 16, 17, 18, 19 y 20' in texto,
                    f'obtenido: {texto[:200]}')

    def test_constancia_cruza_fin_de_semana_completa(self):
        """La constancia de quien asistió a todo dice "participación completa" y el total."""
        _limpiar()
        codigo = PREFIJO + 'CON01'
        habiles = [9, 10, 11, 12, 13, 16, 17, 18, 19, 20]
        collection_eventos.insert_one(_evento(
            codigo, carga_horaria=40,
            fecha_inicio=datetime(2026, 11, 9, 8, 0),
            fecha_fin=datetime(2026, 11, 20, 17, 0)))
        self._registrar_dias(codigo, [datetime(2026, 11, d) for d in habiles])
        texto = self._texto_completo(
            _participante(codigo, '20261109'),
            generador=main_app.generar_constancia_asistencia)
        self._check('Constancia completa: participación completa',
                    'participación completa' in texto, f'obtenido: {texto[:300]}')
        self._check('Constancia completa: 40 horas académicas',
                    '40 horas académicas' in texto, f'obtenido: {texto[:300]}')
        self._check('Constancia completa: sin enumeración de días',
                    '09, 10, 11' not in texto, f'obtenido: {texto[:300]}')

    def test_solo_dia_no_programado_no_es_completo(self):
        """Asistir solo un sábado no programado no debe dar la carga total
        ni mostrar el rango programado como asistencia completa (S3/S4)."""
        _limpiar()
        codigo = PREFIJO + 'SATONLY'
        collection_eventos.insert_one(_evento(
            codigo, carga_horaria=40,
            fecha_inicio=datetime(2026, 11, 9, 8, 0),
            fecha_fin=datetime(2026, 11, 20, 17, 0)))
        self._registrar_dias(codigo, [datetime(2026, 11, 14)])  # sábado no programado
        texto = self._texto_completo(_participante(codigo, '20261114'))
        self._check('Solo sábado no programado: sin carga total', '40 horas' not in texto, f'obtenido: {texto[:200]}')
        self._check('Solo sábado no programado: 4 horas (1 de 10 programados)',
                    '4 horas' in texto, f'obtenido: {texto[:200]}')
        self._check('Solo sábado no programado: Asistencia muestra el sábado real',
                    'Asistencia: 14' in texto, f'obtenido: {texto[:200]}')
        texto_c = self._texto_completo(
            _participante(codigo, '20261114'),
            generador=main_app.generar_constancia_asistencia)
        self._check('Solo sábado no programado: constancia sin carga total',
                    '40 horas académicas' not in texto_c, f'obtenido: {texto_c[:300]}')
        self._check('Solo sábado no programado: constancia 4 horas académicas',
                    '4 horas académicas' in texto_c, f'obtenido: {texto_c[:300]}')

    def test_solo_dias_no_programados_en_masa_no_es_completo(self):
        """Asistir solo a días no programados en cantidad >= a los programados
        tampoco es asistencia completa: nunca la carga total (S3)."""
        _limpiar()
        codigo = PREFIJO + 'SUNONLY'
        collection_eventos.insert_one(_evento(
            codigo, carga_horaria=40,
            dias_programados=['2026-11-14', '2026-11-21'],
            fecha_inicio=datetime(2026, 11, 9, 8, 0),
            fecha_fin=datetime(2026, 11, 22, 17, 0)))
        # Los dos domingos del rango: días reales asistidos, ninguno programado.
        self._registrar_dias(codigo, [datetime(2026, 11, 15), datetime(2026, 11, 22)])
        texto = self._texto_completo(_participante(codigo, '20261115'))
        self._check('Solo domingos no programados: sin carga total', '40 horas' not in texto, f'obtenido: {texto[:200]}')
        self._check('Solo domingos no programados: 39 horas (tope bajo la total)',
                    '39 horas' in texto, f'obtenido: {texto[:200]}')
        texto_c = self._texto_completo(
            _participante(codigo, '20261115'),
            generador=main_app.generar_constancia_asistencia)
        self._check('Solo domingos no programados: constancia sin carga total',
                    '40 horas académicas' not in texto_c, f'obtenido: {texto_c[:300]}')
        self._check('Solo domingos no programados: constancia 39 horas académicas',
                    '39 horas académicas' in texto_c, f'obtenido: {texto_c[:300]}')

    def test_solo_no_programado_en_evento_de_un_programado(self):
        """Evento vie-sab cuyo defecto hábil programa solo el viernes: asistir
        solo el sábado no programado no debe dar carga total ni la fecha del
        viernes como asistencia (S3)."""
        _limpiar()
        codigo = PREFIJO + 'ONEPROG'
        collection_eventos.insert_one(_evento(
            codigo, carga_horaria=40,
            fecha_inicio=datetime(2026, 11, 13, 8, 0),
            fecha_fin=datetime(2026, 11, 14, 17, 0)))
        self._registrar_dias(codigo, [datetime(2026, 11, 14)])  # sábado no programado
        texto = self._texto_completo(_participante(codigo, '20261114'))
        self._check('Único programado ausente: sin carga total', '40 horas' not in texto, f'obtenido: {texto[:200]}')
        self._check('Único programado ausente: 39 horas (tope bajo la total)',
                    '39 horas' in texto, f'obtenido: {texto[:200]}')
        self._check('Único programado ausente: Asistencia muestra el sábado real',
                    'Asistencia: 14' in texto, f'obtenido: {texto[:200]}')
        texto_c = self._texto_completo(
            _participante(codigo, '20261114'),
            generador=main_app.generar_constancia_asistencia)
        self._check('Único programado ausente: constancia sin carga total',
                    '40 horas académicas' not in texto_c, f'obtenido: {texto_c[:300]}')
        self._check('Único programado ausente: constancia 39 horas académicas',
                    '39 horas académicas' in texto_c, f'obtenido: {texto_c[:300]}')

    def test_tres_semanas_completa_sin_enumerar(self):
        """Evento de 3 semanas sin actividad de fin de semana, asistencia
        completa a los 15 hábiles: carga total y rango, sin enumeración (S2)."""
        _limpiar()
        codigo = PREFIJO + 'SEM03'
        habiles = [d for d in range(2, 23) if datetime(2026, 11, d).weekday() < 5]
        collection_eventos.insert_one(_evento(
            codigo, carga_horaria=60,
            fecha_inicio=datetime(2026, 11, 2, 8, 0),
            fecha_fin=datetime(2026, 11, 22, 17, 0)))
        self._registrar_dias(codigo, [datetime(2026, 11, d) for d in habiles])
        texto = self._texto_completo(_participante(codigo, '20261102'))
        self._check('3 semanas completo: 60 horas', '60 horas' in texto, f'obtenido: {texto[:200]}')
        self._check('3 semanas completo: rango programado 02 al 20', 'Asistencia: 02 al 20' in texto, f'obtenido: {texto[:200]}')
        self._check('3 semanas completo: sin enumeración', '02, 03, 04' not in texto, f'obtenido: {texto[:200]}')

    def test_presencial_nunca_cero_horas(self):
        """Presencial 2 días / 1 h: el prorrateo daba 0, ahora 1 hora."""
        _limpiar()
        codigo = PREFIJO + 'PRE03'
        collection_eventos.insert_one(_evento(
            codigo, carga_horaria=1,
            fecha_inicio=datetime(2026, 9, 1, 8, 0),
            fecha_fin=datetime(2026, 9, 2, 17, 0)))
        collection_participantes.insert_one(_participante(codigo, '20260901'))
        texto = _texto_del_certificado(_participante(codigo, '20260901'))
        horas = _horas_del_certificado(_participante(codigo, '20260901'))
        self._check('Presencial 2 días / 1 h -> 1 hora', horas == 1, f'obtenido: {horas}')
        self._check('Presencial 2 días / 1 h -> sin "0 horas"',
                    '0 horas' not in texto, f'obtenido: {texto}')

    # ------------------------------------------------------------------
    # Eventos padre
    # ------------------------------------------------------------------
    def test_padre_usa_horas_de_hijos(self):
        """Padre con 2 hijos de 4 h, registrado en 1 hijo -> 4 horas."""
        _limpiar()
        padre = PREFIJO + 'PAD01'
        hijo_a, hijo_b = PREFIJO + 'PAD01A', PREFIJO + 'PAD01B'
        collection_eventos.insert_one(_evento(
            padre, carga_horaria='0', evento_padre=True,
            eventos_hijos=[hijo_a, hijo_b],
            fecha_inicio=datetime(2026, 9, 1, 8, 0),
            fecha_fin=datetime(2026, 9, 2, 17, 0)))
        collection_eventos.insert_one(_evento(
            hijo_a, carga_horaria=4,
            fecha_inicio=datetime(2026, 9, 1, 8, 0),
            fecha_fin=datetime(2026, 9, 1, 17, 0)))
        collection_eventos.insert_one(_evento(
            hijo_b, carga_horaria=4,
            fecha_inicio=datetime(2026, 9, 2, 8, 0),
            fecha_fin=datetime(2026, 9, 2, 17, 0)))
        collection_participantes.insert_one(_participante(hijo_a, '20260901'))
        horas = _horas_del_certificado(_participante(hijo_a, '20260901'))
        self._check('Padre, asiste 1 hijo de 4 h -> 4 horas',
                    horas == 4, f'obtenido: {horas}')

    def test_padre_usa_total_si_el_hijo_no_aporta_horas(self):
        """Padre: si el hijo del participante no suma horas, se usa el total."""
        _limpiar()
        padre = PREFIJO + 'PAD02'
        hijo_a, hijo_b = PREFIJO + 'PAD02A', PREFIJO + 'PAD02B'
        collection_eventos.insert_one(_evento(
            padre, carga_horaria='0', evento_padre=True,
            eventos_hijos=[hijo_a, hijo_b],
            fecha_inicio=datetime(2026, 9, 1, 8, 0),
            fecha_fin=datetime(2026, 9, 2, 17, 0)))
        collection_eventos.insert_one(_evento(
            hijo_a, carga_horaria=0,
            fecha_inicio=datetime(2026, 9, 1, 8, 0),
            fecha_fin=datetime(2026, 9, 1, 17, 0)))
        collection_eventos.insert_one(_evento(
            hijo_b, carga_horaria=4,
            fecha_inicio=datetime(2026, 9, 2, 8, 0),
            fecha_fin=datetime(2026, 9, 2, 17, 0)))
        collection_participantes.insert_one(_participante(hijo_a, '20260901'))
        horas = _horas_del_certificado(_participante(hijo_a, '20260901'))
        self._check('Padre, hijo sin carga -> total de los hijos (4 horas)',
                    horas == 4, f'obtenido: {horas}')

    # ------------------------------------------------------------------
    # Helper puro
    # ------------------------------------------------------------------
    def test_helper_calculo(self):
        """Reglas del helper calcular_horas_certificado."""
        lms = {'lms_activo': True, 'modalidad': 'Virtual sincrónica'}
        presencial = {'lms_activo': False, 'modalidad': 'Presencial'}

        self._check('helper: LMS devuelve el total',
                    calcular_horas_certificado(lms, 8, 1, 8) == (8, False))
        self._check('helper: presencial prorratea',
                    calcular_horas_certificado(presencial, 6, 1, 3) == (2, True))
        self._check('helper: presencial completo devuelve el total',
                    calcular_horas_certificado(presencial, 6, 3, 3) == (6, True))
        self._check('helper: nunca 0 horas',
                    calcular_horas_certificado(presencial, 1, 1, 2) == (1, True))
        self._check('helper: sin registros devuelve el total',
                    calcular_horas_certificado(presencial, 6, 0, 3) == (6, False))
        self._check('helper: nunca supera la carga total',
                    calcular_horas_certificado(presencial, 6, 5, 3) == (6, True))
        self._check('helper: fallback sin programados asistidos nunca carga total',
                    calcular_horas_certificado(presencial, 40, 5, 2, dias_programados_asistidos=0) == (39, True))
        self._check('helper: fallback de un día real prorratea',
                    calcular_horas_certificado(presencial, 40, 1, 5, dias_programados_asistidos=0) == (8, True))
        self._check('helper: completo con días extra devuelve el total',
                    calcular_horas_certificado(presencial, 40, 7, 5, dias_programados_asistidos=5) == (40, True))
        self._check('helper: parcial programado prorratea',
                    calcular_horas_certificado(presencial, 40, 2, 5, dias_programados_asistidos=2) == (16, True))
        self._check('helper: único programado sin asistir a él nunca carga total',
                    calcular_horas_certificado(presencial, 40, 1, 1, dias_programados_asistidos=0) == (39, True))
        self._check('helper: único programado asistido es el total legado',
                    calcular_horas_certificado(presencial, 4, 1, 1, dias_programados_asistidos=1) == (4, False))
        self._check('helper: evento de un día devuelve el total',
                    calcular_horas_certificado(presencial, 4, 1, 1) == (4, False))
        self._check('helper: es_evento_lms detecta LMS',
                    es_evento_lms(lms) is True)
        self._check('helper: es_evento_lms descarta presencial',
                    es_evento_lms(presencial) is False)
        self._check('helper: legacy sin lms_activo usa la modalidad',
                    es_evento_lms({'modalidad': 'Virtual asincrónica'}) is True)
        self._check('helper: legacy presencial sin lms_activo',
                    es_evento_lms({'modalidad': 'Presencial'}) is False)

    def run(self):
        print("\n=== Cálculo de horas en certificados ===")
        for nombre in dir(self):
            if nombre.startswith('test_'):
                print(f"\n{nombre}")
                getattr(self, nombre)()
        _limpiar()
        print(f"\n{'=' * 60}")
        if self.fallos:
            print(f"FALLARON {len(self.fallos)}/{self.total} pruebas:")
            for fallo in self.fallos:
                print(f"  - {fallo}")
            return 1
        print(f"OK: {self.total} pruebas pasaron")
        return 0


if __name__ == '__main__':
    sys.exit(TestHorasCertificado().run())
