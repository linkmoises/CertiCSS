"""
Tests del PDF con la lista completa de participantes de un evento.

Verifica:
- La lista incluye todos los roles, de organizador a participante.
- Un funcionario con varios registros aparece una sola vez.
- Se generan 25 filas por página.
- El PDF es tamaño carta, con la nota de fe, la firma del creador y el
  paginado "Página X de N".

No requiere MongoDB: trabaja con datos en memoria.

Ejecutar:  python tests/test_participantes_pdf.py
"""

import io
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import date, datetime

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import Flask, g
from pdfrw import PdfReader
from werkzeug.exceptions import Forbidden

import app.exportar as exportar
from app.participantes_pdf import (
    ETIQUETA_EQUIPO,
    ETIQUETA_EXPOSITORES,
    ETIQUETA_ORGANIZADORES,
    ETIQUETA_PARTICIPANTES,
    ETIQUETA_RESPONSABLE,
    FILAS_POR_PAGINA,
    aplicar_etiquetas_organizacion,
    dias_del_evento,
    etiqueta_perfil,
    formatear_rango_fechas,
    generar_pdf_lista_participantes,
    preparar_listas_por_dia,
    preparar_participantes,
)

PREFIJO = 'TEST_PDF_LISTA_'


def _evento(**cambios):
    evento = {
        'codigo': PREFIJO + 'EVT',
        'nombre': 'Jornada de actualización docente',
        'unidad_ejecutora': 'Hospital Nacional',
        'fecha_inicio': datetime(2025, 8, 5, 8, 0),
        'fecha_fin': datetime(2025, 8, 6, 17, 0),
    }
    evento.update(cambios)
    return evento


def _participante(indice, rol='participante', **cambios):
    datos = {
        'nombres': f'Nombre{indice}',
        'apellidos': f'Apellido{indice}',
        'cedula': f'8-{indice}-{indice}',
        'perfil': 'medico_general',
        'unidad': 'Hospital Nacional',
        'rol': rol,
    }
    datos.update(cambios)
    return datos


def _evento_multidia(**cambios):
    evento = _evento(
        nombre='Congreso de actualización docente',
        fecha_inicio=datetime(2025, 11, 17, 8),
        fecha_fin=datetime(2025, 11, 18, 17),
    )
    evento.update(cambios)
    return evento


def _evento_un_dia(**cambios):
    evento = _evento(
        fecha_inicio=datetime(2025, 8, 5, 8),
        fecha_fin=datetime(2025, 8, 5, 17),
    )
    evento.update(cambios)
    return evento


def _paginas(pdf_bytes):
    return len(PdfReader(io.BytesIO(pdf_bytes)).pages)


def _texto_pdf(pdf_bytes):
    """Extrae el texto del PDF con pdftotext (None si no está instalado)."""
    if not shutil.which('pdftotext'):
        return None
    with tempfile.TemporaryDirectory() as carpeta:
        ruta = os.path.join(carpeta, 'lista.pdf')
        with open(ruta, 'wb') as archivo:
            archivo.write(pdf_bytes)
        return subprocess.run(
            ['pdftotext', '-layout', ruta, '-'],
            capture_output=True, text=True, check=True,
        ).stdout


class _UsuarioFalso:
    def __init__(self, rol='usuario', usuario_id='507f1f77bcf86cd799439011',
                 cedula='8-1-1'):
        self.rol = rol
        self.id = usuario_id
        self.cedula = cedula
        self.is_authenticated = True
        self.is_active = True
        self.is_anonymous = False


class _ParticipantesFalso:
    def __init__(self, encontrado):
        self.encontrado = encontrado
        self.filtro = None

    def find_one(self, filtro, proyeccion=None):
        self.filtro = filtro
        return {'cedula': '8-1-1'} if self.encontrado else None


def _puede_descargar(rol='usuario', usuario_id='507f1f77bcf86cd799439011',
                     cedula='8-1-1', autor='507f1f77bcf86cd799439011',
                     organizador=False):
    aplicacion = Flask(__name__)
    aplicacion.secret_key = 'test'
    with aplicacion.test_request_context():
        g._login_user = _UsuarioFalso(rol, usuario_id, cedula)
        exportar.collection_participantes = _ParticipantesFalso(organizador)
        return exportar._puede_descargar_lista({'autor': autor}, PREFIJO + 'EVT')


class TestPdfListaParticipantes:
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

    def test_rango_fechas(self):
        print("\ntest_rango_fechas")
        self._check(
            'un solo día',
            formatear_rango_fechas(_evento(
                fecha_inicio=datetime(2025, 8, 5, 8),
                fecha_fin=datetime(2025, 8, 5, 17),
            )) == '05 de agosto de 2025',
        )
        self._check(
            'mismo mes',
            formatear_rango_fechas(_evento()) == '05 al 06 de agosto de 2025',
        )
        self._check(
            'meses distintos',
            formatear_rango_fechas(_evento(
                fecha_inicio=datetime(2025, 8, 31, 8),
                fecha_fin=datetime(2025, 9, 2, 17),
            )) == '31 de agosto al 02 de septiembre de 2025',
        )
        self._check(
            'fechas legacy en texto ISO',
            formatear_rango_fechas(_evento(
                fecha_inicio='2025-08-05 08:00:00',
                fecha_fin='2025-08-06 17:00:00',
            )) == '05 al 06 de agosto de 2025',
        )
        self._check(
            'sin fechas',
            formatear_rango_fechas(_evento(fecha_inicio=None, fecha_fin=None)) == '',
        )

    def test_etiqueta_perfil(self):
        print("\ntest_etiqueta_perfil")
        self._check(
            'perfil del catálogo',
            etiqueta_perfil('medico_general') == 'Médico General - Consulta Externa',
        )
        self._check(
            'perfil desconocido',
            etiqueta_perfil('nuevo_perfil') == 'Nuevo Perfil',
        )
        self._check('perfil vacío', etiqueta_perfil('') == '')

    def test_orden_y_deduplicacion(self):
        print("\ntest_orden_y_deduplicacion")
        participantes = [
            _participante(1, rol='participante', cedula='8-1-1'),
            _participante(2, rol='organizador', cedula='8-2-2'),
            _participante(3, rol='participante', cedula='8-3-3'),
            # Mismo funcionario registrado otro día (no debe duplicarse).
            _participante(1, rol='participante', cedula='8-1-1'),
        ]
        lista = preparar_participantes(participantes)
        self._check('una fila por cédula', len(lista) == 3, f'obtenido: {len(lista)}')
        self._check('primero el organizador', lista[0]['rol'] == 'organizador')
        self._check(
            'participantes después, por apellido',
            [p['apellidos'] for p in lista[1:]] == ['Apellido1', 'Apellido3'],
        )

    def test_agrupacion_por_dia(self):
        print("\ntest_agrupacion_por_dia")
        evento = _evento_multidia()
        participantes = [
            _participante(1, rol='organizador', cedula='8-1-1'),
            _participante(2, rol='coorganizador', cedula='8-2-2'),
            _participante(3, rol='ponente', cedula='8-3-3',
                          fecha_evento='2025-11-17'),
            _participante(4, rol='participante', cedula='8-4-4',
                          fecha_evento='2025-11-17'),
            _participante(5, rol='participante', cedula='8-5-5',
                          fecha_evento='2025-11-18'),
            # La misma persona asiste el 18 y tiene un registro repetido el 17.
            _participante(4, rol='participante', cedula='8-4-4',
                          fecha_evento='2025-11-18'),
            _participante(4, rol='participante', cedula='8-4-4',
                          fecha_evento='2025-11-17', unidad='Otra unidad'),
            # Preinscripción anterior al evento: se lista en la primera jornada.
            _participante(6, rol='participante', cedula='8-6-6',
                          indice_registro='20251110'),
            # Check-in del segundo día: se lista en la jornada del 18.
            _participante(7, rol='participante', cedula='8-7-7',
                          fecha_checkin=datetime(2025, 11, 18, 9, 30)),
        ]

        self._check(
            'enumera los días del evento',
            dias_del_evento(evento) == [date(2025, 11, 17), date(2025, 11, 18)],
            f'obtenido: {dias_del_evento(evento)}',
        )

        secciones = preparar_listas_por_dia(evento, participantes)
        self._check(
            'una sección por día, en orden',
            [dia for dia, _ in secciones] == [date(2025, 11, 17), date(2025, 11, 18)],
            f'obtenido: {[dia for dia, _ in secciones]}',
        )

        dia17 = dict(secciones[0][1])
        dia18 = dict(secciones[1][1])

        self._check(
            'el organizador se repite el 17',
            [p['cedula'] for p in dia17[ETIQUETA_ORGANIZADORES]] == ['8-1-1', '8-2-2'],
            f"obtenido: {[p['cedula'] for p in dia17[ETIQUETA_ORGANIZADORES]]}",
        )
        self._check(
            'el organizador se repite el 18',
            [p['cedula'] for p in dia18[ETIQUETA_ORGANIZADORES]] == ['8-1-1', '8-2-2'],
            f"obtenido: {[p['cedula'] for p in dia18[ETIQUETA_ORGANIZADORES]]}",
        )
        self._check(
            'el expositor solo aparece en su día',
            [p['cedula'] for p in dia17[ETIQUETA_EXPOSITORES]] == ['8-3-3'],
            f"obtenido: {[p['cedula'] for p in dia17[ETIQUETA_EXPOSITORES]]}",
        )
        self._check(
            'el 18 no tiene expositores',
            ETIQUETA_EXPOSITORES not in dia18,
        )
        self._check(
            'el participante del 18 no aparece el 17',
            '8-5-5' not in [p['cedula'] for p in dia17[ETIQUETA_PARTICIPANTES]],
        )
        self._check(
            'quien asiste ambos días figura en ambos listados',
            '8-4-4' in [p['cedula'] for p in dia17[ETIQUETA_PARTICIPANTES]]
            and '8-4-4' in [p['cedula'] for p in dia18[ETIQUETA_PARTICIPANTES]],
        )
        self._check(
            'la preinscripción previa se lista en la primera jornada',
            '8-6-6' in [p['cedula'] for p in dia17[ETIQUETA_PARTICIPANTES]],
        )
        self._check(
            'el check-in del segundo día se lista en el 18',
            '8-7-7' in [p['cedula'] for p in dia18[ETIQUETA_PARTICIPANTES]],
        )
        self._check(
            'el registro repetido del mismo día se deduplica',
            [p['cedula'] for p in dia17[ETIQUETA_PARTICIPANTES]].count('8-4-4') == 1,
        )
        self._check(
            'las tres listas llevan etiqueta',
            set(dia17) == {ETIQUETA_ORGANIZADORES, ETIQUETA_EXPOSITORES,
                           ETIQUETA_PARTICIPANTES},
            f'obtenido: {list(dia17)}',
        )

    def test_pdf_por_dias(self):
        print("\ntest_pdf_por_dias")
        participantes = [
            _participante(1, rol='organizador', cedula='8-1-1'),
            _participante(3, rol='ponente', cedula='8-3-3',
                          fecha_evento='2025-11-17'),
            _participante(4, rol='participante', cedula='8-4-4',
                          fecha_evento='2025-11-17'),
            _participante(5, rol='participante', cedula='8-5-5',
                          fecha_evento='2025-11-18'),
        ]
        pdf = generar_pdf_lista_participantes(
            _evento_multidia(), participantes, 'Moises Autor'
        )
        self._check('cada jornada ocupa su propia página', _paginas(pdf) == 2,
                    f'obtenido: {_paginas(pdf)}')

        salida = _texto_pdf(pdf)
        if salida is None:
            print("  OMITIDO pdftotext no está disponible")
            return
        self._check('identifica la jornada del 17',
                    'Asistencia del 17 de noviembre de 2025' in salida)
        self._check('identifica la jornada del 18',
                    'Asistencia del 18 de noviembre de 2025' in salida)
        self._check('una declaración de fe por jornada',
                    salida.count('doy fe') == 2,
                    f"obtenido: {salida.count('doy fe')}")
        self._check('el paginado se reinicia en cada jornada',
                    salida.count('Página 1 de 1') == 2,
                    f"obtenido: {salida.count('Página 1 de 1')}")
        self._check('separa las listas con sus etiquetas',
                    all(t in salida for t in (ETIQUETA_ORGANIZADORES,
                                              ETIQUETA_EXPOSITORES,
                                              ETIQUETA_PARTICIPANTES)))

    def test_evento_padre_sin_descarga(self):
        print("\ntest_evento_padre_sin_descarga")

        class _EventosFalso:
            def find_one(self, filtro, proyeccion=None):
                return {
                    'codigo': PREFIJO + 'PADRE',
                    'nombre': 'Evento padre',
                    'evento_padre': True,
                    'autor': '507f1f77bcf86cd799439011',
                }

        aplicacion = Flask(__name__)
        aplicacion.secret_key = 'test'
        original_eventos = getattr(exportar, 'collection_eventos', None)
        with aplicacion.test_request_context():
            g._login_user = _UsuarioFalso(rol='administrador')
            exportar.collection_eventos = _EventosFalso()
            try:
                exportar.exportar_participantes_pdf_route(PREFIJO + 'PADRE')
            except Forbidden:
                bloqueado = True
            else:
                bloqueado = False
            finally:
                exportar.collection_eventos = original_eventos

        self._check('un evento padre no genera lista descargable', bloqueado)

    def test_paginado(self):
        print("\ntest_paginado")
        evento = _evento_un_dia()
        for cantidad, esperadas in ((0, 1), (1, 1), (24, 1), (25, 2), (49, 2), (50, 3), (74, 3), (75, 4)):
            participantes = [_participante(i + 1, cedula=f'8-{i + 1}-{i + 1}')
                             for i in range(cantidad)]
            pdf = generar_pdf_lista_participantes(
                evento, participantes, 'Moises Autor'
            )
            self._check(
                f'{cantidad} participantes -> {esperadas} página(s)',
                _paginas(pdf) == esperadas,
                f'obtenido: {_paginas(pdf)}',
            )
            self._check('PDF válido', pdf.startswith(b'%PDF'))

    def test_filas_por_pagina(self):
        print("\ntest_filas_por_pagina")
        self._check('constante de filas por página', FILAS_POR_PAGINA == 25)
        participantes = [_participante(i + 1, cedula=f'8-{i + 1}-{i + 1}')
                         for i in range(26)]
        pdf = generar_pdf_lista_participantes(
            _evento_un_dia(), participantes, 'Moises Autor',
        )
        self._check('26 participantes ocupan 2 páginas', _paginas(pdf) == 2)

    def test_contenido_del_pdf(self):
        print("\ntest_contenido_del_pdf")
        pdf = generar_pdf_lista_participantes(
            _evento(), [_participante(1)], 'Moises Autor'
        )
        salida = _texto_pdf(pdf)
        if salida is None:
            print("  OMITIDO pdftotext no está disponible")
            return
        self._check('incluye la unidad ejecutora', 'Hospital Nacional' in salida)
        self._check('incluye el título del evento',
                    'Jornada de actualización docente' in salida)
        self._check('incluye el rango de fechas',
                    '05 al 06 de agosto de 2025' in salida)
        self._check('incluye los encabezados de la tabla',
                    all(t in salida for t in
                        ('Nombre', 'Cédula', 'Perfil profesional', 'Unidad ejecutora')))
        self._check('incluye la nota de fe', 'doy fe' in salida)
        self._check('incluye la declaración del organizador',
                    'responsable de la organización del evento' in salida)
        self._check('incluye el nombre del creador', 'Moises Autor' in salida)
        self._check('incluye el paginado', 'Página 1 de 1' in salida)
        self._check('avisa que el listado es preliminar si el evento está abierto',
                    'listado es preliminar' in salida)

        pdf_cerrado = generar_pdf_lista_participantes(
            _evento(estado_evento='cerrado'), [_participante(1)], 'Moises Autor'
        )
        salida_cerrada = _texto_pdf(pdf_cerrado)
        self._check('sin aviso de preliminar cuando el evento está cerrado',
                    'listado es preliminar' not in salida_cerrada)
        self._check('mantiene la declaración de fe con el evento cerrado',
                    'doy fe' in salida_cerrada)

        pdf_un_dia = generar_pdf_lista_participantes(
            _evento_un_dia(), [_participante(1)], 'Moises Autor',
        )
        salida_un_dia = _texto_pdf(pdf_un_dia)
        self._check('un evento de un solo día no separa jornadas',
                    'Asistencia del' not in salida_un_dia)
        self._check('un evento de un solo día imprime etiquetas de grupo',
                    ETIQUETA_PARTICIPANTES in salida_un_dia)

    def test_grupos_en_un_dia(self):
        print("\ntest_grupos_en_un_dia")
        pdf = generar_pdf_lista_participantes(
            _evento_un_dia(),
            [
                _participante(1, rol='organizador', cedula='8-1-1'),
                _participante(2, rol='ponente', cedula='8-2-2'),
                _participante(3, rol='participante', cedula='8-3-3'),
            ],
            'Moises Autor',
        )
        salida = _texto_pdf(pdf)
        if salida is None:
            print("  OMITIDO pdftotext no está disponible")
            return
        self._check('el evento de un día agrupa organizadores',
                    ETIQUETA_ORGANIZADORES in salida)
        self._check('el evento de un día agrupa expositores',
                    ETIQUETA_EXPOSITORES in salida)
        self._check('el evento de un día agrupa participantes',
                    ETIQUETA_PARTICIPANTES in salida)
        self._check('no imprime título de jornada en un solo día',
                    'Asistencia del' not in salida)

    def test_etiquetas_organizacion(self):
        print("\ntest_etiquetas_organizacion")
        originales = [
            _participante(1, rol='organizador', perfil='medico_general'),
            _participante(2, rol='coorganizador', perfil=''),
            _participante(3, rol='participante', perfil='enfermero'),
        ]
        etiquetados = aplicar_etiquetas_organizacion(originales)

        self._check(
            'el organizador figura como responsable de la actividad',
            etiquetados[0]['perfil'] == ETIQUETA_RESPONSABLE,
        )
        self._check(
            'los coorganizadores figuran como equipo organizador',
            etiquetados[1]['perfil'] == ETIQUETA_EQUIPO,
        )
        self._check(
            'los demás roles conservan su perfil',
            etiquetados[2]['perfil'] == 'enfermero',
        )
        self._check(
            'no se modifican los datos originales',
            originales[0]['perfil'] == 'medico_general'
            and originales[1]['perfil'] == '',
        )

        solo_organizador = aplicar_etiquetas_organizacion([
            _participante(1, rol='organizador', perfil=''),
        ])
        self._check(
            'un solo organizador sin coorganizadores también se etiqueta',
            solo_organizador[0]['perfil'] == ETIQUETA_RESPONSABLE,
        )
        self._check(
            'la etiqueta visible conserva mayúsculas y minúsculas',
            etiqueta_perfil(ETIQUETA_RESPONSABLE) == ETIQUETA_RESPONSABLE
            and etiqueta_perfil(ETIQUETA_EQUIPO) == ETIQUETA_EQUIPO,
        )

    def test_permiso_descarga(self):
        print("\ntest_permiso_descarga")
        id_autor = '507f1f77bcf86cd799439011'
        self._check(
            'administrador',
            _puede_descargar(rol='administrador', usuario_id='otro'),
        )
        self._check(
            'DENADOI',
            _puede_descargar(rol='denadoi', usuario_id='otro'),
        )
        self._check(
            'creador del evento',
            _puede_descargar(usuario_id=id_autor, autor=id_autor),
        )
        self._check(
            'organizador o coorganizador registrado',
            _puede_descargar(usuario_id='otro', organizador=True),
        )
        self._check(
            'participante común no puede',
            not _puede_descargar(usuario_id='otro', organizador=False),
        )
        self._check(
            'sin cédula no puede',
            not _puede_descargar(usuario_id='otro', cedula='', organizador=True),
        )

    def ejecutar(self):
        self.test_rango_fechas()
        self.test_etiqueta_perfil()
        self.test_orden_y_deduplicacion()
        self.test_etiquetas_organizacion()
        self.test_agrupacion_por_dia()
        self.test_paginado()
        self.test_filas_por_pagina()
        self.test_contenido_del_pdf()
        self.test_grupos_en_un_dia()
        self.test_pdf_por_dias()
        self.test_permiso_descarga()
        self.test_evento_padre_sin_descarga()
        print(f"\n{self.total - len(self.fallos)}/{self.total} pruebas OK")
        if self.fallos:
            print("Fallos: " + ', '.join(self.fallos))
            return 1
        return 0


if __name__ == '__main__':
    sys.exit(TestPdfListaParticipantes().ejecutar())
